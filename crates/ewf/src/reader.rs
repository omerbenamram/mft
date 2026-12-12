//! Read support for EWF images.
//!
//! This module currently implements a random-access reader for **EWF1** segment sets, matching the
//! semantics of the reference implementation (libewf) as closely as possible:
//! - Section descriptor and table checksums are verified (Adler32 / RFC1950).
//! - The EWF1 chunk table "wraparound" offset encoding is handled the same way libewf does.
//! - Multi-segment image sets are discovered using the format-specific extension naming scheme
//!   (e.g. `.E01`..`.E99` then `.EAA`..`.ZZZ`).
//!
//! EWF2 (`.Ex01`, `.Lx01`) and logical evidence (`.L01`) are wired in later in this task series.

use crate::ewf1::runs::{Ewf1Error2Section, Ewf1SessionSection};
use crate::ewf1::section::{Ewf1SectionDescriptor, Ewf1SectionType};
use crate::ewf1::volume as ewf1_volume;
use crate::ewf1::{
    EWF1_EVF_SIGNATURE, EWF1_FILE_HEADER_SIZE, EWF1_LVF_SIGNATURE, EWF1_TABLE_HEADER_SIZE,
};
use crate::ewf2::chunk::Ewf2ChunkDataFlags;
use crate::ewf2::file_header::{
    EWF2_EVF_SIGNATURE, EWF2_FILE_HEADER_SIZE, EWF2_LEF_SIGNATURE, Ewf2FileHeader, Ewf2Kind,
};
use crate::ewf2::section::{Ewf2Section, Ewf2SectionType};
use crate::util::{adler32_rfc1950, read_exact_at, read_file_range};
use crate::{Error, EwfCompression, EwfFileFormat, EwfFormat, EwfInfo, Result};
use flate2::read::ZlibDecoder;
use lru::LruCache;
use md5::{Digest as _, Md5};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

// --- EWF signatures (file header; first 8 bytes) ---
const ADCRYPT_SIGNATURE: [u8; 8] = *b"ADCRYPT\0";

fn detect_ewf1_file_format(container: EwfFormat, volume_section_body: &[u8]) -> EwfFileFormat {
    // libewf's "file format" classification is broader than our container format.
    //
    // We keep this mapping intentionally conservative and spec-driven:
    // - SMART can be detected from the 94-byte volume section signature ("SMART").
    // - The original EWF (ASR02) "EWF specification" volume section uses a 5-byte signature that
    //   contains the *prefix* of the EWF file header signature (see EWF spec: volume section).
    // - EnCase/FTK/linen EWF-E01 all share the 1052-byte volume section variant and cannot be
    //   reliably distinguished without additional heuristics, so we match libewf's default:
    //   "EnCase 6".

    // The container naming scheme already distinguishes `.s01` images in our reader.
    if matches!(container, EwfFormat::S01) {
        return EwfFileFormat::Smart;
    }

    // EWF spec "volume section" (94-byte variant):
    // - offset 85, size 5: signature
    //   - "SMART" for SMART
    //   - EWF file header signature prefix for original EWF
    if volume_section_body.len() >= 94 && volume_section_body.len() < 1052 {
        let sig = &volume_section_body[85..90];
        if sig == b"SMART" {
            return EwfFileFormat::Smart;
        }
        // Prefix of "EVF\x09\x0d\x0a\xff\x00" (first 5 bytes).
        const EWF_SIG_PREFIX: [u8; 5] = [0x45, 0x56, 0x46, 0x09, 0x0d];
        if sig == EWF_SIG_PREFIX {
            return EwfFileFormat::OriginalEwf;
        }
        return EwfFileFormat::Unknown;
    }

    // Default for EWF-E01.
    EwfFileFormat::EnCase6
}

/// Random-access reader over an EWF image set.
///
/// This is a thin, format-detecting wrapper around format-specific readers (EWF1, EWF2, ...).
#[derive(Debug)]
pub struct EwfReader {
    inner: InnerReader,
}

/// Verification options for [`EwfReader::verify`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions {
    /// Verify chunk decoding by reading every chunk.
    pub verify_chunks: bool,
    /// Verify EWF2 per-section MD5 integrity hashes (skips `SECTOR_DATA` unless explicitly enabled).
    pub verify_section_md5: bool,
    /// When verifying section MD5, also verify the `SECTOR_DATA` section MD5 (can be very slow).
    pub verify_sector_data_section_md5: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            verify_chunks: true,
            verify_section_md5: false,
            verify_sector_data_section_md5: false,
        }
    }
}

#[derive(Debug)]
enum InnerReader {
    Ewf1(Ewf1Reader),
    Ewf2(Ewf2Reader),
}

#[derive(Debug)]
struct Ewf1Reader {
    /// Logical media size in bytes.
    media_size: u64,

    /// Logical chunk size in bytes (sectors_per_chunk * bytes_per_sector).
    chunk_size: usize,

    /// Total number of chunks in the logical media.
    chunk_count: u64,

    /// Segment files in ascending `segment_number` order.
    segments: Vec<Ewf1Segment>,

    /// In-memory LRU cache of decoded chunks (keyed by global chunk index).
    cache: ChunkCache,
}

#[derive(Debug)]
struct Ewf2Reader {
    /// Logical media size in bytes.
    media_size: u64,

    /// Logical chunk size in bytes (sectors_per_chunk * bytes_per_sector).
    chunk_size: usize,

    /// Total number of chunks in the logical media.
    chunk_count: u64,

    /// Segment-set compression method (from the EWF2 file header).
    compression_method: u16,

    /// Segment files in ascending `segment_number` order.
    segments: Vec<Ewf2Segment>,

    /// Sector table groups in ascending `first_chunk_index` order.
    groups: Vec<Ewf2ChunkGroup>,

    /// In-memory LRU cache of decoded chunks (keyed by global chunk index).
    cache: ChunkCache,
}

#[derive(Debug)]
struct Ewf1Segment {
    // Kept for debugging and future features (writer/resume, delta/shadow, etc.).
    #[allow(dead_code)]
    path: PathBuf,
    file: File,
    file_len: u64,
    #[allow(dead_code)]
    segment_number: u16,

    /// Global chunk index of the first chunk stored in this segment.
    first_chunk_index: u64,
    /// Number of chunks stored in this segment.
    #[allow(dead_code)]
    chunk_count: u64,

    /// Chunk tables in this segment.
    ///
    /// Some writers emit multiple `sectors` + `table`/`table2` groups within the same segment.
    chunk_groups: Vec<Ewf1ChunkGroup>,
}

#[derive(Debug)]
struct Ewf1ChunkGroup {
    /// Global chunk index of the first entry in this group.
    first_chunk_index: u64,

    /// Base file offset for this group's entries.
    chunk_base: u64,

    /// Table entries for this group (v1 `table` / `table2`) storing per-chunk offsets and the
    /// compression flag (MSB).
    chunk_entries: Vec<u32>,

    /// Absolute file offset where the chunk data region for this group ends.
    chunk_data_end: u64,
}

// --- EWF2 constants ---
const EWF2_TABLE_HEADER_SIZE: usize = 32; // 20 bytes header + 12 bytes alignment padding
const EWF2_TABLE_ENTRY_SIZE: usize = 16;
const EWF2_TABLE_FOOTER_SIZE: usize = 16; // 4 bytes footer + 12 bytes alignment padding

const EWF2_COMPRESSION_NONE: u16 = 0;
const EWF2_COMPRESSION_LZ: u16 = 1;
const EWF2_COMPRESSION_BZIP2: u16 = 2;

#[derive(Debug)]
struct Ewf2Segment {
    #[allow(dead_code)]
    path: PathBuf,
    file: File,
    file_len: u64,
    #[allow(dead_code)]
    segment_number: u32,
    sections: Vec<Ewf2Section>,
}

#[derive(Debug, Clone)]
struct Ewf2TableEntry {
    offset_raw: [u8; 8],
    size: u32,
    flags: Ewf2ChunkDataFlags,
}

#[derive(Debug)]
struct Ewf2ChunkGroup {
    segment_idx: usize,
    first_chunk_index: u64,
    entries: Vec<Ewf2TableEntry>,
}

impl EwfReader {
    /// Opens an existing EWF image set (EWF1 and EWF2 are auto-detected).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;

        let mut sig = [0u8; 8];
        read_exact_at(&file, 0, &mut sig)?;
        drop(file);

        if sig == ADCRYPT_SIGNATURE {
            return Err(Error::Unsupported(
                "AccessData AD encryption container (ADCRYPT) is not supported".to_string(),
            ));
        }

        if sig == EWF1_EVF_SIGNATURE {
            return Ok(Self {
                inner: InnerReader::Ewf1(Ewf1Reader::open(path)?),
            });
        }
        if sig == EWF1_LVF_SIGNATURE {
            return Err(Error::Unsupported(
                "EWF-L01 (LVF) is a logical evidence file; use `LefReader`".to_string(),
            ));
        }
        if sig == EWF2_EVF_SIGNATURE {
            return Ok(Self {
                inner: InnerReader::Ewf2(Ewf2Reader::open(path)?),
            });
        }
        if sig == EWF2_LEF_SIGNATURE {
            return Err(Error::Unsupported(
                "EWF2-Lx01 (LEF2) is a logical evidence file; use `LefReader`".to_string(),
            ));
        }

        // If we were pointed at a *non-first* segment of an ADCRYPT container, its signature will be
        // ciphertext, not `ADCRYPT\0`. Try to detect this by probing a likely first segment.
        if is_related_adcrypt_set(path)? {
            return Err(Error::Unsupported(
                "AccessData AD encryption container (ADCRYPT) is not supported".to_string(),
            ));
        }

        Err(Error::Invalid("unsupported EWF signature".to_string()))
    }

    /// Returns the logical length of the image set in bytes.
    pub fn len(&self) -> u64 {
        match &self.inner {
            InnerReader::Ewf1(r) => r.len(),
            InnerReader::Ewf2(r) => r.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the logical chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        match &self.inner {
            InnerReader::Ewf1(r) => r.chunk_size(),
            InnerReader::Ewf2(r) => r.chunk_size(),
        }
    }

    /// Returns the number of chunks in the logical media.
    pub fn chunk_count(&self) -> u64 {
        match &self.inner {
            InnerReader::Ewf1(r) => r.chunk_count(),
            InnerReader::Ewf2(r) => r.chunk_count(),
        }
    }

    /// Returns the detected image format.
    pub fn format(&self) -> EwfFormat {
        match &self.inner {
            InnerReader::Ewf1(r) => r.format(),
            InnerReader::Ewf2(r) => r.format(),
        }
    }

    /// Returns a small metadata summary of the image set.
    pub fn info(&self) -> EwfInfo {
        match &self.inner {
            InnerReader::Ewf1(r) => r.info(),
            InnerReader::Ewf2(r) => r.info(),
        }
    }

    /// Extracts spec-oriented image metadata.
    ///
    /// This is intended to be consumed by binaries (like `ewfinfo`) that own the presentation
    /// layer (labels, date formatting, wrapping, etc.).
    pub fn image_metadata(&self) -> Result<crate::metadata::ImageMetadata> {
        match &self.inner {
            InnerReader::Ewf1(r) => r.image_metadata(),
            InnerReader::Ewf2(r) => r.image_metadata(),
        }
    }

    /// Verifies the image set according to `opts`.
    ///
    /// By default this verifies chunk decoding (it will read and decode every chunk).
    pub fn verify(&self, opts: VerifyOptions) -> Result<()> {
        match &self.inner {
            InnerReader::Ewf1(r) => r.verify(opts),
            InnerReader::Ewf2(r) => r.verify(opts),
        }
    }

    /// Reads exactly `buf.len()` bytes from the logical image at `offset`.
    ///
    /// A long read decodes its chunks on threads that it starts, and waits for, itself.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        match &self.inner {
            InnerReader::Ewf1(r) => r.read_exact_at(offset, buf),
            InnerReader::Ewf2(r) => r.read_exact_at(offset, buf),
        }
    }
}

impl Ewf2Reader {
    fn open(path: &Path) -> Result<Self> {
        Self::open_kind(path, Ewf2Kind::Ex01)
    }

    fn open_lx01(path: &Path) -> Result<Self> {
        Self::open_kind(path, Ewf2Kind::Lx01)
    }

    fn open_kind(path: &Path, expected_kind: Ewf2Kind) -> Result<Self> {
        let base_path = remove_extension(path);
        let naming = Ewf2Naming::from_path(path, expected_kind)?;

        let segment_paths = discover_segment_paths_ewf2(&base_path, naming)?;
        if segment_paths.is_empty() {
            return Err(Error::Invalid(format!(
                "no segment files found for `{}`",
                path.display()
            )));
        }

        // Parse headers + sections for all segments, validating set-id and compression method.
        let mut segments: Vec<Ewf2Segment> = Vec::with_capacity(segment_paths.len());
        let mut compression_method: Option<u16> = None;
        let mut set_id: Option<[u8; 16]> = None;

        for (i, seg_path) in segment_paths.iter().enumerate() {
            let expected_segment_number: u32 =
                u32::try_from(i.saturating_add(1)).map_err(|_| {
                    Error::Invalid("segment count overflow (too many segments)".to_string())
                })?;

            let file = File::open(seg_path)?;
            let file_len = file.metadata()?.len();
            let hdr = parse_ewf2_file_header(&file)?;

            if hdr.kind != expected_kind {
                return Err(Error::Invalid(format!(
                    "unexpected EWF2 kind in `{}`: expected={expected_kind:?} got={:?}",
                    seg_path.display(),
                    hdr.kind
                )));
            }
            if hdr.segment_number != expected_segment_number {
                return Err(Error::Invalid(format!(
                    "segment `{}` header segment_number mismatch: expected={expected_segment_number} got={}",
                    seg_path.display(),
                    hdr.segment_number
                )));
            }

            if let Some(cm) = compression_method {
                if hdr.compression_method != cm {
                    return Err(Error::Invalid(format!(
                        "segment `{}` compression method mismatch: expected={cm} got={}",
                        seg_path.display(),
                        hdr.compression_method
                    )));
                }
            } else {
                compression_method = Some(hdr.compression_method);
            }

            if let Some(id) = set_id {
                if hdr.set_id != id {
                    return Err(Error::Invalid(format!(
                        "segment `{}` set identifier mismatch",
                        seg_path.display()
                    )));
                }
            } else {
                set_id = Some(hdr.set_id);
            }

            let sections = Ewf2Section::scan(&file, file_len)?;
            if sections.iter().any(|s| s.data_flags.is_encrypted()) {
                return Err(Error::Unsupported(
                    "EWF2 encrypted images are not supported (matches libewf)".to_string(),
                ));
            }

            segments.push(Ewf2Segment {
                path: seg_path.clone(),
                file,
                file_len,
                segment_number: hdr.segment_number,
                sections,
            });
        }

        let compression_method = compression_method.unwrap_or(EWF2_COMPRESSION_LZ);

        // Basic structural validation: non-last segments should end with `next`, and the last
        // segment should end with `done`.
        for (i, seg) in segments.iter().enumerate() {
            let is_last = i + 1 == segments.len();
            let Some(last) = seg.sections.last() else {
                return Err(Error::Invalid("EWF2 segment has no sections".to_string()));
            };
            if is_last {
                if last.section_type != Ewf2SectionType::Done {
                    return Err(Error::Invalid(
                        "EWF2 last segment does not end with done section".to_string(),
                    ));
                }
            } else if last.section_type != Ewf2SectionType::Next {
                return Err(Error::Invalid(
                    "EWF2 non-last segment does not end with next section".to_string(),
                ));
            }
        }

        // The sector tables point at sector data chunks; having no sector data sections is usually a
        // strong indicator of a non-disk image or a corrupt file.
        let any_sector_data = segments.iter().any(|seg| {
            seg.sections
                .iter()
                .any(|s| s.section_type == Ewf2SectionType::SectorData)
        });
        if !any_sector_data {
            return Err(Error::Invalid(
                "EWF2 image has no sector data sections".to_string(),
            ));
        }

        // Read device information + case data from the first segment to establish media geometry.
        let first = segments
            .first()
            .ok_or_else(|| Error::Invalid("missing first segment".to_string()))?;

        let device_section = first
            .sections
            .iter()
            .find(|s| s.section_type == Ewf2SectionType::DeviceInformation)
            .ok_or_else(|| Error::Invalid("missing EWF2 device information section".to_string()))?;
        let case_section = first
            .sections
            .iter()
            .find(|s| s.section_type == Ewf2SectionType::CaseData)
            .ok_or_else(|| Error::Invalid("missing EWF2 case data section".to_string()))?;

        let device_tags = parse_ewf2_main_object_tags(&read_ewf2_compressed_object_string(
            first,
            device_section,
            compression_method,
        )?)?;
        let case_tags = parse_ewf2_main_object_tags(&read_ewf2_compressed_object_string(
            first,
            case_section,
            compression_method,
        )?)?;

        let bytes_per_sector = parse_tag_u32(&device_tags, "bp")?;
        let number_of_sectors = parse_tag_u64(&device_tags, "ts")?;
        let sectors_per_chunk = parse_tag_u32(&case_tags, "sb")?;
        let chunk_count = parse_tag_u64(&case_tags, "tb")?;

        // EWF2 chunk geometry must be valid before we compute `chunk_size`. Otherwise `chunk_size`
        // can become 0 and later reads will panic on division-by-zero.
        //
        // This mirrors the EWF1 validation in `parse_volume_like_section_v1`, and matches libewf's
        // behavior (it rejects a 0 chunk size when initializing its chunk data structures).
        if bytes_per_sector == 0 || sectors_per_chunk == 0 {
            return Err(Error::Invalid(format!(
                "invalid EWF2 chunk geometry: bp={bytes_per_sector} sb={sectors_per_chunk}"
            )));
        }

        let media_size = number_of_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| Error::Invalid("media size overflow".to_string()))?;

        let chunk_size_u64 = (bytes_per_sector as u64)
            .checked_mul(sectors_per_chunk as u64)
            .ok_or_else(|| Error::Invalid("chunk size overflow".to_string()))?;
        let chunk_size = usize::try_from(chunk_size_u64)
            .map_err(|_| Error::Invalid("chunk size exceeds usize".to_string()))?;

        let expected_chunk_count = div_ceil_u64(media_size, chunk_size as u64);
        if expected_chunk_count != chunk_count {
            return Err(Error::Invalid(format!(
                "media size/chunk size mismatch: media_size={} chunk_size={} expected_chunks={} case_chunks={chunk_count}",
                media_size, chunk_size, expected_chunk_count
            )));
        }

        // Parse sector table sections across all segments.
        let mut groups: Vec<Ewf2ChunkGroup> = Vec::new();
        for (seg_idx, seg) in segments.iter().enumerate() {
            for section in &seg.sections {
                if section.section_type == Ewf2SectionType::SectorTable {
                    let (first_chunk, entries) = parse_ewf2_sector_table_section(seg, section)?;
                    groups.push(Ewf2ChunkGroup {
                        segment_idx: seg_idx,
                        first_chunk_index: first_chunk,
                        entries,
                    });
                }
            }
        }

        if groups.is_empty() {
            return Err(Error::Invalid(
                "missing EWF2 sector table sections".to_string(),
            ));
        }

        groups.sort_by_key(|g| g.first_chunk_index);

        // Validate that groups cover exactly [0..chunk_count) contiguously (common EWF2 layout).
        let mut next_first = 0u64;
        for g in &groups {
            if g.first_chunk_index != next_first {
                return Err(Error::Invalid(format!(
                    "EWF2 sector table groups are not contiguous: expected first chunk {next_first} got {}",
                    g.first_chunk_index
                )));
            }
            let n = u64::try_from(g.entries.len())
                .map_err(|_| Error::Invalid("entry count overflow".to_string()))?;
            next_first = next_first.saturating_add(n);
        }
        if next_first != chunk_count {
            return Err(Error::Invalid(format!(
                "EWF2 chunk count mismatch: case_chunks={chunk_count} table_chunks={next_first}"
            )));
        }

        Ok(Self {
            media_size,
            chunk_size,
            chunk_count,
            compression_method,
            segments,
            groups,
            cache: Mutex::new(LruCache::new(chunk_cache_capacity(chunk_size))),
        })
    }

    fn len(&self) -> u64 {
        self.media_size
    }

    fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    fn format(&self) -> EwfFormat {
        // For now `EwfReader` only exposes EVF2/Ex01 as a disk image reader.
        // (LEF2/Lx01 is handled by `LefReader`.)
        EwfFormat::Ex01
    }

    fn info(&self) -> EwfInfo {
        let compression = match self.compression_method {
            EWF2_COMPRESSION_NONE => EwfCompression::None,
            EWF2_COMPRESSION_LZ => EwfCompression::Zlib,
            EWF2_COMPRESSION_BZIP2 => EwfCompression::Bzip2,
            other => EwfCompression::Unknown(other),
        };

        EwfInfo {
            format: self.format(),
            file_format: EwfFileFormat::EnCase7V2,
            media_size: self.media_size,
            chunk_size: self.chunk_size,
            chunk_count: self.chunk_count,
            segment_count: self.segments.len(),
            compression,
        }
    }

    fn image_metadata(&self) -> Result<crate::metadata::ImageMetadata> {
        use crate::metadata::{
            CompressionLevel, HeaderValues, ImageDigests, ImageMetadata, MediaType,
        };

        let first = self
            .segments
            .first()
            .ok_or_else(|| Error::Invalid("missing first EWF2 segment".to_string()))?;

        // Parse file header to extract set-id and version.
        let hdr = parse_ewf2_file_header(&first.file)?;

        let device_section = first
            .sections
            .iter()
            .find(|s| s.section_type == Ewf2SectionType::DeviceInformation)
            .ok_or_else(|| Error::Invalid("missing EWF2 device information section".to_string()))?;
        let case_section = first
            .sections
            .iter()
            .find(|s| s.section_type == Ewf2SectionType::CaseData)
            .ok_or_else(|| Error::Invalid("missing EWF2 case data section".to_string()))?;

        let device_tags = parse_ewf2_main_object_tags(&read_ewf2_compressed_object_string(
            first,
            device_section,
            self.compression_method,
        )?)?;
        let case_tags = parse_ewf2_main_object_tags(&read_ewf2_compressed_object_string(
            first,
            case_section,
            self.compression_method,
        )?)?;

        let bytes_per_sector = parse_tag_u32(&device_tags, "bp")?;
        let number_of_sectors = parse_tag_u64(&device_tags, "ts")?;
        let sectors_per_chunk = parse_tag_u32(&case_tags, "sb")?;
        let error_granularity = match case_tags.get("gr") {
            Some(v) => v
                .trim()
                .parse::<u32>()
                .map_err(|_| Error::Invalid(format!("invalid EWF2 `gr` value: `{v}`")))?,
            None => 0,
        };

        let media_size = number_of_sectors
            .checked_mul(bytes_per_sector as u64)
            .ok_or_else(|| Error::Invalid("media size overflow".to_string()))?;

        let media_type = match device_tags.get("dt").map(|s| s.trim()) {
            Some("r") => MediaType::RemovableDisk,
            Some("f") => MediaType::FixedDisk,
            Some("o") => MediaType::OpticalDisk,
            Some("m") => MediaType::MemoryRam,
            _ => MediaType::FixedDisk,
        };

        let is_physical = device_tags
            .get("ph")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|v| v != 0)
            .unwrap_or(false);

        // Hash sections: scan the segment set for MD5/SHA1 hash sections.
        let mut md5: Option<[u8; 16]> = None;
        let mut sha1: Option<[u8; 20]> = None;

        for seg in &self.segments {
            for section in &seg.sections {
                let mut raw_len = section.data_len;
                if (section.padding_size as u64) <= raw_len {
                    raw_len = raw_len.saturating_sub(section.padding_size as u64);
                }
                if raw_len == 0 {
                    continue;
                }

                if section.section_type == Ewf2SectionType::Md5Hash {
                    let bytes = read_file_range(
                        &seg.file,
                        seg.file_len,
                        section.data_start,
                        section.data_start.saturating_add(raw_len),
                    )?;
                    if bytes.len() >= 16 {
                        let mut m = [0u8; 16];
                        m.copy_from_slice(&bytes[0..16]);
                        md5 = Some(m);
                    }
                } else if section.section_type == Ewf2SectionType::Sha1Hash {
                    let bytes = read_file_range(
                        &seg.file,
                        seg.file_len,
                        section.data_start,
                        section.data_start.saturating_add(raw_len),
                    )?;
                    if bytes.len() >= 20 {
                        let mut s = [0u8; 20];
                        s.copy_from_slice(&bytes[0..20]);
                        sha1 = Some(s);
                    }
                }
            }
        }

        let compression_method = match hdr.compression_method {
            EWF2_COMPRESSION_NONE => EwfCompression::None,
            EWF2_COMPRESSION_LZ => EwfCompression::Zlib,
            EWF2_COMPRESSION_BZIP2 => EwfCompression::Bzip2,
            other => EwfCompression::Unknown(other),
        };

        let compression_level = match hdr.compression_method {
            EWF2_COMPRESSION_NONE => CompressionLevel::NoCompression,
            _ => CompressionLevel::Unknown,
        };

        let set_identifier = if hdr.set_id.iter().any(|&b| b != 0) {
            Some(hdr.set_id)
        } else {
            None
        };

        Ok(ImageMetadata {
            format: self.format(),
            file_format: EwfFileFormat::EnCase7V2,
            segment_paths: self.segments.iter().map(|s| s.path.clone()).collect(),
            segment_file_version: Some((hdr.major as u16, hdr.minor as u16)),
            sectors_per_chunk,
            error_granularity,
            bytes_per_sector,
            number_of_sectors,
            media_size,
            media_type,
            is_physical,
            compression_method,
            compression_level,
            set_identifier,
            header_values: HeaderValues::default(),
            digests: ImageDigests { md5, sha1 },
            sessions: Vec::new(),
            tracks: Vec::new(),
            acquisition_read_errors: Vec::new(),
        })
    }

    fn verify(&self, opts: VerifyOptions) -> Result<()> {
        if opts.verify_section_md5 {
            self.verify_section_md5(opts.verify_sector_data_section_md5)?;
        }
        if opts.verify_chunks {
            // Decoding checks CHECKSUMED chunks and decompresses compressed ones.
            Chunks::new(self.media_size, self.chunk_size, &self.cache, &|i| {
                self.decode_chunk_at(i)
            })
            .verify()?;
        }
        Ok(())
    }

    fn verify_section_md5(&self, include_sector_data: bool) -> Result<()> {
        for seg in &self.segments {
            for section in &seg.sections {
                let has_md5 = section.data_flags.has_md5_integrity_hash();
                if !has_md5 {
                    continue;
                }
                if !include_sector_data && section.section_type == Ewf2SectionType::SectorData {
                    continue;
                }
                let digest = md5_file_range(
                    &seg.file,
                    seg.file_len,
                    section.data_start,
                    section.data_len,
                )?;
                if digest != section.data_integrity_hash {
                    return Err(Error::Corrupt(format!(
                        "EWF2 section MD5 mismatch (type=0x{:08x})",
                        section.section_type.as_u32()
                    )));
                }
            }
        }
        Ok(())
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        Chunks::new(self.media_size, self.chunk_size, &self.cache, &|i| {
            self.decode_chunk_at(i)
        })
        .read(offset, buf)
    }

    /// Decodes chunk `chunk_index` from its segment file, without the cache.
    fn decode_chunk_at(&self, chunk_index: u64) -> Result<Chunk> {
        if chunk_index >= self.chunk_count() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        let (segment, group, idx) = self.group_for_chunk(chunk_index)?;
        let entry = group.entries.get(idx).ok_or_else(|| {
            Error::Invalid("chunk index out of range in sector table".to_string())
        })?;

        let is_compressed = entry.flags.contains(Ewf2ChunkDataFlags::COMPRESSED);
        let is_checksumed = entry.flags.contains(Ewf2ChunkDataFlags::CHECKSUMED);
        let is_pattern_fill =
            is_compressed && entry.flags.contains(Ewf2ChunkDataFlags::PATTERNFILL);

        let chunk = if is_pattern_fill {
            // Pattern fill: the "offset" field stores an 8-byte fill pattern.
            Chunk::Pattern(entry.offset_raw)
        } else {
            let data_offset = u64::from_le_bytes(entry.offset_raw);
            let data_size = usize::try_from(entry.size)
                .map_err(|_| Error::Invalid("chunk data size overflow".to_string()))?;
            if data_size == 0 {
                return Err(Error::Invalid("chunk data size is 0".to_string()));
            }
            check_stored_chunk_len(chunk_index, data_size as u64, self.chunk_size)?;

            let slice = read_file_range(
                &segment.file,
                segment.file_len,
                data_offset,
                data_offset.saturating_add(data_size as u64),
            )?;
            let expected_len = expected_chunk_len(self.media_size, self.chunk_size, chunk_index);
            let data = self.decode_chunk(&slice, is_compressed, is_checksumed, expected_len)?;
            Chunk::Data(Arc::new(data))
        };

        Ok(chunk)
    }

    /// Decodes the stored bytes of one chunk into the media bytes it holds: at least
    /// `expected_len` of them, at most one chunk.
    fn decode_chunk(
        &self,
        stored: &[u8],
        is_compressed: bool,
        is_checksumed: bool,
        expected_len: usize,
    ) -> Result<Vec<u8>> {
        // Stored chunks hold their media bytes as they are.
        let stored_chunk = |data: &[u8]| -> Result<Vec<u8>> {
            if data.len() > self.chunk_size {
                return Err(Error::Invalid("EWF2 chunk data too large".to_string()));
            }
            if data.len() < expected_len {
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "short stored chunk").into(),
                );
            }
            Ok(data.to_vec())
        };

        if is_compressed {
            if is_checksumed {
                return Err(Error::Invalid(
                    "invalid EWF2 chunk flags: compressed + checksumed".to_string(),
                ));
            }

            match self.compression_method {
                EWF2_COMPRESSION_LZ => inflate_chunk(stored, self.chunk_size, expected_len),
                EWF2_COMPRESSION_NONE => Err(Error::Invalid(
                    "chunk marked compressed but compression method is NONE".to_string(),
                )),
                EWF2_COMPRESSION_BZIP2 => Err(Error::Unsupported(
                    "EWF2 bzip2 compression is not implemented yet".to_string(),
                )),
                other => Err(Error::Unsupported(format!(
                    "unsupported EWF2 compression method: {other}"
                ))),
            }
        } else if is_checksumed {
            if stored.len() < 4 {
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "short checksumed chunk").into(),
                );
            }
            let (data_part, checksum_part) = stored.split_at(stored.len() - 4);
            let stored_checksum = u32::from_le_bytes(checksum_part.try_into().expect("len=4"));
            if stored_checksum != adler32_rfc1950(data_part) {
                return Err(Error::Corrupt("EWF2 chunk checksum mismatch".to_string()));
            }
            stored_chunk(data_part)
        } else {
            // Uncompressed chunk without checksum (uncommon but allowed by the spec).
            stored_chunk(stored)
        }
    }

    fn group_for_chunk(&self, chunk_index: u64) -> Result<(&Ewf2Segment, &Ewf2ChunkGroup, usize)> {
        let pos = self
            .groups
            .partition_point(|g| g.first_chunk_index <= chunk_index);
        let group_idx = pos
            .checked_sub(1)
            .ok_or_else(|| Error::Invalid("chunk index out of range".to_string()))?;
        let group = &self.groups[group_idx];

        let segment = self
            .segments
            .get(group.segment_idx)
            .ok_or_else(|| Error::Invalid("segment index out of range".to_string()))?;

        let local_u64 = chunk_index.saturating_sub(group.first_chunk_index);
        let local = usize::try_from(local_u64)
            .map_err(|_| Error::Invalid("chunk index overflow".to_string()))?;
        if local >= group.entries.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        Ok((segment, group, local))
    }
}

// --- EWF2 parsing helpers ---

fn parse_ewf2_file_header(file: &File) -> Result<Ewf2FileHeader> {
    let mut buf = [0u8; EWF2_FILE_HEADER_SIZE];
    read_exact_at(file, 0, &mut buf)?;
    Ewf2FileHeader::parse(&buf)
}

fn read_ewf2_compressed_object_string(
    segment: &Ewf2Segment,
    section: &Ewf2Section,
    compression_method: u16,
) -> Result<String> {
    if section.data_flags.is_encrypted() {
        return Err(Error::Unsupported(
            "EWF2 encrypted metadata sections are not supported yet".to_string(),
        ));
    }

    let mut compressed_len = section.data_len;
    if (section.padding_size as u64) <= compressed_len {
        compressed_len = compressed_len.saturating_sub(section.padding_size as u64);
    }
    if compressed_len == 0 {
        return Err(Error::Invalid(
            "EWF2 compressed string is empty".to_string(),
        ));
    }

    let compressed = read_file_range(
        &segment.file,
        segment.file_len,
        section.data_start,
        section.data_start.saturating_add(compressed_len),
    )?;

    let uncompressed = match compression_method {
        EWF2_COMPRESSION_NONE => compressed,
        EWF2_COMPRESSION_LZ => {
            let cursor = io::Cursor::new(compressed);
            let mut decoder = ZlibDecoder::new(cursor);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            out
        }
        EWF2_COMPRESSION_BZIP2 => {
            return Err(Error::Unsupported(
                "EWF2 bzip2 compression is not implemented yet".to_string(),
            ));
        }
        other => {
            return Err(Error::Unsupported(format!(
                "unsupported EWF2 compression method: {other}"
            )));
        }
    };

    decode_utf16_with_bom(&uncompressed)
}

fn decode_utf16_with_bom(bytes: &[u8]) -> Result<String> {
    if bytes.len() < 2 {
        return Err(Error::Invalid("short UTF-16 string".to_string()));
    }
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Invalid("UTF-16 string has odd length".to_string()));
    }

    let (le, start) = if bytes.starts_with(&[0xff, 0xfe]) {
        (true, 2)
    } else if bytes.starts_with(&[0xfe, 0xff]) {
        (false, 2)
    } else {
        // Commonly little-endian even without BOM (per libewf docs).
        (true, 0)
    };

    let mut u16s = Vec::with_capacity((bytes.len() - start) / 2);
    for chunk in bytes[start..].as_chunks::<2>().0 {
        let v = if le {
            u16::from_le_bytes(*chunk)
        } else {
            u16::from_be_bytes(*chunk)
        };
        u16s.push(v);
    }

    Ok(String::from_utf16_lossy(&u16s))
}

fn parse_ewf2_main_object_tags(s: &str) -> Result<HashMap<String, String>> {
    // Minimal parser for the common "single main object" serialization used in device information
    // and case data sections:
    //  line 1: number of objects (usually "1")
    //  line 2: object name (usually "main")
    //  line 3: tab-separated attribute tags
    //  line 4: tab-separated attribute values
    let mut lines = s.split('\n');
    let _num_objects = lines.next().unwrap_or_default();
    let _object_name = lines.next().unwrap_or_default();
    let tags_line = lines
        .next()
        .ok_or_else(|| Error::Invalid("EWF2 object string missing tags line".to_string()))?;
    let values_line = lines
        .next()
        .ok_or_else(|| Error::Invalid("EWF2 object string missing values line".to_string()))?;

    let tags: Vec<&str> = tags_line.trim_end_matches('\r').split('\t').collect();
    let values: Vec<&str> = values_line.trim_end_matches('\r').split('\t').collect();
    if tags.len() != values.len() {
        return Err(Error::Invalid(
            "EWF2 object tags/values column count mismatch".to_string(),
        ));
    }

    let mut out = HashMap::new();
    for (t, v) in tags.into_iter().zip(values) {
        if t.is_empty() {
            continue;
        }
        out.insert(t.to_string(), unescape_ewf2_value(v));
    }
    Ok(out)
}

fn unescape_ewf2_value(value: &str) -> String {
    // The object serialization uses:
    // - U+0001 for escaped line feed
    // - U+0002 for escaped carriage return
    // - U+0003 for escaped tab
    // The actual delimiters are U+000A (line) and U+0009 (tab).
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\u{1}' => out.push('\n'),
            '\u{2}' => out.push('\r'),
            '\u{3}' => out.push('\t'),
            other => out.push(other),
        }
    }
    out
}

fn parse_tag_u64(map: &HashMap<String, String>, tag: &str) -> Result<u64> {
    let v = map
        .get(tag)
        .ok_or_else(|| Error::Invalid(format!("missing EWF2 tag `{tag}`")))?;
    v.trim()
        .parse::<u64>()
        .map_err(|_| Error::Invalid(format!("invalid EWF2 `{tag}` value: `{v}`")))
}

fn parse_tag_u32(map: &HashMap<String, String>, tag: &str) -> Result<u32> {
    let v = map
        .get(tag)
        .ok_or_else(|| Error::Invalid(format!("missing EWF2 tag `{tag}`")))?;
    v.trim()
        .parse::<u32>()
        .map_err(|_| Error::Invalid(format!("invalid EWF2 `{tag}` value: `{v}`")))
}

fn parse_ewf2_sector_table_section(
    segment: &Ewf2Segment,
    section: &Ewf2Section,
) -> Result<(u64, Vec<Ewf2TableEntry>)> {
    if section.data_flags.is_encrypted() {
        return Err(Error::Unsupported(
            "EWF2 encrypted sector tables are not supported yet".to_string(),
        ));
    }

    let required_min = (EWF2_TABLE_HEADER_SIZE + EWF2_TABLE_FOOTER_SIZE) as u64;
    if section.data_len < required_min {
        return Err(Error::Invalid(
            "short EWF2 sector table section".to_string(),
        ));
    }

    let header = read_file_range(
        &segment.file,
        segment.file_len,
        section.data_start,
        section
            .data_start
            .saturating_add(EWF2_TABLE_HEADER_SIZE as u64),
    )?;

    let first_chunk = u64::from_le_bytes(header[0..8].try_into().expect("len=8"));
    let number_of_entries = u32::from_le_bytes(header[8..12].try_into().expect("len=4"));
    let stored_header_checksum = u32::from_le_bytes(header[16..20].try_into().expect("len=4"));
    let calc_header_checksum = adler32_rfc1950(&header[0..16]);
    if stored_header_checksum != calc_header_checksum {
        return Err(Error::Corrupt(
            "EWF2 sector table header checksum mismatch".to_string(),
        ));
    }

    let entries_len = (number_of_entries as u64)
        .checked_mul(EWF2_TABLE_ENTRY_SIZE as u64)
        .ok_or_else(|| Error::Invalid("sector table entries size overflow".to_string()))?;

    let entries_start = section
        .data_start
        .saturating_add(EWF2_TABLE_HEADER_SIZE as u64);
    let entries_end = entries_start.saturating_add(entries_len);
    let footer_end = entries_end.saturating_add(EWF2_TABLE_FOOTER_SIZE as u64);

    let section_end = section.data_start.saturating_add(section.data_len);
    if footer_end > section_end {
        return Err(Error::Invalid(
            "EWF2 sector table entries out of bounds".to_string(),
        ));
    }

    let entries_bytes =
        read_file_range(&segment.file, segment.file_len, entries_start, entries_end)?;
    let footer = read_file_range(&segment.file, segment.file_len, entries_end, footer_end)?;
    let stored_footer_checksum = u32::from_le_bytes(footer[0..4].try_into().expect("len=4"));
    let calc_footer_checksum = adler32_rfc1950(&entries_bytes);
    if stored_footer_checksum != calc_footer_checksum {
        return Err(Error::Corrupt(
            "EWF2 sector table footer checksum mismatch".to_string(),
        ));
    }

    let mut entries: Vec<Ewf2TableEntry> = Vec::with_capacity(number_of_entries as usize);
    for chunk in entries_bytes.as_chunks::<EWF2_TABLE_ENTRY_SIZE>().0 {
        let offset_raw: [u8; 8] = chunk[0..8].try_into().expect("len=8");
        let size = u32::from_le_bytes(chunk[8..12].try_into().expect("len=4"));
        let flags_raw = u32::from_le_bytes(chunk[12..16].try_into().expect("len=4"));
        let flags = Ewf2ChunkDataFlags::from_raw(flags_raw);
        entries.push(Ewf2TableEntry {
            offset_raw,
            size,
            flags,
        });
    }

    Ok((first_chunk, entries))
}

impl Ewf1Reader {
    /// Opens an existing EWF image set.
    ///
    /// For EWF1 this will discover sibling segment files using the naming schema described in the
    /// libewf EWF specification (e.g. `.E01`..`.E99` then `.EAA`..`.ZZZ`), starting at segment 1.
    fn open(path: &Path) -> Result<Self> {
        // Read enough of the file header to classify the image set and decide discovery rules.
        let first_file = File::open(path)?;
        let header = Ewf1FileHeader::parse(&first_file)?;

        match header.signature {
            EwfSignature::Ewf1Evf => Self::open_ewf1(path, header.segment_number),
            EwfSignature::Ewf1Lvf => Err(Error::Unsupported(
                "EWF-L01 (LVF) is not implemented yet (planned in LEF todo)".to_string(),
            )),
            EwfSignature::Ewf2Evf | EwfSignature::Ewf2Lef => Err(Error::Unsupported(
                "EWF2 (EVF2/LEF2) is not implemented yet (planned in EWF2 todo)".to_string(),
            )),
            EwfSignature::Unknown => Err(Error::Invalid("unsupported EWF signature".to_string())),
        }
    }

    /// Returns the logical length of the image set in bytes.
    pub fn len(&self) -> u64 {
        self.media_size
    }

    /// Returns the logical chunk size in bytes.
    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Returns the number of chunks in the logical media.
    pub fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    fn format(&self) -> EwfFormat {
        // Determine E01 vs S01 from the first segment file extension.
        // This mirrors how we choose the naming scheme on open.
        let Some(seg1) = self.segments.first() else {
            return EwfFormat::E01;
        };
        let ext = seg1
            .path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ext.starts_with('s') {
            EwfFormat::S01
        } else {
            EwfFormat::E01
        }
    }

    fn info(&self) -> EwfInfo {
        EwfInfo {
            format: self.format(),
            file_format: match self.format() {
                EwfFormat::S01 => EwfFileFormat::Smart,
                // For EWF-E01, libewf defaults to "EnCase 6".
                _ => EwfFileFormat::EnCase6,
            },
            media_size: self.media_size,
            chunk_size: self.chunk_size,
            chunk_count: self.chunk_count,
            segment_count: self.segments.len(),
            compression: EwfCompression::Zlib,
        }
    }

    fn image_metadata(&self) -> Result<crate::metadata::ImageMetadata> {
        use crate::metadata::{
            CompressionLevel, HeaderValues, ImageDigests, ImageMetadata, MediaType,
        };

        let first = self
            .segments
            .first()
            .ok_or_else(|| Error::Invalid("missing first segment".to_string()))?;
        let last = self
            .segments
            .last()
            .ok_or_else(|| Error::Invalid("missing last segment".to_string()))?;

        let first_sections =
            Ewf1SectionDescriptor::scan(&first.file, first.file_len, EWF1_FILE_HEADER_SIZE as u64)?;
        let last_sections =
            Ewf1SectionDescriptor::scan(&last.file, last.file_len, EWF1_FILE_HEADER_SIZE as u64)?;

        let header_desc = first_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Header));
        let header2_desc = first_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Header2));
        let xheader_desc = first_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::XHeader));

        let volume_desc = first_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Volume))
            .or_else(|| {
                first_sections
                    .iter()
                    .find(|s| matches!(s.section_type, Ewf1SectionType::Disk))
            })
            .or_else(|| {
                first_sections
                    .iter()
                    .find(|s| matches!(s.section_type, Ewf1SectionType::Data))
            })
            .ok_or_else(|| {
                Error::Invalid("missing required section `volume` (or `disk`/`data`)".to_string())
            })?;

        let volume_data = {
            let (start, end) = volume_desc.data_range()?;
            read_file_range(&first.file, first.file_len, start, end)?
        };
        let file_format = detect_ewf1_file_format(self.format(), &volume_data);
        let volume =
            ewf1_volume::Ewf1VolumeInfo::parse_from_volume_like_section_body(&volume_data)?;

        let mut header_values = HeaderValues::default();

        if let Some(desc) = header_desc {
            let compressed = {
                let (start, end) = desc.data_range()?;
                read_file_range(&first.file, first.file_len, start, end)?
            };
            let decompressed = zlib_decompress_all(&compressed)?;
            crate::ewf1::header::Ewf1HeaderAscii::new(&decompressed)
                .parse_into(&mut header_values)?;
        }

        if let Some(desc) = header2_desc {
            let compressed = {
                let (start, end) = desc.data_range()?;
                read_file_range(&first.file, first.file_len, start, end)?
            };
            let decompressed = zlib_decompress_all(&compressed)?;
            crate::ewf1::header::Ewf1Header2Utf16Le::new(&decompressed)
                .parse_into(&mut header_values)?;
        }

        // EWF-X (EWFX) optional XML header section (`xheader`), if present.
        // This is where libewf stores `acquiry_software` and `acquiry_software_version`.
        if let Some(desc) = xheader_desc {
            let compressed = {
                let (start, end) = desc.data_range()?;
                read_file_range(&first.file, first.file_len, start, end)?
            };
            let decompressed = zlib_decompress_all(&compressed)?;
            crate::ewf1::header::EwfxXHeaderXml::new(&decompressed)
                .parse_into(&mut header_values)?;
        }

        crate::ewf1::header::normalize_header_values(&mut header_values);

        // Digest/hash sections live (typically) in the last segment.
        let digest_desc = last_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Digest));
        let hash_desc = last_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Hash));

        let mut md5: Option<[u8; 16]> = None;
        let mut sha1: Option<[u8; 20]> = None;

        if let Some(desc) = digest_desc {
            let digest_data = {
                let (start, end) = desc.data_range()?;
                read_file_range(&last.file, last.file_len, start, end)?
            };
            if digest_data.len() >= 36 {
                let mut m = [0u8; 16];
                m.copy_from_slice(&digest_data[0..16]);
                md5 = Some(m);
                let mut s = [0u8; 20];
                s.copy_from_slice(&digest_data[16..36]);
                sha1 = Some(s);
            }
        } else if let Some(desc) = hash_desc {
            let hash_data = {
                let (start, end) = desc.data_range()?;
                read_file_range(&last.file, last.file_len, start, end)?
            };
            if hash_data.len() >= 16 {
                let mut m = [0u8; 16];
                m.copy_from_slice(&hash_data[0..16]);
                md5 = Some(m);
            }
        }

        // Session and error sections are optional and only show for optical media / read errors.
        let sessions = if let Some(desc) = last_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Session))
        {
            let data = {
                let (start, end) = desc.data_range()?;
                read_file_range(&last.file, last.file_len, start, end)?
            };
            Ewf1SessionSection::new(&data).runs(volume.number_of_sectors)?
        } else {
            Vec::new()
        };

        let acquisition_read_errors = if let Some(desc) = last_sections
            .iter()
            .find(|s| matches!(s.section_type, Ewf1SectionType::Error2))
        {
            let data = {
                let (start, end) = desc.data_range()?;
                read_file_range(&last.file, last.file_len, start, end)?
            };
            Ewf1Error2Section::new(&data).runs()?
        } else {
            Vec::new()
        };

        // NOTE: libewf exposes both “sessions” and “tracks”. The EWF spec documents only the
        // `session` section; for now we mirror it into tracks as well.
        let tracks = sessions.clone();

        let media_type = match volume.media_type {
            ewf1_volume::Ewf1MediaType::RemovableDisk => MediaType::RemovableDisk,
            ewf1_volume::Ewf1MediaType::FixedDisk => MediaType::FixedDisk,
            ewf1_volume::Ewf1MediaType::OpticalDisk => MediaType::OpticalDisk,
            ewf1_volume::Ewf1MediaType::SingleFiles => MediaType::SingleFiles,
            ewf1_volume::Ewf1MediaType::MemoryRam => MediaType::MemoryRam,
            ewf1_volume::Ewf1MediaType::Unknown(_) => MediaType::Unknown,
        };

        let compression_level = match volume.compression_level {
            ewf1_volume::Ewf1VolumeCompressionLevel::NoCompression => {
                CompressionLevel::NoCompression
            }
            ewf1_volume::Ewf1VolumeCompressionLevel::GoodFastCompression => {
                CompressionLevel::GoodFastCompression
            }
            ewf1_volume::Ewf1VolumeCompressionLevel::BestCompression => {
                CompressionLevel::BestCompression
            }
            ewf1_volume::Ewf1VolumeCompressionLevel::Unknown(_) => CompressionLevel::Unknown,
            ewf1_volume::Ewf1VolumeCompressionLevel::NotRecorded => CompressionLevel::NotRecorded,
        };

        Ok(ImageMetadata {
            format: self.format(),
            file_format,
            segment_paths: self.segments.iter().map(|s| s.path.clone()).collect(),
            segment_file_version: None,
            sectors_per_chunk: volume.sectors_per_chunk,
            error_granularity: volume.error_granularity,
            bytes_per_sector: volume.bytes_per_sector,
            number_of_sectors: volume.number_of_sectors,
            media_size: volume.media_size,
            media_type,
            is_physical: volume.is_physical,
            compression_method: EwfCompression::Zlib,
            compression_level,
            set_identifier: volume.set_identifier,
            header_values,
            digests: ImageDigests { md5, sha1 },
            sessions,
            tracks,
            acquisition_read_errors,
        })
    }

    fn verify(&self, opts: VerifyOptions) -> Result<()> {
        if opts.verify_section_md5 || opts.verify_sector_data_section_md5 {
            // EWF1 does not define section MD5 integrity hashes the way EWF2 does.
        }
        if opts.verify_chunks {
            // Decoding checks CHECKSUMED chunks and decompresses compressed ones.
            Chunks::new(self.media_size, self.chunk_size, &self.cache, &|i| {
                self.decode_chunk_at(i)
            })
            .verify()?;
        }
        Ok(())
    }

    /// Reads exactly `buf.len()` bytes from the logical image at `offset`.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        Chunks::new(self.media_size, self.chunk_size, &self.cache, &|i| {
            self.decode_chunk_at(i)
        })
        .read(offset, buf)
    }

    fn open_ewf1(path: &Path, hinted_segment_number: u16) -> Result<Self> {
        // Determine segment naming scheme from the file extension.
        // The EWF1 file header signature (EVF) does not distinguish EnCase (`.E01`) from SMART
        // (`.s01`) images, so we follow the format-specific naming schema based on the extension.
        let naming = EwfxNaming::from_path(path)?;
        let base_path = remove_extension(path);

        let segment_paths = discover_segment_paths(&base_path, naming)?;
        if segment_paths.is_empty() {
            return Err(Error::Invalid(format!(
                "no segment files found for `{}`",
                path.display()
            )));
        }

        // If the caller opened a non-first segment, we still expect to discover segment 1 and open
        // from there. `hinted_segment_number` is used only as a sanity check: the provided file
        // must be part of the discovered set.
        if hinted_segment_number == 0 {
            return Err(Error::Invalid("segment number 0 is invalid".to_string()));
        }

        // First pass: open files, validate headers, and parse section descriptors for each segment.
        let mut parsed: Vec<Ewf1SegmentParsed> = Vec::with_capacity(segment_paths.len());
        let mut any_table2 = false;

        for (i, seg_path) in segment_paths.iter().enumerate() {
            let expected_segment_number: u16 =
                u16::try_from(i.saturating_add(1)).map_err(|_| {
                    Error::Invalid("segment count overflow (too many segments)".to_string())
                })?;

            let file = File::open(seg_path)?;
            let file_len = file.metadata()?.len();

            let hdr = Ewf1FileHeader::parse(&file)?;
            if hdr.signature != EwfSignature::Ewf1Evf {
                return Err(Error::Invalid(format!(
                    "segment `{}` has unexpected signature: {hdr:?}",
                    seg_path.display()
                )));
            }
            if hdr.segment_number != expected_segment_number {
                return Err(Error::Invalid(format!(
                    "segment `{}` header segment_number mismatch: expected={expected_segment_number} got={}",
                    seg_path.display(),
                    hdr.segment_number
                )));
            }

            let sections =
                Ewf1SectionDescriptor::scan(&file, file_len, hdr.sections_start_offset())?;
            any_table2 |= sections
                .iter()
                .any(|s| matches!(s.section_type, Ewf1SectionType::Table2));

            parsed.push(Ewf1SegmentParsed {
                path: seg_path.clone(),
                file,
                file_len,
                segment_number: hdr.segment_number,
                sections,
            });
        }

        // Second pass: extract volume parameters and build chunk group mapping.
        let table_type = if any_table2 { "table2" } else { "table" };

        let volume = parsed
            .first()
            .ok_or_else(|| Error::Invalid("missing first segment".to_string()))
            .and_then(|first| parse_volume_like_section_v1(&first.file, &first.sections))?;

        let mut segments: Vec<Ewf1Segment> = Vec::with_capacity(parsed.len());
        let mut global_chunk_index: u64 = 0;

        for seg in parsed {
            let (chunk_groups, seg_chunk_count) = parse_chunk_groups_v1(
                &seg.file,
                seg.file_len,
                &seg.sections,
                table_type,
                global_chunk_index,
            )?;

            segments.push(Ewf1Segment {
                path: seg.path,
                file: seg.file,
                file_len: seg.file_len,
                segment_number: seg.segment_number,
                first_chunk_index: global_chunk_index,
                chunk_count: seg_chunk_count,
                chunk_groups,
            });

            global_chunk_index = global_chunk_index.saturating_add(seg_chunk_count);
        }

        if segments.is_empty() {
            return Err(Error::Invalid("no segments".to_string()));
        }

        // Global validation against volume parameters.
        let chunk_count = global_chunk_index;
        if volume.number_of_chunks as u64 != chunk_count {
            return Err(Error::Invalid(format!(
                "volume/table chunk count mismatch: volume={} table={chunk_count}",
                volume.number_of_chunks
            )));
        }

        let expected_chunks_from_media = div_ceil_u64(volume.media_size, volume.chunk_size as u64);
        if expected_chunks_from_media != chunk_count {
            return Err(Error::Invalid(format!(
                "media size/chunk size mismatch: media_size={} chunk_size={} expected_chunks={} table_chunks={}",
                volume.media_size, volume.chunk_size, expected_chunks_from_media, chunk_count
            )));
        }

        Ok(Self {
            media_size: volume.media_size,
            chunk_size: volume.chunk_size,
            chunk_count,
            segments,
            cache: Mutex::new(LruCache::new(chunk_cache_capacity(volume.chunk_size))),
        })
    }

    /// Decodes chunk `chunk_index` from its segment file, without the cache.
    fn decode_chunk_at(&self, chunk_index: u64) -> Result<Chunk> {
        if chunk_index >= self.chunk_count() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        let (segment, group, idx) = self.group_for_chunk(chunk_index)?;
        let (start, end, is_compressed) = chunk_range_v1(group, idx)?;
        check_stored_chunk_len(chunk_index, end - start, self.chunk_size)?;

        let slice = read_file_range(&segment.file, segment.file_len, start, end)?;
        let expected_len = expected_chunk_len(self.media_size, self.chunk_size, chunk_index);
        let data = decode_chunk_v1(&slice, is_compressed, self.chunk_size, expected_len)?;
        Ok(Chunk::Data(Arc::new(data)))
    }

    fn group_for_chunk(&self, chunk_index: u64) -> Result<(&Ewf1Segment, &Ewf1ChunkGroup, usize)> {
        // Find the last segment whose `first_chunk_index` is <= chunk_index.
        let pos = self
            .segments
            .partition_point(|s| s.first_chunk_index <= chunk_index);
        let seg_idx = pos
            .checked_sub(1)
            .ok_or_else(|| Error::Invalid("chunk index out of range".to_string()))?;
        let segment = &self.segments[seg_idx];

        // Find the last group whose `first_chunk_index` is <= chunk_index.
        let pos = segment
            .chunk_groups
            .partition_point(|g| g.first_chunk_index <= chunk_index);
        let group_idx = pos
            .checked_sub(1)
            .ok_or_else(|| Error::Invalid("chunk index out of range".to_string()))?;
        let group = &segment.chunk_groups[group_idx];

        let local_u64 = chunk_index.saturating_sub(group.first_chunk_index);
        let local = usize::try_from(local_u64)
            .map_err(|_| Error::Invalid("chunk index overflow".to_string()))?;
        if local >= group.chunk_entries.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        Ok((segment, group, local))
    }
}

// --- EWF1 parsing (file-backed) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EwfSignature {
    Ewf1Evf,
    Ewf1Lvf,
    Ewf2Evf,
    Ewf2Lef,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct Ewf1FileHeader {
    signature: EwfSignature,
    segment_number: u16,
}

impl Ewf1FileHeader {
    fn parse(file: &File) -> Result<Self> {
        let mut buf = [0u8; EWF1_FILE_HEADER_SIZE];
        read_exact_at(file, 0, &mut buf)?;

        let sig: [u8; 8] = buf[0..8].try_into().expect("len=8");
        let signature = if sig == EWF1_EVF_SIGNATURE {
            EwfSignature::Ewf1Evf
        } else if sig == EWF1_LVF_SIGNATURE {
            EwfSignature::Ewf1Lvf
        } else if sig == EWF2_EVF_SIGNATURE {
            EwfSignature::Ewf2Evf
        } else if sig == EWF2_LEF_SIGNATURE {
            EwfSignature::Ewf2Lef
        } else {
            EwfSignature::Unknown
        };

        if matches!(signature, EwfSignature::Unknown) {
            return Ok(Self {
                signature,
                segment_number: 0,
            });
        }

        // Field layout per libewf spec:
        // - byte 8 = 0x01 start of fields
        // - bytes 9..11 = segment number (LE u16)
        // - bytes 11..13 = 0x0000 end of fields
        let segment_number = u16::from_le_bytes(buf[9..11].try_into().expect("len=2"));

        Ok(Self {
            signature,
            segment_number,
        })
    }

    fn sections_start_offset(&self) -> u64 {
        // EWF1 sections start immediately after the fixed-size v1 file header.
        EWF1_FILE_HEADER_SIZE as u64
    }
}

#[derive(Debug, Clone, Copy)]
struct VolumeV1 {
    number_of_chunks: u32,
    chunk_size: usize,
    media_size: u64,
}

fn parse_volume_like_section_v1(
    file: &File,
    sections: &[Ewf1SectionDescriptor],
) -> Result<VolumeV1> {
    // Some writers store volume parameters in a `disk` section (not `volume`).
    // For multi-segment EWF1, non-first segments may contain a `data` section that mirrors volume.
    let volume_desc = sections
        .iter()
        .find(|s| {
            matches!(
                s.section_type,
                Ewf1SectionType::Volume | Ewf1SectionType::Disk | Ewf1SectionType::Data
            )
        })
        .ok_or_else(|| {
            Error::Invalid("missing required section `volume` (or `disk`/`data`)".to_string())
        })?;

    let (start, end) = volume_desc.data_range()?;
    if end <= start {
        return Err(Error::Invalid("invalid volume section range".to_string()));
    }
    let mut buf = [0u8; 24];
    read_exact_at(file, start, &mut buf)?;

    let number_of_chunks = u32::from_le_bytes(buf[4..8].try_into().expect("len=4"));
    let sectors_per_chunk = u32::from_le_bytes(buf[8..12].try_into().expect("len=4"));
    let bytes_per_sector = u32::from_le_bytes(buf[12..16].try_into().expect("len=4"));

    // NOTE: In EWF1 the sector count is 32-bit in older variants and 64-bit in newer ones.
    // Our current NTFS fixtures use the 64-bit encoding.
    let number_of_sectors = u64::from_le_bytes(buf[16..24].try_into().expect("len=8"));

    if number_of_chunks == 0 || sectors_per_chunk == 0 || bytes_per_sector == 0 {
        return Err(Error::Invalid("invalid volume parameters".to_string()));
    }

    let chunk_size = sectors_per_chunk
        .checked_mul(bytes_per_sector)
        .ok_or_else(|| Error::Invalid("chunk size overflow".to_string()))?
        as usize;

    let media_size = number_of_sectors
        .checked_mul(bytes_per_sector as u64)
        .ok_or_else(|| Error::Invalid("media size overflow".to_string()))?;

    Ok(VolumeV1 {
        number_of_chunks,
        chunk_size,
        media_size,
    })
}

#[derive(Debug, Clone)]
struct TableV1 {
    base_offset: u64,
    entries: Vec<u32>,
}

fn parse_table_section_v1(
    file: &File,
    file_len: u64,
    table_desc: &Ewf1SectionDescriptor,
) -> Result<TableV1> {
    let (data_start, data_end) = table_desc.data_range()?;
    if data_end > file_len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    let section_data_len = data_end.saturating_sub(data_start);
    if section_data_len < EWF1_TABLE_HEADER_SIZE as u64 {
        return Err(Error::Invalid("table header too small".to_string()));
    }

    let mut header = [0u8; EWF1_TABLE_HEADER_SIZE];
    read_exact_at(file, data_start, &mut header)?;

    let stored_header_checksum = u32::from_le_bytes(
        header[EWF1_TABLE_HEADER_SIZE - 4..]
            .try_into()
            .expect("len=4"),
    );
    let calculated_header_checksum = adler32_rfc1950(&header[..EWF1_TABLE_HEADER_SIZE - 4]);
    if stored_header_checksum != calculated_header_checksum {
        return Err(Error::Corrupt("table header checksum mismatch".to_string()));
    }

    let number_of_entries = u32::from_le_bytes(header[0..4].try_into().expect("len=4"));
    let base_offset = u64::from_le_bytes(header[8..16].try_into().expect("len=8"));

    if number_of_entries == 0 {
        return Err(Error::Invalid("table number_of_entries is 0".to_string()));
    }

    let entries_len = usize::try_from(number_of_entries)
        .map_err(|_| Error::Invalid("table entry count overflow".to_string()))?;
    let entries_bytes = entries_len
        .checked_mul(4)
        .ok_or_else(|| Error::Invalid("entries size overflow".to_string()))?;

    let entries_offset = data_start
        .checked_add(EWF1_TABLE_HEADER_SIZE as u64)
        .ok_or_else(|| Error::Invalid("entries offset overflow".to_string()))?;
    let entries_end = entries_offset
        .checked_add(entries_bytes as u64)
        .ok_or_else(|| Error::Invalid("entries end overflow".to_string()))?;

    if entries_end > data_end {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated table entries").into());
    }

    let mut entries_data = vec![0u8; entries_bytes];
    read_exact_at(file, entries_offset, &mut entries_data)?;

    let mut out = Vec::with_capacity(entries_len);
    for chunk in entries_data.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*chunk));
    }

    // Entries checksum (footer): immediately follows the entries.
    //
    // EnCase-style tables (EnCase 2 and later, FTK, linen, EWFX) end with it. The original EWF
    // and SMART (EWF-S01) formats have no footer: there the chunk data is stored inside the table
    // section and starts right after the entries. Tell the two apart by layout: the footer is
    // present when at least 4 bytes separate the entries from the first chunk stored in this
    // section, or from the end of the section when it stores no chunks.
    let first_chunk_in_section = out
        .iter()
        .map(|entry| base_offset.saturating_add(u64::from(entry & 0x7fff_ffff)))
        .filter(|offset| (entries_end..data_end).contains(offset))
        .min();
    let footer_room = first_chunk_in_section
        .unwrap_or(data_end)
        .saturating_sub(entries_end);
    if footer_room >= 4 {
        let mut footer = [0u8; 4];
        read_exact_at(file, entries_end, &mut footer)?;
        let stored_entries_checksum = u32::from_le_bytes(footer);
        let calculated_entries_checksum = adler32_rfc1950(&entries_data);
        if stored_entries_checksum != calculated_entries_checksum {
            return Err(Error::Corrupt(
                "table entries checksum mismatch".to_string(),
            ));
        }
    }

    Ok(TableV1 {
        base_offset,
        entries: out,
    })
}

fn parse_chunk_groups_v1(
    file: &File,
    file_len: u64,
    sections: &[Ewf1SectionDescriptor],
    table_type: &str,
    segment_first_chunk_index: u64,
) -> Result<(Vec<Ewf1ChunkGroup>, u64)> {
    let mut chunk_groups: Vec<Ewf1ChunkGroup> = Vec::new();
    let mut chunk_count: u64 = 0;
    let mut pending_sectors_end: Option<u64> = None;

    for desc in sections {
        match &desc.section_type {
            // Chunk data section. The table that follows describes offsets into this region.
            Ewf1SectionType::Sectors | Ewf1SectionType::Sector => {
                let end = desc.start_offset.saturating_add(desc.size);
                pending_sectors_end = Some(end);
            }
            _ if desc.section_type.as_str() == table_type => {
                let table = parse_table_section_v1(file, file_len, desc)?;
                if table.entries.is_empty() {
                    return Err(Error::Invalid("table has no entries".to_string()));
                }

                let last_entry = *table.entries.last().expect("non-empty");
                let chunk_data_end = match pending_sectors_end.take() {
                    Some(end) => end,
                    None => compute_chunk_data_end_offset_v1(desc, table.base_offset, last_entry)?,
                };

                if chunk_data_end > file_len {
                    return Err(Error::Invalid("chunk data end out of bounds".to_string()));
                }

                let entries_len_u64 = u64::try_from(table.entries.len())
                    .map_err(|_| Error::Invalid("table entry count overflow".to_string()))?;

                chunk_groups.push(Ewf1ChunkGroup {
                    first_chunk_index: segment_first_chunk_index.saturating_add(chunk_count),
                    chunk_base: table.base_offset,
                    chunk_entries: table.entries,
                    chunk_data_end,
                });

                chunk_count = chunk_count.saturating_add(entries_len_u64);
            }
            _ => {}
        }
    }

    if chunk_groups.is_empty() {
        return Err(Error::Invalid(format!("no `{table_type}` sections found")));
    }

    Ok((chunk_groups, chunk_count))
}

/// Returns how many bytes of chunk `chunk_index` hold media data.
///
/// Every chunk is `chunk_size` bytes except the last one, which is shorter when the media size is
/// not a multiple of the chunk size (libewf stores only the sectors that exist).
///
/// A chunk that starts at or past the end of the media holds no media bytes at all. The readers
/// never ask for one (the chunk count is checked against the media size when an image is
/// opened); should one be asked for, it is held to a full chunk rather than to nothing, so that
/// a truncated chunk cannot pass as valid.
pub(crate) fn expected_chunk_len(media_size: u64, chunk_size: usize, chunk_index: u64) -> usize {
    let chunk_start = chunk_index.saturating_mul(chunk_size as u64);
    match media_size.checked_sub(chunk_start) {
        Some(remaining) if remaining > 0 => {
            usize::try_from(remaining).map_or(chunk_size, |r| r.min(chunk_size))
        }
        _ => chunk_size,
    }
}

/// A decoded chunk, shared between the cache and the reads that use it.
///
/// A chunk is kept as the media bytes it decodes to, which may be fewer than the chunk size (a
/// short last chunk). The rest of the chunk reads as zeros. The volume section can claim a
/// much larger chunk than the file contains.
#[derive(Debug, Clone)]
enum Chunk {
    /// Share the decoder's allocation with the cache without copying its bytes.
    Data(Arc<Vec<u8>>),
    /// A chunk that repeats an 8-byte pattern (EWF2 pattern fill).
    Pattern([u8; 8]),
}

impl Chunk {
    /// Copies `buf.len()` bytes of the chunk into `buf`, starting `within` bytes into it.
    fn copy_to(&self, within: usize, buf: &mut [u8]) {
        match self {
            Chunk::Data(data) => {
                let available = data.get(within..).unwrap_or(&[]);
                let take = available.len().min(buf.len());
                buf[..take].copy_from_slice(&available[..take]);
                buf[take..].fill(0);
            }
            Chunk::Pattern(pattern) => copy_pattern(pattern, within, buf),
        }
    }
}

/// Copies the bytes of a chunk that repeats `pattern`.
fn copy_pattern(pattern: &[u8; 8], within: usize, buf: &mut [u8]) {
    let mut rotated = *pattern;
    rotated.rotate_left(within % 8);
    let (eights, rest) = buf.as_chunks_mut::<8>();
    eights.fill(rotated);
    let n = rest.len();
    rest.copy_from_slice(&rotated[..n]);
}

/// The chunks that a reader has decoded, keyed by chunk index, the most recently used last.
type ChunkCache = Mutex<LruCache<u64, Chunk>>;

/// Upper bound on the decoded bytes that a read holds beyond the chunk cache: a longer read
/// proceeds one window of chunks at a time.
const WINDOW_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on the chunks in a window, so that an image of tiny chunks keeps windows small.
const WINDOW_CHUNKS: usize = 4096;
/// Each thread that a window decodes on gets at least this many bytes of chunks to decode, so
/// a window that must decode less than twice this decodes on the calling thread.
const PARALLEL_MIN_BYTES: usize = 64 * 1024;
/// Upper bound on the threads that one window decodes on.
const MAX_DECODE_THREADS: usize = 16;

/// Upper bound on the bytes that a chunk of `chunk_size` bytes is stored in: the chunk and its
/// 4-byte checksum, or the chunk compressed, which zlib's worst case makes about
/// `chunk_size / 3200 + 13` bytes longer and bzip2's `chunk_size / 100 + 600`. Images written by
/// libewf and EnCase need at most `chunk_size + 11`.
fn max_stored_chunk_len(chunk_size: usize) -> u64 {
    let chunk_size = chunk_size as u64;
    chunk_size
        .saturating_add(chunk_size / 64)
        .saturating_add(1024)
}

/// Fails when chunk `chunk_index` claims to be stored in more bytes than a chunk can need, before
/// those bytes are read into memory.
fn check_stored_chunk_len(chunk_index: u64, stored_len: u64, chunk_size: usize) -> Result<()> {
    let max = max_stored_chunk_len(chunk_size);
    if stored_len > max {
        return Err(Error::Invalid(format!(
            "chunk {chunk_index} is stored in {stored_len} bytes, more than a chunk of \
             {chunk_size} bytes can need ({max})"
        )));
    }
    Ok(())
}

/// How many chunks of `chunk_size` bytes a window holds.
fn window_chunks(chunk_size: usize) -> usize {
    (WINDOW_BYTES / chunk_size).clamp(1, WINDOW_CHUNKS)
}

/// Every reader draws helpers from the same budget. The caller always decodes too.
/// The counter shares no chunk data, so relaxed ordering is enough.
static SPARE: LazyLock<AtomicUsize> = LazyLock::new(|| {
    AtomicUsize::new(std::thread::available_parallelism().map_or(0, |n| n.get() - 1))
});

/// A window holds these slots until all of its helpers have joined, even on an error.
struct Helpers<'a> {
    spare: &'a AtomicUsize,
    count: usize,
}

impl Drop for Helpers<'_> {
    fn drop(&mut self) {
        self.spare.fetch_add(self.count, Ordering::Relaxed);
    }
}

/// The chunks of a reader's media, read through its cache.
struct Chunks<'a> {
    media_len: u64,
    chunk_size: usize,
    cache: &'a ChunkCache,
    /// Decodes a chunk from the image files, without the cache.
    decode: &'a (dyn Fn(u64) -> Result<Chunk> + Sync),
    window_chunks: usize,
    parallel_min_bytes: usize,
    /// Tests use an isolated budget so they can exercise saturation on any host.
    spare: Option<AtomicUsize>,
}

/// One chunk of a window: where its bytes go, and the chunk if the cache has it.
struct Piece<'b> {
    index: u64,
    within: usize,
    out: &'b mut [u8],
    cached: Option<Chunk>,
}

/// What decoding some of the pieces of a window gave: the chunks to cache, and the error of the
/// lowest-offset chunk that failed.
#[derive(Default)]
struct Decoding {
    keep: Vec<(u64, Chunk)>,
    error: Option<(u64, Error)>,
}

impl<'a> Chunks<'a> {
    fn new(
        media_len: u64,
        chunk_size: usize,
        cache: &'a ChunkCache,
        decode: &'a (dyn Fn(u64) -> Result<Chunk> + Sync),
    ) -> Self {
        Self {
            media_len,
            chunk_size,
            cache,
            decode,
            window_chunks: window_chunks(chunk_size),
            parallel_min_bytes: PARALLEL_MIN_BYTES,
            spare: None,
        }
    }

    /// Reads `buf.len()` bytes at `offset`.
    ///
    /// The read proceeds one window of chunks at a time. It looks the window up in the cache,
    /// decodes the chunks that the cache does not have, on several threads when they are large
    /// enough, and copies each chunk into `buf` on the thread that decoded it. It gives the same
    /// bytes as decoding the chunks one after the other, or the error of the lowest-offset chunk
    /// that fails. It then caches, in offset order, as many of the chunks before that one as the
    /// cache holds, so that the last of them is the most recently used.
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= self.media_len)
            .ok_or_else(|| Error::from(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
        if buf.is_empty() {
            return Ok(());
        }
        let size = self.chunk_size as u64;
        let first = offset / size;
        let last = (end - 1) / size;
        if first == last {
            return self.read_within_chunk(first, (offset % size) as usize, buf);
        }
        let mut rest = buf;
        let mut cur = offset;
        while cur < end {
            let left = (last - cur / size + 1).min(self.window_chunks as u64) as usize;
            let mut window = Vec::with_capacity(left);
            while window.len() < left {
                let within = (cur % size) as usize;
                let take = rest.len().min(self.chunk_size - within);
                let (out, tail) = std::mem::take(&mut rest).split_at_mut(take);
                window.push(Piece {
                    index: cur / size,
                    within,
                    out,
                    cached: None,
                });
                rest = tail;
                cur += take as u64;
            }
            self.read_window(window)?;
        }
        Ok(())
    }

    /// Reads `buf.len()` bytes `within` bytes into chunk `index`.
    fn read_within_chunk(&self, index: u64, within: usize, buf: &mut [u8]) -> Result<()> {
        let hit = self.cache.lock().expect("poisoned").get(&index).cloned();
        if let Some(chunk) = hit {
            chunk.copy_to(within, buf);
            return Ok(());
        }
        let chunk = (self.decode)(index)?;
        chunk.copy_to(within, buf);
        self.cache.lock().expect("poisoned").put(index, chunk);
        Ok(())
    }

    /// Decodes every chunk, without the cache: `Ok` when all of them decode, or the error of
    /// the lowest-offset chunk that fails.
    fn verify(&self) -> Result<()> {
        let count = self.media_len.div_ceil(self.chunk_size as u64);
        let mut start = 0u64;
        while start < count {
            let end = count.min(start + self.window_chunks as u64);
            let window: Vec<Piece> = (start..end)
                .map(|index| Piece {
                    index,
                    within: 0,
                    out: &mut [],
                    cached: None,
                })
                .collect();
            let decoding = self.decode_window(window, u64::MAX);
            if let Some((_, e)) = decoding.error {
                return Err(e);
            }
            start = end;
        }
        Ok(())
    }

    fn read_window(&self, mut window: Vec<Piece<'_>>) -> Result<()> {
        let capacity = {
            let mut cache = self.cache.lock().expect("poisoned");
            for piece in &mut window {
                piece.cached = cache.get(&piece.index).cloned();
            }
            cache.cap().get() as u64
        };
        if window.iter().all(|piece| piece.cached.is_some()) {
            // Looking the chunks up in order already made the last the most recently used.
            for piece in window {
                if let Some(chunk) = &piece.cached {
                    chunk.copy_to(piece.within, piece.out);
                }
            }
            return Ok(());
        }
        let first = window.first().map_or(0, |piece| piece.index);
        let last = window.last().map_or(0, |piece| piece.index);
        let keep_from = (last + 1).saturating_sub(capacity);
        let mut decoding = self.decode_window(window, keep_from);
        decoding.keep.sort_unstable_by_key(|(index, _)| *index);

        // After a failure, cache the chunks just before the failing one instead. Those below
        // `keep_from` were not kept, so that a window does not hold every chunk it decodes:
        // decode them again.
        if let Some((bad, _)) = &decoding.error {
            let bad = *bad;
            decoding.keep.retain(|(index, _)| *index < bad);
            let from = bad.saturating_sub(capacity).max(first);
            let mut before = Vec::new();
            for index in from..keep_from.min(bad) {
                match (self.decode)(index) {
                    Ok(chunk) => before.push((index, chunk)),
                    Err(_) => break,
                }
            }
            before.append(&mut decoding.keep);
            decoding.keep = before;
        }

        let mut cache = self.cache.lock().expect("poisoned");
        for (index, chunk) in decoding.keep {
            cache.put(index, chunk);
        }
        drop(cache);
        decoding.error.map_or(Ok(()), |(_, e)| Err(e))
    }

    /// Take only the helper slots available now. Leave at least one chunk and
    /// `parallel_min_bytes` of work per thread, including the calling thread.
    fn reserve_helpers(&self, misses: usize) -> Option<Helpers<'_>> {
        let by_work = misses.saturating_mul(self.chunk_size) / self.parallel_min_bytes.max(1);
        let threads = by_work.min(misses).min(MAX_DECODE_THREADS);
        if threads < 2 {
            return None;
        }
        let requested = threads - 1;
        let spare = self.spare.as_ref().unwrap_or(&SPARE);
        let available = spare.load(Ordering::Relaxed);
        let count = available.min(requested);
        if count == 0 {
            return None;
        }
        // If another caller took the slots first, do the work here instead of waiting.
        spare
            .compare_exchange(
                available,
                available - count,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .ok()?;
        Some(Helpers { spare, count })
    }

    /// Decodes the pieces of `window` that are not cached and copies every piece, on several
    /// threads when the chunks to decode are large enough. Keeps the chunks from `keep_from` on.
    fn decode_window(&self, window: Vec<Piece<'_>>, keep_from: u64) -> Decoding {
        let misses = window.iter().filter(|piece| piece.cached.is_none()).count();
        let Some(helpers) = self.reserve_helpers(misses) else {
            return self.decode_pieces(window, keep_from);
        };

        // The threads take the pieces in offset order from one queue. A thread stops at its
        // first error, and every thread stops taking pieces then: those left are all after it.
        let queue = Mutex::new(window.into_iter());
        let failed = AtomicBool::new(false);
        let work = || {
            let next = || {
                if failed.load(Ordering::Relaxed) {
                    return None;
                }
                queue.lock().expect("poisoned").next()
            };
            let decoding = self.decode_pieces(std::iter::from_fn(next), keep_from);
            if decoding.error.is_some() {
                failed.store(true, Ordering::Relaxed);
            }
            decoding
        };
        std::thread::scope(|scope| {
            // A thread that the system refuses is one fewer to share the work: the calling
            // thread takes pieces until the queue is empty in any case.
            let others: Vec<_> = (0..helpers.count)
                .map_while(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
                .collect();
            let mut decoding = work();
            for other in others {
                let other = other
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                decoding.keep.extend(other.keep);
                if let Some((index, e)) = other.error
                    && decoding
                        .error
                        .as_ref()
                        .is_none_or(|(first, _)| index < *first)
                {
                    decoding.error = Some((index, e));
                }
            }
            decoding
        })
    }

    /// Decodes and copies `pieces`, in order, up to the first that fails.
    fn decode_pieces<'b>(
        &self,
        pieces: impl IntoIterator<Item = Piece<'b>>,
        keep_from: u64,
    ) -> Decoding {
        let mut decoding = Decoding::default();
        for piece in pieces {
            let chunk = piece.cached.map_or_else(|| (self.decode)(piece.index), Ok);
            match chunk {
                Ok(chunk) => {
                    chunk.copy_to(piece.within, piece.out);
                    if piece.index >= keep_from {
                        decoding.keep.push((piece.index, chunk));
                    }
                }
                Err(e) => {
                    decoding.error = Some((piece.index, e));
                    break;
                }
            }
        }
        decoding
    }
}

/// How many decoded chunks a reader keeps: up to 256, less when the chunks are so large that
/// this would hold more than [`CHUNK_CACHE_BYTES`].
fn chunk_cache_capacity(chunk_size: usize) -> NonZeroUsize {
    let chunks = (CHUNK_CACHE_BYTES / chunk_size.max(1)).clamp(1, 256);
    NonZeroUsize::new(chunks).expect("clamped to at least 1")
}

/// Memory budget of a reader's decoded chunk cache.
const CHUNK_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Inflates the zlib stream of a compressed chunk.
///
/// Returns the bytes the stream decodes to, at most `chunk_size` and at least `expected_len`.
/// Reserve at most 32 KiB, enough for a typical E01 chunk. Larger buffers grow only as
/// the stream produces bytes, whatever chunk size the volume header claims.
fn inflate_chunk(compressed: &[u8], chunk_size: usize, expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len.min(32 * 1024));
    ZlibDecoder::new(compressed)
        .take(chunk_size as u64)
        .read_to_end(&mut out)?;
    if out.len() < expected_len {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short compressed chunk").into());
    }
    // A growing Vec can reserve more than a chunk. The cache now retains this
    // buffer, so discard excess capacity beyond the size its budget accounts for.
    if out.capacity() > chunk_size {
        out.shrink_to_fit();
    }
    Ok(out)
}

/// Decodes one stored EWF1 chunk into the media bytes it holds.
///
/// `expected_len` is the number of media bytes the chunk must hold, see [`expected_chunk_len`].
/// The result is at least that long and at most `chunk_size`; whatever a short last chunk does
/// not hold reads as zeros.
pub(crate) fn decode_chunk_v1(
    stored: &[u8],
    is_compressed: bool,
    chunk_size: usize,
    expected_len: usize,
) -> Result<Vec<u8>> {
    if is_compressed {
        // Compressed chunks contain a zlib stream that expands to the chunk's media bytes.
        // (EWF1 uses zlib/deflate for chunk compression.)
        return inflate_chunk(stored, chunk_size, expected_len);
    }

    // Uncompressed chunks are stored as: [chunk bytes][u32 adler32 checksum]. The chunk bytes are
    // `chunk_size` long, except for a short last chunk.
    let data_len = if stored.len() >= chunk_size.saturating_add(4) {
        chunk_size
    } else {
        stored.len().saturating_sub(4)
    };
    if stored.len() < 4 || data_len < expected_len {
        return Err(
            io::Error::new(io::ErrorKind::UnexpectedEof, "short uncompressed chunk").into(),
        );
    }

    let data_part = &stored[..data_len];
    let checksum_part = &stored[data_len..data_len + 4];
    let stored_checksum = u32::from_le_bytes(checksum_part.try_into().expect("len=4"));
    if stored_checksum != adler32_rfc1950(data_part) {
        return Err(Error::Corrupt(
            "uncompressed chunk checksum mismatch".to_string(),
        ));
    }
    Ok(data_part.to_vec())
}

fn chunk_range_v1(group: &Ewf1ChunkGroup, idx: usize) -> Result<(u64, u64, bool)> {
    let current = group
        .chunk_entries
        .get(idx)
        .copied()
        .ok_or_else(|| Error::Invalid("chunk entry index out of range".to_string()))?;
    let next = group.chunk_entries.get(idx + 1).copied();

    let is_compressed = (current >> 31) != 0;
    let current_off = current & 0x7fff_ffff;

    let start = group.chunk_base.saturating_add(current_off as u64);

    let end = if let Some(next) = next {
        let next_off = next & 0x7fff_ffff;

        // libewf: if next_off < current_off, compute size from the *stored* (unmasked) next entry.
        let size = if next_off < current_off {
            if next < current_off {
                return Err(Error::Invalid("table offsets out of order".to_string()));
            }
            (next - current_off) as u64
        } else {
            (next_off - current_off) as u64
        };

        start
            .checked_add(size)
            .ok_or_else(|| Error::Invalid("chunk end overflow".to_string()))?
    } else {
        // There is no indication how large the last chunk is. It is derived from the offset of
        // the next section, following libewf v1 behavior.
        group.chunk_data_end
    };

    if end <= start {
        return Err(Error::Invalid("invalid chunk range".to_string()));
    }

    Ok((start, end, is_compressed))
}

fn compute_chunk_data_end_offset_v1(
    table_desc: &Ewf1SectionDescriptor,
    base_offset: u64,
    last_entry: u32,
) -> Result<u64> {
    let last_chunk_data_offset = base_offset.saturating_add((last_entry & 0x7fff_ffff) as u64);

    let end = if matches!(table_desc.section_type, Ewf1SectionType::Table2) {
        // libewf: For table2 the chunk data is stored 2 sections before the table2 section.
        table_desc.start_offset.saturating_sub(table_desc.size)
    } else if last_chunk_data_offset < table_desc.start_offset {
        // Chunk data stored before the table section.
        table_desc.start_offset
    } else {
        // Chunk data stored inside the table section.
        table_desc.start_offset.saturating_add(table_desc.size)
    };

    if end <= last_chunk_data_offset {
        return Err(Error::Invalid(
            "last chunk end offset out of bounds".to_string(),
        ));
    }

    Ok(end)
}

// --- Segment discovery (EWF2 naming schema) ---

#[derive(Debug, Clone, Copy)]
struct Ewf2Naming {
    first_character: char,
    additional_characters: char,
    maximum_number_of_segments: u32,
}

impl Ewf2Naming {
    fn from_path(path: &Path, kind: Ewf2Kind) -> Result<Self> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();

        let default_first = match kind {
            Ewf2Kind::Ex01 => 'E',
            Ewf2Kind::Lx01 => 'L',
        };

        let first = ext.chars().next().unwrap_or(default_first);
        let additional = if first.is_ascii_uppercase() { 'A' } else { 'a' };

        Ok(Self {
            first_character: first,
            additional_characters: additional,
            maximum_number_of_segments: 2127, // libewf supports up to .EzZZ / .LzZZ
        })
    }

    fn extension_for_segment(&self, segment_number: u32) -> Result<String> {
        if segment_number == 0 || segment_number > self.maximum_number_of_segments {
            return Err(Error::Invalid(format!(
                "segment number {segment_number} out of bounds"
            )));
        }

        let mut out = [0u8; 4];
        out[0] = self.first_character as u8;

        if segment_number <= 99 {
            out[1] = b'x';
            out[3] = b'0' + (segment_number % 10) as u8;
            out[2] = b'0' + (segment_number / 10) as u8;
        } else {
            let mut n = segment_number.saturating_sub(100);
            let hi = n / (26 * 26);
            n %= 26 * 26;

            let second = b'x'.saturating_add(hi as u8);
            if second > b'z' {
                return Err(Error::Unsupported(
                    "more than 2127 segments are not supported".to_string(),
                ));
            }
            out[1] = second;
            out[2] = (self.additional_characters as u8) + ((n / 26) as u8);
            out[3] = (self.additional_characters as u8) + ((n % 26) as u8);
        }

        Ok(String::from_utf8_lossy(&out).to_string())
    }
}

fn discover_segment_paths_ewf2(base_path: &Path, naming: Ewf2Naming) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for seg in 1..=naming.maximum_number_of_segments {
        let ext = naming.extension_for_segment(seg)?;
        let candidate = base_path.with_extension(ext);
        if candidate.exists() {
            out.push(candidate);
        } else {
            break;
        }
    }
    Ok(out)
}

// --- Segment discovery (EWF1 naming schema) ---

#[derive(Debug, Clone, Copy)]
struct EwfxNaming {
    first_character: char,
    additional_characters: char,
    maximum_number_of_segments: u32,
}

impl EwfxNaming {
    fn from_path(path: &Path) -> Result<Self> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let Some(first) = ext.chars().next() else {
            // Default to EnCase E01 naming.
            return Ok(Self {
                first_character: 'E',
                additional_characters: 'A',
                maximum_number_of_segments: 14971,
            });
        };

        // Follow the libewf naming rules:
        // - EWF1 EnCase: `.E01`..`.E99` then `.EAA`..`.ZZZ` (max 14971)
        // - EWF1 SMART:  `.s01`..`.s99` then `.saa`..`.zzz` (max 5507)
        let is_smart = first.eq_ignore_ascii_case(&'s');
        let additional = if first.is_ascii_uppercase() { 'A' } else { 'a' };
        Ok(Self {
            first_character: first,
            additional_characters: additional,
            maximum_number_of_segments: if is_smart { 5507 } else { 14971 },
        })
    }

    fn extension_for_segment(&self, mut segment_number: u32) -> Result<String> {
        if segment_number == 0 || segment_number > self.maximum_number_of_segments {
            return Err(Error::Invalid(format!(
                "segment number {segment_number} out of bounds"
            )));
        }

        let mut out = [0u8; 3];
        out[0] = self.first_character as u8;

        if segment_number <= 99 {
            out[2] = b'0' + (segment_number % 10) as u8;
            out[1] = b'0' + (segment_number / 10) as u8;
        } else {
            segment_number -= 100;

            out[2] = (self.additional_characters as u8) + (segment_number % 26) as u8;
            segment_number /= 26;

            out[1] = (self.additional_characters as u8) + (segment_number % 26) as u8;
            segment_number /= 26;

            // For EWF1 the first extension character increases from E..Z (or s..z).
            if segment_number > 25 {
                return Err(Error::Unsupported(
                    "more than 14971 segments are not supported".to_string(),
                ));
            }
            out[0] = out[0].saturating_add(segment_number as u8);
        }

        Ok(String::from_utf8_lossy(&out).to_string())
    }
}

fn remove_extension(path: &Path) -> PathBuf {
    let mut base = path.to_path_buf();
    base.set_extension("");
    base
}

fn discover_segment_paths(base_path: &Path, naming: EwfxNaming) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for seg in 1..=naming.maximum_number_of_segments {
        let ext = naming.extension_for_segment(seg)?;
        let candidate = base_path.with_extension(ext);
        if candidate.exists() {
            out.push(candidate);
        } else {
            break;
        }
    }
    Ok(out)
}

// --- File IO helpers ---

fn md5_file_range(file: &File, file_len: u64, start: u64, len: u64) -> Result<[u8; 16]> {
    if start >= file_len {
        return Err(Error::Invalid("file range out of bounds".to_string()));
    }
    let end = start
        .checked_add(len)
        .ok_or_else(|| Error::Invalid("range length overflow".to_string()))?;
    if end > file_len {
        return Err(Error::Invalid("file range out of bounds".to_string()));
    }

    let mut h = Md5::new();
    let mut off: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];

    while off < len {
        let remaining = (len - off) as usize;
        let take = remaining.min(buf.len());
        let slice = &mut buf[..take];
        read_exact_at(file, start.saturating_add(off), slice)?;
        h.update(slice);
        off = off.saturating_add(take as u64);
    }

    Ok(h.finalize().into())
}

fn div_ceil_u64(a: u64, b: u64) -> u64 {
    if b == 0 {
        return 0;
    }
    a / b + u64::from(!a.is_multiple_of(b))
}

#[derive(Debug)]
struct Ewf1SegmentParsed {
    path: PathBuf,
    file: File,
    file_len: u64,
    segment_number: u16,
    sections: Vec<Ewf1SectionDescriptor>,
}

// === Logical evidence (EWF-L01 / EWF2-Lx01) ===
//
// These formats store *logical* file evidence rather than a block device image. The segment set
// still contains a chunked "media data" stream (addressable by offset), plus a serialized file tree
// (EnCase 7 style) that maps file entries to extents within that stream.

/// A contiguous extent within the logical evidence "media data" stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LefExtent {
    /// Offset (in bytes) relative to the start of the media data stream.
    pub offset: u64,
    /// Extent length (in bytes).
    pub size: u64,
}

/// A logical evidence entry (file or directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LefEntry {
    /// Normalized path using `/` separators.
    pub path: String,
    pub is_dir: bool,
    /// Logical file size (0 for directories).
    pub size: u64,
    /// Data extents (empty for directories).
    pub extents: Vec<LefExtent>,
    /// File identifier (e.g. “inode” / metadata address), if present in the serialized tree.
    ///
    /// Note: some LEF encoders do not provide stable identifiers; in those cases this is `None`.
    pub file_identifier: Option<u64>,
    /// Access time (seconds since Unix epoch), if present in the serialized tree.
    pub access_time: Option<i64>,
    /// Modification time (seconds since Unix epoch), if present in the serialized tree.
    pub modification_time: Option<i64>,
    /// Entry modification (metadata change) time (seconds since Unix epoch), if present.
    pub entry_modification_time: Option<i64>,
    /// Creation time (seconds since Unix epoch), if present in the serialized tree.
    pub creation_time: Option<i64>,
}

#[derive(Debug)]
pub struct LefReader {
    inner: LefInner,
}

#[derive(Debug)]
enum LefInner {
    L01(LefL01),
    Lx01(LefLx01),
}

#[derive(Debug)]
struct LefL01 {
    media: Ewf1Reader,
    entries: Vec<LefEntry>,
}

#[derive(Debug)]
struct LefLx01 {
    media: Ewf2Reader,
    entries: Vec<LefEntry>,
}

impl LefReader {
    /// Opens an EWF logical evidence set (`.L01` / `.Lx01`) and parses its file tree.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let mut sig = [0u8; 8];
        file.read_exact(&mut sig)?;

        if sig == ADCRYPT_SIGNATURE {
            return Err(Error::Unsupported(
                "AccessData AD encryption container (ADCRYPT) is not supported".to_string(),
            ));
        }
        if is_related_adcrypt_set(path)? {
            return Err(Error::Unsupported(
                "AccessData AD encryption container (ADCRYPT) is not supported".to_string(),
            ));
        }

        if sig == EWF1_LVF_SIGNATURE {
            return Ok(Self {
                inner: LefInner::L01(open_l01(path)?),
            });
        }

        if sig == EWF2_LEF_SIGNATURE {
            return Ok(Self {
                inner: LefInner::Lx01(open_lx01(path)?),
            });
        }

        Err(Error::Invalid("unsupported LEF signature".to_string()))
    }

    pub fn entries(&self) -> &[LefEntry] {
        match &self.inner {
            LefInner::L01(r) => &r.entries,
            LefInner::Lx01(r) => &r.entries,
        }
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let want = normalize_lef_path(path);
        let entry = self
            .entries()
            .iter()
            .find(|e| e.path == want && !e.is_dir)
            .ok_or_else(|| Error::Invalid(format!("file not found in LEF: `{path}`")))?;
        self.read_entry(entry)
    }

    pub fn read_entry(&self, entry: &LefEntry) -> Result<Vec<u8>> {
        if entry.is_dir {
            return Err(Error::Invalid("cannot read directory entry".to_string()));
        }
        if entry.size > usize::MAX as u64 {
            return Err(Error::Invalid(
                "file too large for in-memory read".to_string(),
            ));
        }
        if entry.extents.is_empty() && entry.size != 0 {
            return Err(Error::Invalid("file has no data extents".to_string()));
        }

        let mut out = vec![0u8; entry.size as usize];
        let mut written: u64 = 0;

        for ext in &entry.extents {
            if written >= entry.size {
                break;
            }
            let take = (entry.size - written).min(ext.size);
            let start = written as usize;
            let end = start + (take as usize);

            match &self.inner {
                LefInner::L01(r) => r.media.read_exact_at(ext.offset, &mut out[start..end])?,
                LefInner::Lx01(r) => r.media.read_exact_at(ext.offset, &mut out[start..end])?,
            }
            written = written.saturating_add(take);
        }

        if written != entry.size {
            return Err(Error::Invalid(
                "file extents do not cover file size".to_string(),
            ));
        }

        Ok(out)
    }
}

fn is_related_adcrypt_set(path: &Path) -> Result<bool> {
    let base = remove_extension(path);
    let candidates = [
        "E01", "e01", "s01", "S01", "Ex01", "ex01", "L01", "l01", "Lx01", "lx01",
    ];
    for ext in candidates {
        let p = base.with_extension(ext);
        if !p.exists() {
            continue;
        }
        let f = File::open(&p)?;
        let mut sig = [0u8; 8];
        read_exact_at(&f, 0, &mut sig)?;
        if sig == ADCRYPT_SIGNATURE {
            return Ok(true);
        }
        return Ok(false);
    }
    Ok(false)
}

fn normalize_lef_path(path: &str) -> String {
    // EnCase/LEF paths are Windows-centric; normalize to forward slashes.
    let p = path.replace('\\', "/");
    // Avoid leading "./" surprises.
    p.trim_start_matches("./").to_string()
}

fn open_l01(path: &Path) -> Result<LefL01> {
    let naming = EwfxNaming::from_path(path)?;
    let base_path = remove_extension(path);
    let segment_paths = discover_segment_paths(&base_path, naming)?;
    if segment_paths.is_empty() {
        return Err(Error::Invalid(format!(
            "no segment files found for `{}`",
            path.display()
        )));
    }

    // Parse headers and section descriptors.
    let mut parsed: Vec<Ewf1SegmentParsed> = Vec::with_capacity(segment_paths.len());
    let mut any_table2 = false;

    for (i, seg_path) in segment_paths.iter().enumerate() {
        let expected_segment_number: u16 = u16::try_from(i.saturating_add(1)).map_err(|_| {
            Error::Invalid("segment count overflow (too many segments)".to_string())
        })?;

        let file = File::open(seg_path)?;
        let file_len = file.metadata()?.len();

        let hdr = Ewf1FileHeader::parse(&file)?;
        if hdr.signature != EwfSignature::Ewf1Lvf {
            return Err(Error::Invalid(format!(
                "segment `{}` has unexpected signature: {hdr:?}",
                seg_path.display()
            )));
        }
        if hdr.segment_number != expected_segment_number {
            return Err(Error::Invalid(format!(
                "segment `{}` header segment_number mismatch: expected={expected_segment_number} got={}",
                seg_path.display(),
                hdr.segment_number
            )));
        }

        let sections = Ewf1SectionDescriptor::scan(&file, file_len, hdr.sections_start_offset())?;
        any_table2 |= sections
            .iter()
            .any(|s| matches!(s.section_type, Ewf1SectionType::Table2));

        parsed.push(Ewf1SegmentParsed {
            path: seg_path.clone(),
            file,
            file_len,
            segment_number: hdr.segment_number,
            sections,
        });
    }

    let table_type = if any_table2 { "table2" } else { "table" };

    let first = parsed
        .first()
        .ok_or_else(|| Error::Invalid("missing first segment".to_string()))?;
    let chunk_size = parse_chunk_geometry_v1_allow_zero_chunks(&first.file, &first.sections)?;

    // ltree lives in (typically) the last segment.
    let last = parsed
        .last()
        .ok_or_else(|| Error::Invalid("missing last segment".to_string()))?;
    let (total_bytes, entries) = parse_ewf1_ltree(&last.file, last.file_len, &last.sections)?;

    let expected_chunk_count = div_ceil_u64(total_bytes, chunk_size as u64);

    // Build chunk mapping for the media data stream.
    let mut segments: Vec<Ewf1Segment> = Vec::with_capacity(parsed.len());
    let mut global_chunk_index: u64 = 0;

    for seg in parsed {
        let (chunk_groups, seg_chunk_count) = parse_chunk_groups_v1(
            &seg.file,
            seg.file_len,
            &seg.sections,
            table_type,
            global_chunk_index,
        )?;

        segments.push(Ewf1Segment {
            path: seg.path,
            file: seg.file,
            file_len: seg.file_len,
            segment_number: seg.segment_number,
            first_chunk_index: global_chunk_index,
            chunk_count: seg_chunk_count,
            chunk_groups,
        });

        global_chunk_index = global_chunk_index.saturating_add(seg_chunk_count);
    }

    if expected_chunk_count > global_chunk_index {
        return Err(Error::Invalid(
            "ltree total bytes exceed available chunk mapping".to_string(),
        ));
    }

    let cache = Mutex::new(LruCache::new(NonZeroUsize::new(8).expect("nonzero")));

    Ok(LefL01 {
        media: Ewf1Reader {
            media_size: total_bytes,
            chunk_size,
            chunk_count: expected_chunk_count,
            segments,
            cache,
        },
        entries,
    })
}

fn open_lx01(path: &Path) -> Result<LefLx01> {
    let mut media = Ewf2Reader::open_lx01(path)?;

    let last = media
        .segments
        .last()
        .ok_or_else(|| Error::Invalid("missing last segment".to_string()))?;

    let section = last
        .sections
        .iter()
        .find(|s| s.section_type == Ewf2SectionType::SingleFilesData)
        .ok_or_else(|| {
            Error::Invalid("missing EWF2 single files data section (0x20)".to_string())
        })?;

    let (total_bytes, entries) = parse_lx01_single_files_data_section(last, section)?;

    if total_bytes <= media.media_size {
        media.media_size = total_bytes;
    }

    Ok(LefLx01 { media, entries })
}

fn parse_lx01_single_files_data_section(
    segment: &Ewf2Segment,
    section: &Ewf2Section,
) -> Result<(u64, Vec<LefEntry>)> {
    // IMPORTANT: use `data_len`, not `data_size`.
    //
    // `data_len` is clamped to the actual space between `data_start` and the section descriptor
    // offset. Using `data_size` directly could make us read beyond the section bounds in malformed
    // files (and accidentally ingest bytes from the descriptor or the next section).
    let mut raw_len = section.data_len;
    if (section.padding_size as u64) <= raw_len {
        raw_len = raw_len.saturating_sub(section.padding_size as u64);
    }
    let raw_len: usize = raw_len
        .try_into()
        .map_err(|_| Error::Invalid("single files data length overflow".to_string()))?;

    let bytes = read_file_range(
        &segment.file,
        segment.file_len,
        section.data_start,
        section.data_start.saturating_add(raw_len as u64),
    )?;

    let ltree_text = decode_utf16le_maybe_bom(&bytes)?;
    parse_encase7_tree(&ltree_text)
}

fn parse_chunk_geometry_v1_allow_zero_chunks(
    file: &File,
    sections: &[Ewf1SectionDescriptor],
) -> Result<usize> {
    // In EWF-L01 the `data` section's number_of_chunks is often 0, but sectors_per_chunk and
    // bytes_per_sector still describe the chunk size.
    let candidate = ["data", "disk", "volume"]
        .into_iter()
        .find_map(|name| sections.iter().find(|s| s.section_type.as_str() == name));

    let sec =
        candidate.ok_or_else(|| Error::Invalid("missing data/disk/volume section".to_string()))?;
    let (start, end) = sec.data_range()?;
    if end.saturating_sub(start) < 24 {
        return Err(Error::Invalid("short data/disk/volume section".to_string()));
    }

    let bytes = read_file_range(file, file.metadata()?.len(), start, start + 24)?;
    let sectors_per_chunk = u32::from_le_bytes(bytes[8..12].try_into().expect("len=4"));
    let bytes_per_sector = u32::from_le_bytes(bytes[12..16].try_into().expect("len=4"));

    if sectors_per_chunk == 0 || bytes_per_sector == 0 {
        return Err(Error::Invalid(
            "invalid chunk geometry in data/disk/volume".to_string(),
        ));
    }

    let chunk_size_u64 = (sectors_per_chunk as u64)
        .checked_mul(bytes_per_sector as u64)
        .ok_or_else(|| Error::Invalid("chunk size overflow".to_string()))?;

    usize::try_from(chunk_size_u64).map_err(|_| Error::Invalid("chunk size overflow".to_string()))
}

fn parse_ewf1_ltree(
    file: &File,
    file_len: u64,
    sections: &[Ewf1SectionDescriptor],
) -> Result<(u64, Vec<LefEntry>)> {
    let ltree = sections
        .iter()
        .find(|s| matches!(s.section_type, Ewf1SectionType::LTree))
        .ok_or_else(|| Error::Invalid("missing ltree section".to_string()))?;
    let (start, end) = ltree.data_range()?;
    if end.saturating_sub(start) < 48 {
        return Err(Error::Invalid("short ltree section".to_string()));
    }

    let mut header = [0u8; 48];
    read_exact_at(file, start, &mut header)?;

    let mut stored_md5 = [0u8; 16];
    stored_md5.copy_from_slice(&header[0..16]);
    let data_size = u64::from_le_bytes(header[16..24].try_into().expect("len=8"));
    let stored_checksum = u32::from_le_bytes(header[24..28].try_into().expect("len=4"));

    let mut header_for_checksum = header;
    header_for_checksum[24..28].fill(0);
    let calc_checksum = adler32_rfc1950(&header_for_checksum);
    if stored_checksum != calc_checksum {
        return Err(Error::Corrupt("ltree header checksum mismatch".to_string()));
    }

    let data_start = start.saturating_add(48);
    let data_end = data_start.saturating_add(data_size);
    if data_end > end {
        return Err(Error::Invalid("ltree data out of bounds".to_string()));
    }

    let data = read_file_range(file, file_len, data_start, data_end)?;
    let calc_md5 = {
        let mut h = Md5::new();
        h.update(&data);
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..]);
        out
    };
    if calc_md5 != stored_md5 {
        return Err(Error::Corrupt("ltree data MD5 mismatch".to_string()));
    }

    let text = decode_utf16le_no_bom_lossy(&data)?;
    parse_encase7_tree(&text)
}

fn decode_utf16le_no_bom_lossy(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Invalid("UTF-16LE byte length is odd".to_string()));
    }
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        units.push(u16::from_le_bytes(*chunk));
    }
    Ok(String::from_utf16_lossy(&units))
}

fn decode_utf16le_maybe_bom(bytes: &[u8]) -> Result<String> {
    if bytes.len() >= 2 && (bytes[0..2] == [0xff, 0xfe] || bytes[0..2] == [0xfe, 0xff]) {
        return decode_utf16_with_bom(bytes);
    }
    decode_utf16le_no_bom_lossy(bytes)
}

fn parse_encase7_tree(text: &str) -> Result<(u64, Vec<LefEntry>)> {
    // Parse categories separated by an empty line.
    let mut lines: Vec<&str> = text.split('\n').collect();
    for line in &mut lines {
        *line = line.trim_end_matches('\r');
    }

    if lines.is_empty() {
        return Err(Error::Invalid("empty LEF tree".to_string()));
    }

    // Line 1 is "number of categories" (we don't rely on it).
    let mut i = 1usize;
    let mut categories: HashMap<&str, Vec<&str>> = HashMap::new();

    while i < lines.len() {
        if lines[i].is_empty() {
            i += 1;
            continue;
        }

        let name = lines[i];
        i += 1;
        let mut cat: Vec<&str> = Vec::new();
        cat.push(name);

        while i < lines.len() && !lines[i].is_empty() {
            cat.push(lines[i]);
            i += 1;
        }

        categories.insert(name, cat);

        while i < lines.len() && lines[i].is_empty() {
            i += 1;
        }
    }

    let total_bytes = parse_encase7_total_bytes(categories.get("rec"))?;
    let entries = parse_encase7_entries(categories.get("entry"))?;
    Ok((total_bytes, entries))
}

fn parse_encase7_total_bytes(cat: Option<&Vec<&str>>) -> Result<u64> {
    let cat = cat.ok_or_else(|| Error::Invalid("missing rec category".to_string()))?;
    if cat.len() < 3 {
        return Err(Error::Invalid("short rec category".to_string()));
    }
    let type_inds: Vec<&str> = cat[1].split('\t').collect();
    let values: Vec<&str> = cat[2].split('\t').collect();

    for (idx, ind) in type_inds.iter().enumerate() {
        if *ind == "tb" {
            let v = values.get(idx).copied().unwrap_or_default();
            return v
                .trim()
                .parse::<u64>()
                .map_err(|_| Error::Invalid("invalid rec.tb value".to_string()));
        }
    }

    Err(Error::Invalid("rec category missing tb".to_string()))
}

#[derive(Debug)]
struct EncaseNode {
    values: HashMap<String, String>,
    children: Vec<EncaseNode>,
}

fn parse_encase7_entries(cat: Option<&Vec<&str>>) -> Result<Vec<LefEntry>> {
    let cat = cat.ok_or_else(|| Error::Invalid("missing entry category".to_string()))?;
    if cat.len() < 5 {
        return Err(Error::Invalid("short entry category".to_string()));
    }

    // cat[0] = "entry"
    // cat[1] = "<count>\t<unknown>"
    // cat[2] = type indicators
    let type_inds: Vec<&str> = cat[2].split('\t').collect();

    let mut idx = 3usize;
    let root_children = parse_encase7_count_line(cat[idx])?;
    idx += 1;
    let _root_values = parse_encase7_values_line(&type_inds, cat[idx]);
    idx += 1;

    let mut root = EncaseNode {
        values: HashMap::new(),
        children: Vec::new(),
    };

    for _ in 0..root_children {
        root.children
            .push(parse_encase7_node(cat, &type_inds, &mut idx)?);
    }

    let mut out: Vec<LefEntry> = Vec::new();
    for child in &root.children {
        flatten_encase7_node(child, "", &mut out);
    }
    Ok(out)
}

fn parse_encase7_count_line(line: &str) -> Result<usize> {
    let parts: Vec<&str> = line.split('\t').collect();
    if parts.len() < 2 {
        return Err(Error::Invalid("invalid entry count line".to_string()));
    }
    parts[1]
        .trim()
        .parse::<usize>()
        .map_err(|_| Error::Invalid("invalid entry count line".to_string()))
}

fn parse_encase7_values_line(type_inds: &[&str], line: &str) -> HashMap<String, String> {
    let values: Vec<&str> = line.split('\t').collect();
    let mut out: HashMap<String, String> = HashMap::new();

    for (idx, ind) in type_inds.iter().enumerate() {
        let v = values.get(idx).copied().unwrap_or_default();
        if !ind.is_empty() {
            out.insert((*ind).to_string(), v.to_string());
        }
    }
    out
}

fn parse_encase7_node(cat: &[&str], type_inds: &[&str], idx: &mut usize) -> Result<EncaseNode> {
    if *idx + 1 >= cat.len() {
        return Err(Error::Invalid(
            "unexpected end of entry category".to_string(),
        ));
    }

    let children = parse_encase7_count_line(cat[*idx])?;
    *idx += 1;
    let values = parse_encase7_values_line(type_inds, cat[*idx]);
    *idx += 1;

    let mut node = EncaseNode {
        values,
        children: Vec::new(),
    };

    for _ in 0..children {
        node.children.push(parse_encase7_node(cat, type_inds, idx)?);
    }

    Ok(node)
}

fn flatten_encase7_node(node: &EncaseNode, prefix: &str, out: &mut Vec<LefEntry>) {
    let name = node.values.get("n").map(|s| s.as_str()).unwrap_or_default();

    let is_parent = node.values.get("p").map(|s| s == "1").unwrap_or(false);
    let is_dir = is_parent || !node.children.is_empty();

    let this_prefix = if name.is_empty() {
        prefix.to_string()
    } else if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    };

    let file_identifier = node
        .values
        .get("id")
        .and_then(|s| s.trim().parse::<u64>().ok());

    // EnCase “entry” timestamps appear as seconds since Unix epoch in the wild and in libewf’s
    // test corpus (`ewf_test_single_files_data1`). Keep them as signed to allow sentinel values
    // like `-1`.
    let access_time = node
        .values
        .get("ac")
        .and_then(|s| s.trim().parse::<i64>().ok());
    let modification_time = node
        .values
        .get("wr")
        .and_then(|s| s.trim().parse::<i64>().ok());
    let entry_modification_time = node
        .values
        .get("mo")
        .and_then(|s| s.trim().parse::<i64>().ok());
    let creation_time = node
        .values
        .get("cr")
        .and_then(|s| s.trim().parse::<i64>().ok());

    if is_dir {
        // Represent directories explicitly (except for the anonymous root) so callers can produce a
        // full hierarchy listing and bodyfile output.
        if !this_prefix.is_empty() {
            out.push(LefEntry {
                path: normalize_lef_path(&this_prefix),
                is_dir: true,
                size: 0,
                extents: Vec::new(),
                file_identifier,
                access_time,
                modification_time,
                entry_modification_time,
                creation_time,
            });
        }
        for child in &node.children {
            flatten_encase7_node(child, &this_prefix, out);
        }
        return;
    }

    let size = node
        .values
        .get("ls")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let mut extents: Vec<LefExtent> = Vec::new();
    if let Some(be) = node
        .values
        .get("be")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = parse_binary_extents(be)
    {
        extents = parsed;
    }

    // Duplicate offset, if present, can be used as a single extent.
    if extents.is_empty()
        && let Some(du) = node
            .values
            .get("du")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        && let Ok(off) = du.parse::<u64>()
        && size != 0
    {
        extents.push(LefExtent { offset: off, size });
    }

    out.push(LefEntry {
        path: normalize_lef_path(&this_prefix),
        is_dir: false,
        size,
        extents,
        file_identifier,
        access_time,
        modification_time,
        entry_modification_time,
        creation_time,
    });
}

fn parse_binary_extents(value: &str) -> Result<Vec<LefExtent>> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(Error::Invalid("invalid binary extents value".to_string()));
    }

    // Format: <unknown> <offset_hex> <size_hex> [<offset_hex> <size_hex> ...]
    let mut out: Vec<LefExtent> = Vec::new();
    let mut i = 1usize;
    while i + 1 < parts.len() {
        let off_str = parts[i].trim_start_matches("0x");
        let size_str = parts[i + 1].trim_start_matches("0x");
        let offset = u64::from_str_radix(off_str, 16)
            .map_err(|_| Error::Invalid("invalid extent offset".to_string()))?;
        let size = u64::from_str_radix(size_str, 16)
            .map_err(|_| Error::Invalid("invalid extent size".to_string()))?;
        out.push(LefExtent { offset, size });
        i += 2;
    }

    Ok(out)
}

fn zlib_decompress_all(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ewf1::EWF1_SECTION_DESCRIPTOR_SIZE;
    use crate::ewf2::section::{
        EWF2_SECTION_DESCRIPTOR_SIZE, Ewf2SectionDataFlags, Ewf2SectionType,
        make_ewf2_section_descriptor as make_ewf2_section_descriptor_bytes,
    };
    use std::io::Write as _;
    use std::sync::atomic::AtomicU64;

    fn make_section_descriptor(
        type_string: &str,
        start_offset: u64,
        size: u64,
    ) -> [u8; EWF1_SECTION_DESCRIPTOR_SIZE] {
        let mut raw = [0u8; EWF1_SECTION_DESCRIPTOR_SIZE];

        // type string (ASCII, NUL-terminated)
        let mut type_bytes = [0u8; 16];
        let src = type_string.as_bytes();
        let copy_len = src.len().min(type_bytes.len().saturating_sub(1));
        type_bytes[..copy_len].copy_from_slice(&src[..copy_len]);
        raw[..16].copy_from_slice(&type_bytes);

        // next_offset (informational; not used by our scanner if size != 0)
        let next_offset = start_offset.saturating_add(size);
        raw[16..24].copy_from_slice(&next_offset.to_le_bytes());

        // size
        raw[24..32].copy_from_slice(&size.to_le_bytes());

        let checksum = adler32_rfc1950(&raw[..EWF1_SECTION_DESCRIPTOR_SIZE - 4]);
        raw[EWF1_SECTION_DESCRIPTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
        raw
    }

    fn make_table_header(number_of_entries: u32, base_offset: u64) -> [u8; EWF1_TABLE_HEADER_SIZE] {
        let mut hdr = [0u8; EWF1_TABLE_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&number_of_entries.to_le_bytes());
        hdr[8..16].copy_from_slice(&base_offset.to_le_bytes());
        let checksum = adler32_rfc1950(&hdr[..EWF1_TABLE_HEADER_SIZE - 4]);
        hdr[EWF1_TABLE_HEADER_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
        hdr
    }

    fn write_ewf1_header(file: &mut Vec<u8>, segment_number: u16) {
        file.extend_from_slice(&EWF1_EVF_SIGNATURE);
        file.push(0x01); // start of fields
        file.extend_from_slice(&segment_number.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes()); // end of fields
        assert_eq!(file.len(), EWF1_FILE_HEADER_SIZE);
    }

    fn write_lvf_header(file: &mut Vec<u8>, segment_number: u16) {
        file.extend_from_slice(&EWF1_LVF_SIGNATURE);
        file.push(0x01); // start of fields
        file.extend_from_slice(&segment_number.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes()); // end of fields
        assert_eq!(file.len(), EWF1_FILE_HEADER_SIZE);
    }

    fn write_ewf2_header(
        file: &mut Vec<u8>,
        segment_number: u32,
        compression_method: u16,
        set_id: [u8; 16],
    ) {
        file.extend_from_slice(&EWF2_EVF_SIGNATURE);
        file.push(2); // major
        file.push(1); // minor
        file.extend_from_slice(&compression_method.to_le_bytes());
        file.extend_from_slice(&segment_number.to_le_bytes());
        file.extend_from_slice(&set_id);
        assert_eq!(file.len(), EWF2_FILE_HEADER_SIZE);
    }

    fn write_lef2_header(
        file: &mut Vec<u8>,
        segment_number: u32,
        compression_method: u16,
        set_id: [u8; 16],
    ) {
        file.extend_from_slice(&EWF2_LEF_SIGNATURE);
        file.push(2); // major
        file.push(1); // minor
        file.extend_from_slice(&compression_method.to_le_bytes());
        file.extend_from_slice(&segment_number.to_le_bytes());
        file.extend_from_slice(&set_id);
        assert_eq!(file.len(), EWF2_FILE_HEADER_SIZE);
    }

    fn encode_utf16le_with_bom(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + s.len() * 2);
        out.extend_from_slice(&[0xff, 0xfe]);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn encode_utf16le_no_bom(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn zlib_compress(bytes: &[u8]) -> Vec<u8> {
        use flate2::{Compression, write::ZlibEncoder};
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    fn pad16(data: &mut Vec<u8>) -> u32 {
        let pad = (16 - (data.len() % 16)) % 16;
        data.extend(std::iter::repeat_n(0u8, pad));
        pad as u32
    }

    fn append_ewf2_section_with_flags(
        file: &mut Vec<u8>,
        section_type: Ewf2SectionType,
        data_flags: Ewf2SectionDataFlags,
        previous_offset: u64,
        data: Vec<u8>,
        padding_size_field: u32,
    ) -> u64 {
        file.extend_from_slice(&data);
        let desc_off = file.len() as u64;
        let desc = make_ewf2_section_descriptor_bytes(
            section_type,
            data_flags,
            previous_offset,
            data.len() as u64,
            padding_size_field,
            [0u8; 16],
        );
        file.extend_from_slice(&desc);
        desc_off
    }

    fn ewf2_main_object(pairs: &[(&str, u64)]) -> String {
        let mut tags = String::new();
        let mut values = String::new();

        for (i, (tag, value)) in pairs.iter().enumerate() {
            if i != 0 {
                tags.push('\t');
                values.push('\t');
            }
            tags.push_str(tag);
            values.push_str(&value.to_string());
        }

        format!("1\nmain\n{tags}\n{values}")
    }

    #[derive(Debug, Clone, Copy)]
    struct Ewf2SectorTableEntrySpec {
        offset: u64,
        size: u32,
        flags: Ewf2ChunkDataFlags,
    }

    fn build_ewf2_sector_table(first_chunk: u64, entries: &[Ewf2SectorTableEntrySpec]) -> Vec<u8> {
        let number_of_entries: u32 = entries.len().try_into().expect("entries fit u32");

        let mut table = Vec::new();

        // Header (16 bytes + checksum + 12 bytes alignment padding) = 32 bytes total.
        table.extend_from_slice(&first_chunk.to_le_bytes());
        table.extend_from_slice(&number_of_entries.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes()); // unknown/padding
        let header_checksum = adler32_rfc1950(&table[..16]);
        table.extend_from_slice(&header_checksum.to_le_bytes());
        table.extend(std::iter::repeat_n(0u8, 12));

        // Entries.
        let mut entries_bytes =
            Vec::with_capacity(entries.len().saturating_mul(EWF2_TABLE_ENTRY_SIZE));
        for e in entries {
            entries_bytes.extend_from_slice(&e.offset.to_le_bytes());
            entries_bytes.extend_from_slice(&e.size.to_le_bytes());
            entries_bytes.extend_from_slice(&e.flags.raw().to_le_bytes());
        }
        table.extend_from_slice(&entries_bytes);

        // Footer: checksum of the entries + 12 bytes alignment padding.
        let footer_checksum = adler32_rfc1950(&entries_bytes);
        table.extend_from_slice(&footer_checksum.to_le_bytes());
        table.extend(std::iter::repeat_n(0u8, 12));

        table
    }

    #[derive(Debug, Clone, Copy)]
    struct Ewf2WrittenSection {
        desc_off: u64,
        unpadded_len: u64,
        pad: u32,
    }

    /// Small builder for EWF2 segment fixtures in tests.
    ///
    /// The goal is **legible** tests that read like the on-disk layout:
    /// header → device information → case data → sector data → sector table → ... → done.
    #[derive(Debug)]
    struct Ewf2TestFile {
        bytes: Vec<u8>,
        prev_desc_off: u64,
    }

    impl Ewf2TestFile {
        fn new_ex01(set_id: [u8; 16]) -> Self {
            let mut bytes = Vec::new();
            write_ewf2_header(&mut bytes, 1, EWF2_COMPRESSION_LZ, set_id);
            Self {
                bytes,
                prev_desc_off: 0,
            }
        }

        fn new_lx01(set_id: [u8; 16]) -> Self {
            let mut bytes = Vec::new();
            write_lef2_header(&mut bytes, 1, EWF2_COMPRESSION_LZ, set_id);
            Self {
                bytes,
                prev_desc_off: 0,
            }
        }

        fn push_section_with_flags(
            &mut self,
            section_type: Ewf2SectionType,
            data_flags: Ewf2SectionDataFlags,
            data: Vec<u8>,
            padding_size_field: u32,
        ) -> u64 {
            let desc_off = append_ewf2_section_with_flags(
                &mut self.bytes,
                section_type,
                data_flags,
                self.prev_desc_off,
                data,
                padding_size_field,
            );
            self.prev_desc_off = desc_off;
            desc_off
        }

        fn push_section(
            &mut self,
            section_type: Ewf2SectionType,
            data: Vec<u8>,
            padding_size_field: u32,
        ) -> u64 {
            self.push_section_with_flags(
                section_type,
                Ewf2SectionDataFlags::new(0),
                data,
                padding_size_field,
            )
        }

        fn push_compressed_main_object(
            &mut self,
            section_type: Ewf2SectionType,
            data_flags: Ewf2SectionDataFlags,
            pairs: &[(&str, u64)],
        ) -> u64 {
            let s = ewf2_main_object(pairs);
            let utf16 = encode_utf16le_with_bom(&s);
            let mut data = zlib_compress(&utf16);
            let pad = pad16(&mut data);
            self.push_section_with_flags(section_type, data_flags, data, pad)
        }

        fn device_information(&mut self, bytes_per_sector: u32, number_of_sectors: u64) -> u64 {
            let pairs = [
                ("bp", u64::from(bytes_per_sector)),
                ("ts", number_of_sectors),
            ];
            self.push_compressed_main_object(
                Ewf2SectionType::DeviceInformation,
                Ewf2SectionDataFlags::new(0),
                &pairs,
            )
        }

        fn device_information_with_flags(
            &mut self,
            bytes_per_sector: u32,
            number_of_sectors: u64,
            data_flags: Ewf2SectionDataFlags,
        ) -> u64 {
            let pairs = [
                ("bp", u64::from(bytes_per_sector)),
                ("ts", number_of_sectors),
            ];
            self.push_compressed_main_object(Ewf2SectionType::DeviceInformation, data_flags, &pairs)
        }

        fn case_data(&mut self, sectors_per_chunk: u32, chunk_count: u64) -> u64 {
            let pairs = [("sb", u64::from(sectors_per_chunk)), ("tb", chunk_count)];
            self.push_compressed_main_object(
                Ewf2SectionType::CaseData,
                Ewf2SectionDataFlags::new(0),
                &pairs,
            )
        }

        fn sector_data_uncompressed_chunk(&mut self, chunk: &[u8]) -> (u64, u32) {
            // Capture the file offset where the chunk bytes will begin.
            let chunk_offset = self.bytes.len() as u64;

            assert!(
                chunk.len() <= (u32::MAX as usize).saturating_sub(4),
                "chunk too large for test fixture"
            );

            let mut sector_data = Vec::new();
            sector_data.extend_from_slice(chunk);
            let checksum = adler32_rfc1950(chunk);
            sector_data.extend_from_slice(&checksum.to_le_bytes());

            let chunk_data_size = sector_data.len() as u32;
            let pad = pad16(&mut sector_data);

            self.push_section(Ewf2SectionType::SectorData, sector_data, pad);
            (chunk_offset, chunk_data_size)
        }

        fn sector_table(&mut self, first_chunk: u64, entries: &[Ewf2SectorTableEntrySpec]) -> u64 {
            let table = build_ewf2_sector_table(first_chunk, entries);
            // libewf uses padding_size=24 for sector tables (12 after header + 12 after footer).
            self.push_section(Ewf2SectionType::SectorTable, table, 24)
        }

        fn utf16le_no_bom_section(
            &mut self,
            section_type: Ewf2SectionType,
            text: &str,
        ) -> Ewf2WrittenSection {
            let mut data = encode_utf16le_no_bom(text);
            let unpadded_len = data.len() as u64;
            let pad = pad16(&mut data);
            let desc_off = self.push_section(section_type, data, pad);
            Ewf2WrittenSection {
                desc_off,
                unpadded_len,
                pad,
            }
        }

        fn single_files_data(&mut self, ltree_text: &str) -> Ewf2WrittenSection {
            self.utf16le_no_bom_section(Ewf2SectionType::SingleFilesData, ltree_text)
        }

        fn done(&mut self) -> u64 {
            self.push_section(Ewf2SectionType::Done, Vec::new(), 0)
        }

        fn patch_descriptor_data_size(&mut self, desc_off: u64, data_size: u64) -> Result<()> {
            let desc_start: usize = desc_off
                .try_into()
                .map_err(|_| Error::Invalid("descriptor offset overflow".to_string()))?;
            let desc_end = desc_start
                .checked_add(EWF2_SECTION_DESCRIPTOR_SIZE)
                .ok_or_else(|| Error::Invalid("descriptor offset overflow".to_string()))?;

            self.bytes[desc_start + 16..desc_start + 24].copy_from_slice(&data_size.to_le_bytes());
            let checksum = adler32_rfc1950(&self.bytes[desc_start..desc_end - 4]);
            self.bytes[desc_end - 4..desc_end].copy_from_slice(&checksum.to_le_bytes());
            Ok(())
        }

        fn into_bytes(self) -> Vec<u8> {
            self.bytes
        }
    }

    /// Minimal EnCase 7 `rec` + `entry` tree describing a single file `hello.txt` (5 bytes) at
    /// extent `(chunk=1, offset=0, size=5)`.
    const ENCASE7_TREE_SINGLE_HELLO_TXT: &str = "2\nrec\ntb\n5\n\nentry\n1\t1\np\tn\tls\tbe\n0\t1\n1\t\t0\t\n0\t0\n\thello.txt\t5\t1 0 5\n\n";

    fn hello_chunk_512() -> Vec<u8> {
        let mut chunk = vec![0u8; 512];
        chunk[..5].copy_from_slice(b"hello");
        chunk
    }

    #[test]
    fn test_open_disk_section_and_multi_table2_groups_single_segment() -> Result<()> {
        // Minimal EWF v1 EVF file with:
        // - `disk` section (instead of `volume`)
        // - two `sectors` + `table2` groups (each group contains one chunk)
        // - `done` terminator
        //
        // Each chunk is zlib-compressed and should decompress to 512 bytes.
        let chunk_size = 512usize;
        let chunk0 = vec![b'A'; chunk_size];
        let chunk1 = vec![b'B'; chunk_size];
        let chunk0_z = {
            use flate2::{Compression, write::ZlibEncoder};
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&chunk0).unwrap();
            enc.finish().unwrap()
        };
        let chunk1_z = {
            use flate2::{Compression, write::ZlibEncoder};
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&chunk1).unwrap();
            enc.finish().unwrap()
        };

        let mut file: Vec<u8> = Vec::new();
        write_ewf1_header(&mut file, 1);

        // Helper to append a section: descriptor + body, returning its start_offset.
        let mut append_section = |typ: &str, body: &[u8]| -> u64 {
            let start_offset = file.len() as u64;
            let size = (EWF1_SECTION_DESCRIPTOR_SIZE + body.len()) as u64;
            let desc = make_section_descriptor(typ, start_offset, size);
            file.extend_from_slice(&desc);
            file.extend_from_slice(body);
            start_offset
        };

        // disk section body: layout matches parse_volume_like_section_v1 (fields starting at offset 4).
        let mut disk_body = vec![0u8; 24];
        disk_body[0..4].copy_from_slice(&1u32.to_le_bytes()); // version/unknown
        disk_body[4..8].copy_from_slice(&2u32.to_le_bytes()); // number_of_chunks
        disk_body[8..12].copy_from_slice(&1u32.to_le_bytes()); // sectors_per_chunk
        disk_body[12..16].copy_from_slice(&512u32.to_le_bytes()); // bytes_per_sector
        disk_body[16..24].copy_from_slice(&2u64.to_le_bytes()); // number_of_sectors
        append_section("disk", &disk_body);

        // group 0: sectors (chunk0_z) + table2 (1 entry)
        let sectors0_start = append_section("sectors", &chunk0_z);
        let chunk0_file_off = (sectors0_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;

        let mut table2_0_body: Vec<u8> = Vec::new();
        table2_0_body.extend_from_slice(&make_table_header(1, 0));
        table2_0_body.extend_from_slice(&(chunk0_file_off | 0x8000_0000).to_le_bytes());
        append_section("table2", &table2_0_body);

        // group 1: sectors (chunk1_z) + table2 (1 entry)
        let sectors1_start = append_section("sectors", &chunk1_z);
        let chunk1_file_off = (sectors1_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;

        let mut table2_1_body: Vec<u8> = Vec::new();
        table2_1_body.extend_from_slice(&make_table_header(1, 0));
        table2_1_body.extend_from_slice(&(chunk1_file_off | 0x8000_0000).to_le_bytes());
        append_section("table2", &table2_1_body);

        append_section("done", &[]);

        // Write to a temp file so we exercise the real open path.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.E01");
        std::fs::write(&path, &file)?;

        let img = EwfReader::open(&path)?;
        assert_eq!(img.len(), 1024);
        assert_eq!(img.chunk_size(), 512);
        assert_eq!(img.chunk_count(), 2);

        let mut buf = vec![0u8; 1024];
        img.read_exact_at(0, &mut buf)?;
        assert_eq!(&buf[..512], &chunk0[..]);
        assert_eq!(&buf[512..], &chunk1[..]);

        // Cross-chunk read.
        let mut mid = vec![0u8; 40];
        img.read_exact_at(500, &mut mid)?;
        assert_eq!(&mid[..12], &vec![b'A'; 12]);
        assert_eq!(&mid[12..], &vec![b'B'; 28]);

        Ok(())
    }

    #[test]
    fn test_ewf2_minimal_ex01_single_chunk_uncompressed() -> Result<()> {
        // Minimal EWF2 Ex01 file with:
        // - device information (compressed UTF-16 string)
        // - case data (compressed UTF-16 string)
        // - sector data (1 uncompressed chunk + Adler32, padded to 16-byte alignment)
        // - sector table (1 entry pointing at the chunk)
        // - done terminator
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.Ex01");

        let set_id = [0x11u8; 16];
        let chunk = vec![b'Z'; 512];

        let mut f = Ewf2TestFile::new_ex01(set_id);
        f.device_information(512, 1);
        f.case_data(1, 1);
        let (chunk_data_offset, chunk_data_size) = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(
            0,
            &[Ewf2SectorTableEntrySpec {
                offset: chunk_data_offset,
                size: chunk_data_size,
                flags: Ewf2ChunkDataFlags::CHECKSUMED,
            }],
        );
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let img = EwfReader::open(&path)?;
        assert_eq!(img.len(), 512);

        let mut buf = vec![0u8; 512];
        img.read_exact_at(0, &mut buf)?;
        assert_eq!(buf, chunk);

        Ok(())
    }

    /// A chunk whose table entry claims far more stored bytes than a chunk can need is refused
    /// before those bytes are read: in an E01, where the one chunk of a table ends where its
    /// sectors section ends, 64 KiB past its data; and in an Ex01, whose entry says 64 KiB.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn stored_size_limit_cannot_wrap_for_large_sector_geometry() {
        let size = u32::MAX as usize * u32::MAX as usize;
        assert_eq!(max_stored_chunk_len(size), u64::MAX);
        check_stored_chunk_len(0, 512, size).unwrap();
    }

    #[test]
    fn test_a_chunk_stored_in_more_than_a_chunk_can_need_is_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chunk = vec![b'A'; 512];
        let refused = |err: Error| {
            assert!(
                err.to_string()
                    .contains("more than a chunk of 512 bytes can need (1544)"),
                "{err}"
            );
        };

        let mut file: Vec<u8> = Vec::new();
        write_ewf1_header(&mut file, 1);
        let mut append_section = |typ: &str, body: &[u8]| -> u64 {
            let start_offset = file.len() as u64;
            let size = (EWF1_SECTION_DESCRIPTOR_SIZE + body.len()) as u64;
            file.extend_from_slice(&make_section_descriptor(typ, start_offset, size));
            file.extend_from_slice(body);
            start_offset
        };
        let mut disk_body = vec![0u8; 24];
        disk_body[0..4].copy_from_slice(&1u32.to_le_bytes());
        disk_body[4..8].copy_from_slice(&1u32.to_le_bytes()); // number_of_chunks
        disk_body[8..12].copy_from_slice(&1u32.to_le_bytes()); // sectors_per_chunk
        disk_body[12..16].copy_from_slice(&512u32.to_le_bytes()); // bytes_per_sector
        disk_body[16..24].copy_from_slice(&1u64.to_le_bytes()); // number_of_sectors
        append_section("disk", &disk_body);
        let mut sectors = zlib_compress(&chunk);
        sectors.extend(std::iter::repeat_n(0u8, 64 * 1024));
        let sectors_start = append_section("sectors", &sectors);
        let chunk_off = (sectors_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;
        let mut table = make_table_header(1, 0).to_vec();
        table.extend_from_slice(&(chunk_off | 0x8000_0000).to_le_bytes());
        append_section("table2", &table);
        append_section("done", &[]);
        let path = dir.path().join("long.E01");
        std::fs::write(&path, &file)?;
        let img = EwfReader::open(&path)?;
        refused(img.read_exact_at(0, &mut [0u8; 512]).unwrap_err());
        refused(img.verify(VerifyOptions::default()).unwrap_err());

        let mut f = Ewf2TestFile::new_ex01([0x55u8; 16]);
        f.device_information(512, 1);
        f.case_data(1, 1);
        let (offset, size) = f.sector_data_uncompressed_chunk(&vec![0u8; 64 * 1024]);
        f.sector_table(
            0,
            &[Ewf2SectorTableEntrySpec {
                offset,
                size,
                flags: Ewf2ChunkDataFlags::CHECKSUMED,
            }],
        );
        f.done();
        let path = dir.path().join("long.Ex01");
        std::fs::write(&path, f.into_bytes())?;
        let img = EwfReader::open(&path)?;
        refused(img.read_exact_at(0, &mut [0u8; 512]).unwrap_err());
        Ok(())
    }

    /// An Ex01 whose media is `u64::MAX` bytes, in two pattern-fill chunks: `bp` and `sb` are
    /// both `u32::MAX` and `ts` is 2^32 + 1, so `bp * ts` is exactly `u64::MAX`. A read that
    /// would end past `u64::MAX` fails with `UnexpectedEof`, and one that ends at it reads.
    #[test]
    fn test_ewf2_read_past_u64_max_is_an_eof() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("huge.Ex01");

        let pattern = |byte: u8| Ewf2SectorTableEntrySpec {
            offset: u64::from_le_bytes([byte; 8]),
            size: 0,
            flags: Ewf2ChunkDataFlags::COMPRESSED | Ewf2ChunkDataFlags::PATTERNFILL,
        };
        let mut f = Ewf2TestFile::new_ex01([0x44u8; 16]);
        f.device_information(u32::MAX, (1u64 << 32) + 1);
        f.case_data(u32::MAX, 2);
        // The reader wants a sector data section, though pattern-fill chunks use none of it.
        let _ = f.sector_data_uncompressed_chunk(&[0u8; 16]);
        f.sector_table(0, &[pattern(0x11), pattern(0x22)]);
        f.done();
        std::fs::write(&path, f.into_bytes())?;

        let img = EwfReader::open(&path)?;
        assert_eq!(img.len(), u64::MAX);

        let mut buf = [0u8; 8];
        let err = img.read_exact_at(u64::MAX - 2, &mut buf).unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof),
            "{err:?}"
        );
        // The last 8 bytes of the media, which end exactly at `u64::MAX`, read.
        img.read_exact_at(u64::MAX - 8, &mut buf)?;
        assert_eq!(buf, [0x22; 8]);
        Ok(())
    }

    #[test]
    fn test_ewf2_ex01_rejects_zero_sectors_per_chunk() -> Result<()> {
        // Regression test: EWF2 parsing must reject sb=0 (sectors per chunk).
        //
        // Prior to the fix, this could yield `chunk_size == 0`, allowing open() to succeed and
        // causing a division-by-zero panic later in read_exact_at().
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bad.Ex01");

        let set_id = [0x33u8; 16];
        let chunk = vec![b'Z'; 512];

        let mut f = Ewf2TestFile::new_ex01(set_id);
        f.device_information(512, 1);
        f.case_data(0, 0);
        let _ = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(0, &[]);
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let err = EwfReader::open(&path).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        Ok(())
    }

    #[test]
    fn test_ewf2_ex01_rejects_zero_bytes_per_sector() -> Result<()> {
        // Regression test: EWF2 parsing must reject bp=0 (bytes per sector).
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bad-bp0.Ex01");

        let set_id = [0x34u8; 16];
        let chunk = vec![b'Z'; 512];

        let mut f = Ewf2TestFile::new_ex01(set_id);
        f.device_information(0, 1);
        f.case_data(1, 0);
        let _ = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(0, &[]);
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let err = EwfReader::open(&path).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        Ok(())
    }

    #[test]
    fn test_ewf2_encrypted_section_is_rejected() -> Result<()> {
        // EWF2 supports encrypted sections, but libewf currently rejects them; we mirror that.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.Ex01");

        let set_id = [0x22u8; 16];
        let chunk = vec![b'Z'; 512];

        let mut f = Ewf2TestFile::new_ex01(set_id);
        f.device_information_with_flags(512, 1, Ewf2SectionDataFlags::ENCRYPTED);
        f.case_data(1, 1);
        let (chunk_data_offset, chunk_data_size) = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(
            0,
            &[Ewf2SectorTableEntrySpec {
                offset: chunk_data_offset,
                size: chunk_data_size,
                flags: Ewf2ChunkDataFlags::CHECKSUMED,
            }],
        );
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let err = EwfReader::open(&path).unwrap_err();
        match err {
            Error::Unsupported(_) => Ok(()),
            other => Err(Error::Invalid(format!(
                "expected Unsupported for encrypted EWF2 section, got: {other:?}"
            ))),
        }
    }

    #[test]
    fn test_adcrypt_container_is_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("enc.E01");
        std::fs::write(&path, ADCRYPT_SIGNATURE)?;
        let err = EwfReader::open(&path).unwrap_err();
        match err {
            Error::Unsupported(_) => Ok(()),
            other => Err(Error::Invalid(format!(
                "expected Unsupported for ADCRYPT, got: {other:?}"
            ))),
        }
    }

    #[test]
    fn test_adcrypt_container_is_rejected_when_opening_non_first_segment() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("case");
        let p1 = base.with_extension("E01");
        let p2 = base.with_extension("E02");

        std::fs::write(&p1, ADCRYPT_SIGNATURE)?;
        std::fs::write(&p2, [0u8; 8])?;

        let err = EwfReader::open(&p2).unwrap_err();
        match err {
            Error::Unsupported(_) => Ok(()),
            other => Err(Error::Invalid(format!(
                "expected Unsupported for ADCRYPT when opening .E02, got: {other:?}"
            ))),
        }
    }

    #[test]
    fn test_multi_segment_discovery_and_read() -> Result<()> {
        // Two-segment EWF1 set:
        // - segment 1 has 1 chunk and ends with `next`
        // - segment 2 has 1 chunk and ends with `done`
        // Verify that discovery reads both `.E01` and `.E02` and that the logical address space is
        // contiguous across segments.

        let chunk_size = 512usize;
        let chunk0 = vec![b'A'; chunk_size];
        let chunk1 = vec![b'B'; chunk_size];
        let chunk0_z = {
            use flate2::{Compression, write::ZlibEncoder};
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&chunk0).unwrap();
            enc.finish().unwrap()
        };
        let chunk1_z = {
            use flate2::{Compression, write::ZlibEncoder};
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&chunk1).unwrap();
            enc.finish().unwrap()
        };

        let dir = tempfile::tempdir()?;
        let base = dir.path().join("case");

        // --- segment 1 (.E01) ---
        let mut seg1: Vec<u8> = Vec::new();
        write_ewf1_header(&mut seg1, 1);
        let mut append1 = |typ: &str, body: &[u8]| -> u64 {
            let start_offset = seg1.len() as u64;
            let size = (EWF1_SECTION_DESCRIPTOR_SIZE + body.len()) as u64;
            let desc = make_section_descriptor(typ, start_offset, size);
            seg1.extend_from_slice(&desc);
            seg1.extend_from_slice(body);
            start_offset
        };

        // disk section describes the full 2-chunk media.
        let mut disk_body = vec![0u8; 24];
        disk_body[0..4].copy_from_slice(&1u32.to_le_bytes());
        disk_body[4..8].copy_from_slice(&2u32.to_le_bytes()); // chunk_count across all segments
        disk_body[8..12].copy_from_slice(&1u32.to_le_bytes());
        disk_body[12..16].copy_from_slice(&512u32.to_le_bytes());
        disk_body[16..24].copy_from_slice(&2u64.to_le_bytes()); // sector_count across all segments
        append1("disk", &disk_body);

        let sectors1_start = append1("sectors", &chunk0_z);
        let chunk0_file_off = (sectors1_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;

        let mut table2_body = Vec::new();
        table2_body.extend_from_slice(&make_table_header(1, 0));
        table2_body.extend_from_slice(&(chunk0_file_off | 0x8000_0000).to_le_bytes());
        append1("table2", &table2_body);

        append1("next", &[]);

        // --- segment 2 (.E02) ---
        let mut seg2: Vec<u8> = Vec::new();
        write_ewf1_header(&mut seg2, 2);
        let mut append2 = |typ: &str, body: &[u8]| -> u64 {
            let start_offset = seg2.len() as u64;
            let size = (EWF1_SECTION_DESCRIPTOR_SIZE + body.len()) as u64;
            let desc = make_section_descriptor(typ, start_offset, size);
            seg2.extend_from_slice(&desc);
            seg2.extend_from_slice(body);
            start_offset
        };

        let sectors2_start = append2("sectors", &chunk1_z);
        let chunk1_file_off = (sectors2_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;

        let mut table2_body2 = Vec::new();
        table2_body2.extend_from_slice(&make_table_header(1, 0));
        table2_body2.extend_from_slice(&(chunk1_file_off | 0x8000_0000).to_le_bytes());
        append2("table2", &table2_body2);

        append2("done", &[]);

        let p1 = base.with_extension("E01");
        let p2 = base.with_extension("E02");
        std::fs::write(&p1, &seg1)?;
        std::fs::write(&p2, &seg2)?;

        let img = EwfReader::open(&p2)?; // open from non-first segment should still discover the set
        assert_eq!(img.len(), 1024);

        let mut buf = vec![0u8; 1024];
        img.read_exact_at(0, &mut buf)?;
        assert_eq!(&buf[..512], &chunk0[..]);
        assert_eq!(&buf[512..], &chunk1[..]);

        Ok(())
    }

    #[test]
    fn test_lef_l01_single_file_read() -> Result<()> {
        let chunk = hello_chunk_512();

        let mut file: Vec<u8> = Vec::new();
        write_lvf_header(&mut file, 1);

        let mut append_section = |typ: &str, body: &[u8]| -> u64 {
            let start_offset = file.len() as u64;
            let size = (EWF1_SECTION_DESCRIPTOR_SIZE + body.len()) as u64;
            let desc = make_section_descriptor(typ, start_offset, size);
            file.extend_from_slice(&desc);
            file.extend_from_slice(body);
            start_offset
        };

        // data section: number_of_chunks is 0 for L01, but chunk geometry is still present.
        let mut data_body = vec![0u8; 24];
        data_body[0..4].copy_from_slice(&1u32.to_le_bytes()); // version/unknown
        data_body[4..8].copy_from_slice(&0u32.to_le_bytes()); // number_of_chunks (often 0)
        data_body[8..12].copy_from_slice(&1u32.to_le_bytes()); // sectors_per_chunk
        data_body[12..16].copy_from_slice(&512u32.to_le_bytes()); // bytes_per_sector
        data_body[16..24].copy_from_slice(&1u64.to_le_bytes()); // number_of_sectors
        append_section("data", &data_body);

        // sectors: uncompressed chunk + Adler32 of chunk bytes
        let mut sectors_body = Vec::new();
        sectors_body.extend_from_slice(&chunk);
        let checksum = adler32_rfc1950(&chunk);
        sectors_body.extend_from_slice(&checksum.to_le_bytes());
        let sectors_start = append_section("sectors", &sectors_body);
        let chunk_file_off = (sectors_start + EWF1_SECTION_DESCRIPTOR_SIZE as u64) as u32;

        // table2: one entry, base_offset=0, no compression flag.
        let mut table2_body: Vec<u8> = Vec::new();
        table2_body.extend_from_slice(&make_table_header(1, 0));
        table2_body.extend_from_slice(&chunk_file_off.to_le_bytes());
        append_section("table2", &table2_body);

        // ltree: EnCase 7 style serialized tree (UTF-16LE without BOM).
        let ltree_text = ENCASE7_TREE_SINGLE_HELLO_TXT;
        let ltree_data = encode_utf16le_no_bom(ltree_text);

        let mut ltree_hdr = [0u8; 48];
        let md5 = {
            let mut h = Md5::new();
            h.update(&ltree_data);
            let d = h.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..]);
            out
        };
        ltree_hdr[0..16].copy_from_slice(&md5);
        ltree_hdr[16..24].copy_from_slice(&(ltree_data.len() as u64).to_le_bytes());
        // checksum at 24..28 filled later
        let mut hdr_for_checksum = ltree_hdr;
        hdr_for_checksum[24..28].fill(0);
        let hdr_checksum = adler32_rfc1950(&hdr_for_checksum);
        ltree_hdr[24..28].copy_from_slice(&hdr_checksum.to_le_bytes());

        let mut ltree_body = Vec::new();
        ltree_body.extend_from_slice(&ltree_hdr);
        ltree_body.extend_from_slice(&ltree_data);
        append_section("ltree", &ltree_body);

        append_section("done", &[]);

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("case.L01");
        std::fs::write(&path, &file)?;

        let lef = LefReader::open(&path)?;
        let data = lef.read_file("hello.txt")?;
        assert_eq!(data, b"hello");
        Ok(())
    }

    #[test]
    fn test_parse_encase7_tree_extracts_entry_metadata_and_directories() -> Result<()> {
        // This is a minimal EnCase 7-style tree with one directory ("dir") and one file
        // ("dir/file.txt"), including basic metadata fields used by `ewfinfo` outputs.
        //
        // The field identifiers match the ones observed in libewf’s tests
        // (`external/libewf/tests/ewf_test_single_files.c` / `ewf_test_ltree_section.c`):
        // - id: file identifier
        // - ac/wr/mo/cr: access/write/metadata-change/creation times (seconds since epoch)
        let tree = concat!(
            "2\n",
            "rec\n",
            "tb\n",
            "5\n",
            "\n",
            "entry\n",
            "1\t1\n",
            "p\tn\tid\tac\twr\tmo\tcr\tls\tbe\n",
            "0\t1\n", // root children
            "1\n",    // root values (p=1)
            "0\t1\n", // dir children
            "1\tdir\t1\t10\t20\t30\t40\t0\t\n",
            "0\t0\n", // file children
            "\tfile.txt\t42\t100\t200\t300\t400\t5\t1 0 5\n",
            "\n",
        );

        let (_total, entries) = parse_encase7_tree(tree)?;

        let dir = entries.iter().find(|e| e.path == "dir").expect("dir");
        assert!(dir.is_dir);
        assert_eq!(dir.size, 0);
        assert!(dir.extents.is_empty());
        assert_eq!(dir.file_identifier, Some(1));
        assert_eq!(dir.access_time, Some(10));
        assert_eq!(dir.modification_time, Some(20));
        assert_eq!(dir.entry_modification_time, Some(30));
        assert_eq!(dir.creation_time, Some(40));

        let file = entries
            .iter()
            .find(|e| e.path == "dir/file.txt")
            .expect("dir/file.txt");
        assert!(!file.is_dir);
        assert_eq!(file.size, 5);
        assert_eq!(file.extents, vec![LefExtent { offset: 0, size: 5 }]);
        assert_eq!(file.file_identifier, Some(42));
        assert_eq!(file.access_time, Some(100));
        assert_eq!(file.modification_time, Some(200));
        assert_eq!(file.entry_modification_time, Some(300));
        assert_eq!(file.creation_time, Some(400));

        Ok(())
    }

    #[test]
    fn test_lef_lx01_single_file_read() -> Result<()> {
        let chunk = hello_chunk_512();

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("case.Lx01");

        let set_id = [9u8; 16];
        let mut f = Ewf2TestFile::new_lx01(set_id);
        f.device_information(512, 1);
        f.case_data(1, 1);
        let (chunk_data_offset, chunk_data_size) = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(
            0,
            &[Ewf2SectorTableEntrySpec {
                offset: chunk_data_offset,
                size: chunk_data_size,
                flags: Ewf2ChunkDataFlags::CHECKSUMED,
            }],
        );
        let _ = f.single_files_data(ENCASE7_TREE_SINGLE_HELLO_TXT);
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let lef = LefReader::open(&path)?;
        let data = lef.read_file("hello.txt")?;
        assert_eq!(data, b"hello");
        Ok(())
    }

    #[test]
    fn test_lef_lx01_single_files_data_read_is_clamped_to_section_bounds() -> Result<()> {
        let chunk = hello_chunk_512();

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("case-malformed-size.Lx01");

        let set_id = [0x55u8; 16];
        let mut f = Ewf2TestFile::new_lx01(set_id);
        f.device_information(512, 1);
        f.case_data(1, 1);

        let (chunk_data_offset, chunk_data_size) = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(
            0,
            &[Ewf2SectorTableEntrySpec {
                offset: chunk_data_offset,
                size: chunk_data_size,
                flags: Ewf2ChunkDataFlags::CHECKSUMED,
            }],
        );

        // Single files data (0x20): EnCase 7 style tree (UTF-16LE without BOM).
        let single = f.single_files_data(ENCASE7_TREE_SINGLE_HELLO_TXT);

        // Add a "poison" section whose bytes look like a new (invalid) `rec` category. If we
        // over-read beyond the single-files section bounds, parsing will fail.
        let poison_text = "\n\nrec\nx\n";
        let poison = f.utf16le_no_bom_section(Ewf2SectionType::Unknown(0xdead_beef), poison_text);

        // Corrupt the single-files section descriptor's `data_size` to claim the section extends
        // past its descriptor and into the following section.
        //
        // `open_lx01` must clamp reads using `data_len` (which is bounded by the descriptor offset),
        // otherwise it can read bytes from the descriptor/next section.
        // Inflate `data_size` enough that a buggy `data_size - padding_size` read would include:
        // - the section's own padding bytes,
        // - the section descriptor,
        // - and the full poison payload.
        //
        // We add `pad` twice so the buggy read length includes the original padding (otherwise it
        // might only read a prefix of `poison`, which makes the regression less deterministic).
        let inflated_data_size = single
            .unpadded_len
            .saturating_add(u64::from(single.pad).saturating_mul(2))
            .saturating_add(EWF2_SECTION_DESCRIPTOR_SIZE as u64)
            .saturating_add(poison.unpadded_len);
        f.patch_descriptor_data_size(single.desc_off, inflated_data_size)?;

        f.done();
        std::fs::write(&path, f.into_bytes())?;

        let lef = LefReader::open(&path)?;
        let data = lef.read_file("hello.txt")?;
        assert_eq!(data, b"hello");
        Ok(())
    }

    #[test]
    fn test_lef_lx01_rejects_zero_sectors_per_chunk() -> Result<()> {
        // Regression test: EWF2-Lx01 parsing must reject sb=0 (sectors per chunk).
        //
        // Prior to the fix, this could yield `chunk_size == 0`, allowing `LefReader::open()` to
        // succeed and causing a division-by-zero panic later when reading file contents.
        let chunk = hello_chunk_512();

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bad.Lx01");

        let set_id = [0x44u8; 16];
        let mut f = Ewf2TestFile::new_lx01(set_id);
        f.device_information(512, 1);
        f.case_data(0, 0);
        let _ = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(0, &[]);
        let _ = f.single_files_data(ENCASE7_TREE_SINGLE_HELLO_TXT);
        f.done();
        std::fs::write(&path, f.into_bytes())?;

        let err = LefReader::open(&path).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        Ok(())
    }

    #[test]
    fn test_lef_lx01_rejects_zero_bytes_per_sector() -> Result<()> {
        // Regression test: EWF2-Lx01 parsing must reject bp=0 (bytes per sector).
        let chunk = hello_chunk_512();

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bad-bp0.Lx01");

        let set_id = [0x45u8; 16];
        let mut f = Ewf2TestFile::new_lx01(set_id);
        f.device_information(0, 1);
        f.case_data(1, 0);
        let _ = f.sector_data_uncompressed_chunk(&chunk);
        f.sector_table(0, &[]);
        let _ = f.single_files_data(ENCASE7_TREE_SINGLE_HELLO_TXT);
        f.done();

        std::fs::write(&path, f.into_bytes())?;

        let err = LefReader::open(&path).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        Ok(())
    }

    #[test]
    fn test_parse_ewf1_header_ascii_av_maps_to_acquiry_software_version() -> Result<()> {
        let header = concat!(
            "1\r\n",
            "main\r\n",
            "c\tn\ta\te\tt\tav\tov\tm\tu\tp\tr\r\n",
            "1\t1.1\tDesc\tExam\tNotes\tVERS\tLinux\t2006-01-02 03:04:05\t2006-01-02 03:04:05\t0\tn\r\n"
        );

        let mut out = crate::metadata::HeaderValues::default();
        crate::ewf1::header::Ewf1HeaderAscii::new(header.as_bytes()).parse_into(&mut out)?;

        assert_eq!(out.acquisition_software_version.as_deref(), Some("VERS"));
        assert!(out.acquisition_software.is_none());
        Ok(())
    }

    #[test]
    fn test_parse_ewf1_header2_av_maps_to_acquiry_software_version() -> Result<()> {
        let header2 = concat!(
            "1\n",
            "main\n",
            "a\tc\tn\te\tt\tmd\tsn\tav\tov\tm\tu\tp\n",
            "Desc\t1\t1.1\tExam\tNotes\t\t\tVERS\tLinux\t2006-01-02 03:04:05\t2006-01-02 03:04:05\t0\n"
        );

        let mut out = crate::metadata::HeaderValues::default();
        let bytes = encode_utf16le_with_bom(header2);
        crate::ewf1::header::Ewf1Header2Utf16Le::new(&bytes).parse_into(&mut out)?;

        assert_eq!(out.acquisition_software_version.as_deref(), Some("VERS"));
        assert!(out.acquisition_software.is_none());
        Ok(())
    }

    #[test]
    fn test_ewf1_image_metadata_extracts_header_volume_and_digests() -> Result<()> {
        use crate::writer::{
            Ewf1CompressionLevel, Ewf1Format, EwfHeaderValues, EwfWriter, EwfWriterOptions,
        };

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ewfinfo.E01");

        let mut opts = EwfWriterOptions::new(Ewf1Format::E01, 1_474_560);
        opts.bytes_per_sector = 512;
        opts.sectors_per_chunk = 64;
        opts.error_granularity = Some(7);
        opts.compression_level = Ewf1CompressionLevel::None;
        let set_id = [
            0x86, 0x99, 0x10, 0xfc, 0xe1, 0x43, 0x49, 0x08, 0x93, 0x28, 0xaf, 0xed, 0xf4, 0xa7,
            0xbe, 0x1e,
        ];
        opts.set_identifier = Some(set_id);
        opts.header_values = EwfHeaderValues {
            case_number: "1".to_string(),
            evidence_number: "1.1".to_string(),
            description: "Floppy".to_string(),
            examiner_name: "John D.".to_string(),
            notes: "Just a floppy in my system".to_string(),
            acquisition_datetime: "2006-12-09 10:00:12".to_string(),
            system_datetime: "2006-12-09 10:00:12".to_string(),
            acquisition_software: "ewfacquire".to_string(),
            acquisition_software_version: "20061209".to_string(),
            acquisition_os: "Linux".to_string(),
        };

        let mut w = EwfWriter::create(&path, opts)?;
        w.write(&vec![0u8; 1_474_560])?;
        w.finish()?;

        let img = EwfReader::open(&path)?;
        let meta = img.image_metadata()?;

        assert_eq!(meta.bytes_per_sector, 512);
        assert_eq!(meta.sectors_per_chunk, 64);
        assert_eq!(meta.error_granularity, 7);
        assert_eq!(meta.header_values.case_number.as_deref(), Some("1"));
        assert_eq!(
            meta.header_values.acquisition_software.as_deref(),
            Some("ewfacquire")
        );
        assert_eq!(
            meta.header_values.acquisition_software_version.as_deref(),
            Some("20061209")
        );

        // Set identifier should be present.
        assert_eq!(meta.set_identifier, Some(set_id));

        // Digest hashes should be present.
        assert!(meta.digests.md5.is_some());

        Ok(())
    }

    #[test]
    fn test_ewf2_image_metadata_extracts_set_id_geometry_and_hashes() -> Result<()> {
        use crate::writer::{Ewf2CompressionMethod, Ewf2Writer, Ewf2WriterOptions};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ewfinfo.Ex01");

        let mut opts = Ewf2WriterOptions::new(32 * 1024);
        opts.bytes_per_sector = 512;
        opts.sectors_per_chunk = 64;
        opts.error_granularity = Some(5);
        opts.compression_method = Ewf2CompressionMethod::Zlib;
        let set_id = [
            0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x01, 0x02, 0x03, 0x10, 0x20,
            0x30, 0x40,
        ];
        opts.set_identifier = Some(set_id);

        let mut w = Ewf2Writer::create(&path, opts)?;
        w.write(&vec![0u8; 32 * 1024])?;
        w.finish()?;

        let img = EwfReader::open(&path)?;
        let meta = img.image_metadata()?;

        assert_eq!(meta.bytes_per_sector, 512);
        assert_eq!(meta.sectors_per_chunk, 64);
        assert_eq!(meta.error_granularity, 5);

        // Set identifier should be present.
        assert_eq!(meta.set_identifier, Some(set_id));

        // Hashes should be present.
        assert!(meta.digests.md5.is_some());
        assert!(meta.digests.sha1.is_some());

        Ok(())
    }

    /// The chunk size is an on-disk field and must never size a buffer by itself: a decoded
    /// chunk is as long as what its stored bytes decode to.
    #[test]
    fn test_chunk_size_never_sizes_a_buffer() -> Result<()> {
        let huge = 1usize << 60;

        // A chunk that should be full but isn't is refused.
        let stored = [0u8; 64];
        let err = decode_chunk_v1(&stored, false, huge, huge).unwrap_err();
        assert!(
            err.to_string().contains("short uncompressed chunk"),
            "{err}"
        );

        let compressed = zlib_compress(&[7u8; 4096]);
        let err = decode_chunk_v1(&compressed, true, huge, huge).unwrap_err();
        assert!(err.to_string().contains("short compressed chunk"), "{err}");

        // A short last chunk of such a volume decodes to the bytes it holds, not to a buffer of
        // the chunk size (asking for 2^60 bytes aborted the process).
        let out = decode_chunk_v1(&compressed, true, huge, 4096)?;
        assert_eq!(out, vec![7u8; 4096]);
        assert!(out.capacity() <= 32 * 1024);

        let mut stored = vec![9u8; 1000];
        stored.extend_from_slice(&adler32_rfc1950(&[9u8; 1000]).to_le_bytes());
        let out = decode_chunk_v1(&stored, false, huge, 1000)?;
        assert_eq!(out, vec![9u8; 1000]);
        Ok(())
    }

    /// Chunk `i` of the tests below: its index, as 8 bytes repeated.
    fn test_chunk(i: u64) -> Result<Chunk> {
        Ok(Chunk::Pattern(i.to_le_bytes()))
    }

    /// A decoder of [`test_chunk`]s that counts the chunks that it decodes.
    fn counting(decoded: &AtomicU64) -> impl Fn(u64) -> Result<Chunk> + Sync + '_ {
        move |i| {
            decoded.fetch_add(1, Ordering::Relaxed);
            test_chunk(i)
        }
    }

    fn new_cache(capacity: usize) -> ChunkCache {
        Mutex::new(LruCache::new(NonZeroUsize::new(capacity).expect("not 0")))
    }

    /// Holds each thread that enters until two different threads have entered, or 10 s have
    /// passed, so that a test of two threads decoding does not depend on how soon a spawned
    /// thread starts.
    #[derive(Default)]
    struct MeetTwo {
        seen: Mutex<std::collections::HashSet<std::thread::ThreadId>>,
        entered: std::sync::Condvar,
    }

    impl MeetTwo {
        fn enter(&self) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut seen = self.seen.lock().expect("poisoned");
            seen.insert(std::thread::current().id());
            self.entered.notify_all();
            while seen.len() < 2 {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                seen = self.entered.wait_timeout(seen, left).expect("poisoned").0;
            }
        }

        fn threads(&self) -> usize {
            self.seen.lock().expect("poisoned").len()
        }
    }

    /// Chunks of `size` bytes that decode on 4 threads whenever a window misses 2 chunks or
    /// more, a window of `window` chunks at a time.
    fn test_chunks<'a>(
        media_len: u64,
        size: usize,
        cache: &'a ChunkCache,
        decode: &'a (dyn Fn(u64) -> Result<Chunk> + Sync),
        window: usize,
    ) -> Chunks<'a> {
        Chunks {
            window_chunks: window,
            parallel_min_bytes: 0,
            spare: Some(AtomicUsize::new(3)),
            ..Chunks::new(media_len, size, cache, decode)
        }
    }

    /// What reading `len` bytes at `offset` of chunks of `size` gives, one chunk at a time.
    fn read_one_by_one(
        size: usize,
        offset: u64,
        len: usize,
        decode: &dyn Fn(u64) -> Result<Chunk>,
    ) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let within = (at % size as u64) as usize;
            let take = (len - done).min(size - within);
            decode(at / size as u64)?.copy_to(within, &mut out[done..done + take]);
            done += take;
        }
        Ok(out)
    }

    #[test]
    fn test_parallel_read_gives_the_bytes_of_a_read_one_chunk_at_a_time() -> Result<()> {
        let size = 64usize;
        let media_len = size as u64 * 100;
        let threads = MeetTwo::default();
        let decode = |i: u64| {
            threads.enter();
            test_chunk(i)
        };
        // Windows of 3 chunks, and of all of them; reads that start and end inside chunks;
        // each with the cache empty, and again with what the first read cached.
        for window in [3, WINDOW_CHUNKS] {
            for (offset, len) in [
                (0, media_len as usize),
                (5, 1000),
                (63, 2),
                (640, 6400 - 640),
            ] {
                let cache = new_cache(16);
                for _ in 0..2 {
                    let mut buf = vec![0xAAu8; len];
                    test_chunks(media_len, size, &cache, &decode, window).read(offset, &mut buf)?;
                    assert_eq!(buf, read_one_by_one(size, offset, len, &test_chunk)?);
                }
            }
        }
        assert!(threads.threads() > 1);
        Ok(())
    }

    #[test]
    fn test_parallel_read_fails_with_the_first_corrupt_chunk() {
        let size = 64usize;
        let media_len = size as u64 * 100;
        let decode = |i: u64| {
            if i == 40 || i == 70 {
                Err(Error::Corrupt(format!("chunk {i} is corrupt")))
            } else {
                test_chunk(i)
            }
        };
        for window in [3, WINDOW_CHUNKS] {
            for (offset, len, first_bad) in
                [(0, 6400, 40), (41 * 64, 2000, 70), (39 * 64 + 10, 100, 40)]
            {
                let cache = new_cache(256);
                let chunks = test_chunks(media_len, size, &cache, &decode, window);
                let err = chunks.read(offset, &mut vec![0u8; len]).unwrap_err();
                let one_by_one = read_one_by_one(size, offset, len, &decode).unwrap_err();
                assert_eq!(err.to_string(), one_by_one.to_string());
                assert!(
                    err.to_string().contains(&format!("chunk {first_bad} ")),
                    "{err}"
                );
                // The chunks before the bad one are cached; the bad one and those after it
                // are not.
                let cache = cache.lock().expect("poisoned");
                let first = offset / size as u64;
                assert!((first..first_bad).all(|i| cache.contains(&i)));
                assert!(!cache.iter().any(|(&i, _)| i >= first_bad));
            }
        }
    }

    #[test]
    fn test_verify_fails_with_the_first_corrupt_chunk() {
        let size = 64usize;
        let media_len = size as u64 * 100 - 5;
        let decoded = AtomicU64::new(0);
        let count = counting(&decoded);
        let cache = new_cache(8);
        for window in [3, 7, WINDOW_CHUNKS] {
            decoded.store(0, Ordering::Relaxed);
            test_chunks(media_len, size, &cache, &count, window)
                .verify()
                .expect("every chunk decodes");
            assert_eq!(decoded.load(Ordering::Relaxed), 100);
        }
        assert_eq!(cache.lock().expect("poisoned").len(), 0);

        let decode = |i: u64| {
            if i == 40 || i == 70 {
                Err(Error::Corrupt(format!("chunk {i} is corrupt")))
            } else {
                test_chunk(i)
            }
        };
        for window in [3, WINDOW_CHUNKS] {
            let err = test_chunks(media_len, size, &cache, &decode, window)
                .verify()
                .unwrap_err();
            let first = read_one_by_one(size, 0, media_len as usize, &decode).unwrap_err();
            assert_eq!(err.to_string(), first.to_string());
            assert!(err.to_string().contains("chunk 40 "), "{err}");
        }
    }

    #[test]
    fn test_reads_at_and_past_the_end() -> Result<()> {
        let size = 64usize;
        let media_len = size as u64 * 10 - 7;
        let cache = new_cache(256);
        let chunks = test_chunks(media_len, size, &cache, &test_chunk, WINDOW_CHUNKS);
        let read = |offset: u64, len: usize| {
            let mut buf = vec![0u8; len];
            chunks.read(offset, &mut buf).map(|()| buf)
        };
        assert_eq!(read(media_len, 0)?, Vec::<u8>::new());
        assert!(read(u64::MAX, 0).is_err());
        for (offset, len) in [(media_len, 1), (media_len - 10, 11), (u64::MAX - 2, 8)] {
            let err = read(offset, len).unwrap_err();
            assert!(
                matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof),
                "{err:?}"
            );
        }
        // The whole media, up to its last byte.
        let all = read(0, media_len as usize)?;
        assert_eq!(
            all,
            read_one_by_one(size, 0, media_len as usize, &test_chunk)?
        );
        Ok(())
    }

    #[test]
    fn test_window_size() {
        assert_eq!(window_chunks(1), WINDOW_CHUNKS);
        assert_eq!(window_chunks(32 * 1024), 512);
        assert_eq!(window_chunks(64 * 1024 * 1024), 1);
        assert_eq!(window_chunks(usize::MAX), 1);
    }

    /// With chunks of 1 byte, a read proceeds [`WINDOW_CHUNKS`] chunks at a time: no chunk is
    /// decoded before every chunk of the windows before its own is.
    #[test]
    fn test_a_read_of_tiny_chunks_goes_a_bounded_window_at_a_time() -> Result<()> {
        let len = 3 * WINDOW_CHUNKS + 5;
        let decoded = AtomicU64::new(0);
        let latest_window = Mutex::new(0usize);
        let decode = |i: u64| {
            decoded.fetch_add(1, Ordering::Relaxed);
            let window = i as usize / WINDOW_CHUNKS;
            let mut latest = latest_window.lock().expect("poisoned");
            assert!(window >= *latest, "chunk {i} after window {latest}");
            *latest = window;
            Ok(Chunk::Pattern([i as u8; 8]))
        };
        let cache = new_cache(chunk_cache_capacity(1).get());
        let mut buf = vec![0u8; len];
        let chunks = Chunks {
            spare: Some(AtomicUsize::new(3)),
            ..Chunks::new(len as u64, 1, &cache, &decode)
        };
        assert_eq!(chunks.window_chunks, WINDOW_CHUNKS);
        chunks.read(0, &mut buf)?;
        assert!(buf.iter().enumerate().all(|(i, &b)| b == i as u8));
        assert_eq!(decoded.into_inner(), len as u64);
        Ok(())
    }

    /// A window goes parallel by the bytes it must decode: 4 chunks of 512 bytes decode on the
    /// calling thread, 3 chunks of 1 MiB on several.
    #[test]
    fn test_a_window_goes_parallel_by_the_bytes_to_decode() -> Result<()> {
        let size = 512usize;
        let threads = Mutex::new(std::collections::HashSet::new());
        let decode = |i: u64| {
            threads
                .lock()
                .expect("poisoned")
                .insert(std::thread::current().id());
            test_chunk(i)
        };
        let cache = new_cache(256);
        let chunks = Chunks {
            spare: Some(AtomicUsize::new(3)),
            ..Chunks::new(size as u64 * 8, size, &cache, &decode)
        };
        chunks.read(0, &mut vec![0u8; 4 * size])?;
        let threads = threads.into_inner().expect("poisoned");
        assert_eq!(threads.len(), 1);
        assert!(threads.contains(&std::thread::current().id()));

        let size = 1usize << 20;
        let threads = MeetTwo::default();
        let decode = |i: u64| {
            threads.enter();
            test_chunk(i)
        };
        let cache = new_cache(256);
        let chunks = Chunks {
            spare: Some(AtomicUsize::new(3)),
            ..Chunks::new(size as u64 * 8, size, &cache, &decode)
        };
        chunks.read(0, &mut vec![0u8; 3 * size])?;
        assert!(threads.threads() > 1);
        Ok(())
    }

    /// The first caller holds every helper slot until its window finishes. A second
    /// caller must still be able to finish a large read, without spawning another helper.
    #[test]
    fn test_a_saturated_window_leaves_other_callers_free_to_decode() -> Result<()> {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let size = 1 << 20;
        let caller = std::thread::current().id();
        let extra = AtomicBool::new(false);
        let (started, ready) = channel();
        let (release, wait) = channel();
        let wait = Mutex::new(wait);
        let timeout = Duration::from_secs(10);
        let decode = |i| {
            if i == 0 {
                started.send(()).unwrap();
                wait.lock().unwrap().recv_timeout(timeout).unwrap();
            } else if i >= 4 && std::thread::current().id() != caller {
                extra.store(true, Ordering::Relaxed);
            }
            test_chunk(i)
        };
        let cache = new_cache(1);
        let chunks = test_chunks((7 * size) as u64, size, &cache, &decode, 4);
        let mut first = vec![0; 4 * size];
        let mut second = vec![0; 3 * size];
        std::thread::scope(|scope| -> Result<()> {
            let other = scope.spawn(|| chunks.read(0, &mut first));
            ready.recv_timeout(timeout).unwrap();
            assert!(chunks.reserve_helpers(3).is_none());
            let result = chunks.read((4 * size) as u64, &mut second);
            release.send(()).unwrap();
            other.join().unwrap()?;
            result
        })?;
        assert_eq!(chunks.reserve_helpers(4).unwrap().count, 3);
        assert!(
            !extra.load(Ordering::Relaxed),
            "second read spawned extra decoders"
        );
        assert_eq!(first, read_one_by_one(size, 0, first.len(), &test_chunk)?);
        assert_eq!(
            second,
            read_one_by_one(size, (4 * size) as u64, second.len(), &test_chunk)?
        );
        Ok(())
    }

    #[test]
    fn test_threads_per_window() {
        let cache = new_cache(1);
        let threads = |chunk_size: usize, cores: usize, misses: usize| {
            Chunks {
                spare: Some(AtomicUsize::new(cores - 1)),
                ..Chunks::new(u64::MAX, chunk_size, &cache, &test_chunk)
            }
            .reserve_helpers(misses)
            .map_or(1, |helpers| 1 + helpers.count)
        };
        // Less than two threads' worth of bytes: the calling thread alone.
        assert_eq!(threads(512, 64, 4), 1);
        assert_eq!(threads(32 * 1024, 64, 3), 1);
        // One thread per 64 KiB to decode, at most one per chunk, per core, and 16.
        assert_eq!(threads(32 * 1024, 64, 4), 2);
        assert_eq!(threads(32 * 1024, 64, 32), 16);
        assert_eq!(threads(32 * 1024, 64, 512), 16);
        assert_eq!(threads(32 * 1024, 4, 512), 4);
        assert_eq!(threads(1 << 20, 64, 3), 3);
        assert_eq!(threads(usize::MAX, 64, 2), 2);
    }

    /// After a read fails, the chunks just before the failing one are cached, as many as the
    /// cache holds, though the window holds more chunks than that.
    #[test]
    fn test_a_failed_read_caches_the_chunks_just_before_the_failing_one() {
        let size = 64usize;
        let decode = |i: u64| {
            if i == 13 {
                Err(Error::Corrupt(format!("chunk {i} is corrupt")))
            } else {
                test_chunk(i)
            }
        };
        let cache = new_cache(8);
        let chunks = test_chunks(size as u64 * 100, size, &cache, &decode, 32);
        chunks.read(10, &mut vec![0u8; 30 * size]).unwrap_err();
        let mut cached: Vec<u64> = cache
            .lock()
            .expect("poisoned")
            .iter()
            .map(|(&i, _)| i)
            .collect();
        cached.sort_unstable();
        assert_eq!(cached, (5..13).collect::<Vec<u64>>());
        // The last of them is the most recently used.
        let cache = cache.lock().expect("poisoned");
        assert_eq!(cache.peek_mru().map(|(&i, _)| i), Some(12));
    }

    /// Reads one after the other, each starting in the last chunk of the read before, decode
    /// each chunk once, though each read's window holds more chunks than the cache.
    #[test]
    fn test_sequential_unaligned_reads_decode_each_chunk_once() -> Result<()> {
        let size = 64usize;
        let media_len = size as u64 * 100;
        let decoded = AtomicU64::new(0);
        let decode = counting(&decoded);
        for (window, read_len) in [(16, 1000usize), (16, 30 * size + 7), (3, 200)] {
            decoded.store(0, Ordering::Relaxed);
            let cache = new_cache(8);
            let chunks = test_chunks(media_len, size, &cache, &decode, window);
            let mut offset = 10u64;
            while offset < media_len {
                let len = read_len.min((media_len - offset) as usize);
                let mut buf = vec![0u8; len];
                chunks.read(offset, &mut buf)?;
                assert_eq!(buf, read_one_by_one(size, offset, len, &test_chunk)?);
                offset += len as u64;
            }
            assert_eq!(
                decoded.load(Ordering::Relaxed),
                100,
                "window {window}, reads of {read_len}"
            );
        }
        Ok(())
    }

    /// A read of chunks that are all cached decodes none of them.
    #[test]
    fn test_a_read_of_cached_chunks_decodes_none() -> Result<()> {
        let size = 64usize;
        let decoded = AtomicU64::new(0);
        let decode = counting(&decoded);
        let cache = new_cache(256);
        let chunks = test_chunks(size as u64 * 100, size, &cache, &decode, WINDOW_CHUNKS);
        let mut buf = vec![0u8; 20 * size + 3];
        chunks.read(30, &mut buf)?;
        assert_eq!(decoded.swap(0, Ordering::Relaxed), 21);
        for _ in 0..3 {
            chunks.read(30, &mut buf)?;
        }
        // Reads within one chunk, cached and not.
        chunks.read(64 * 5 + 1, &mut [0u8; 10])?;
        assert_eq!(decoded.load(Ordering::Relaxed), 0);
        let mut within = [0u8; 10];
        chunks.read(64 * 50 + 1, &mut within)?;
        assert_eq!(decoded.load(Ordering::Relaxed), 1);
        assert_eq!(
            within[..],
            read_one_by_one(size, 64 * 50 + 1, 10, &test_chunk)?[..]
        );
        chunks.read(64 * 50 + 1, &mut within)?;
        assert_eq!(decoded.load(Ordering::Relaxed), 1);
        Ok(())
    }

    /// Where chunk `chunk_index` of `reader` is stored: its segment file and byte range.
    fn stored_chunk_range(reader: &EwfReader, chunk_index: u64) -> Result<(PathBuf, u64, u64)> {
        match &reader.inner {
            InnerReader::Ewf1(r) => {
                let (segment, group, idx) = r.group_for_chunk(chunk_index)?;
                let (start, end, _) = chunk_range_v1(group, idx)?;
                Ok((segment.path.clone(), start, end))
            }
            InnerReader::Ewf2(r) => {
                let (segment, group, idx) = r.group_for_chunk(chunk_index)?;
                let entry = &group.entries[idx];
                let start = u64::from_le_bytes(entry.offset_raw);
                Ok((segment.path.clone(), start, start + u64::from(entry.size)))
            }
        }
    }

    /// Writes `data` as a compressed E01 and as a compressed Ex01 of 4 KiB chunks, and returns
    /// the first segment file of each.
    fn write_compressed_images(dir: &Path, data: &[u8]) -> Result<Vec<PathBuf>> {
        let e01 = dir.join("image.E01");
        let mut opts =
            crate::writer::EwfWriterOptions::new(crate::writer::Ewf1Format::E01, data.len() as u64);
        opts.sectors_per_chunk = 8;
        let mut w = crate::writer::EwfWriter::create(&e01, opts)?;
        w.write_all(data)?;
        w.finish()?;

        let ex01 = dir.join("image.Ex01");
        let mut opts = crate::writer::Ewf2WriterOptions::new(data.len() as u64);
        opts.sectors_per_chunk = 8;
        let mut w = crate::writer::Ewf2Writer::create(&ex01, opts)?;
        w.write_all(data)?;
        w.finish()?;
        Ok(vec![e01, ex01])
    }

    /// The real readers, compressed chunks read in one call: the same bytes as reads of one
    /// chunk at a time, and with a chunk damaged inside the file, the same error, from a read
    /// and from `verify`.
    #[test]
    fn test_one_read_of_a_compressed_image_matches_reads_of_one_chunk() -> Result<()> {
        let chunk_size = 4096usize;
        let chunks = 64usize;
        // Compressible, and different in every chunk; the last chunk is 2 sectors short.
        let data: Vec<u8> = (0..chunks * chunk_size - 1024)
            .map(|i| ((i / 13) as u8).wrapping_mul(31) ^ (i / chunk_size) as u8)
            .collect();
        let dir = tempfile::tempdir()?;
        for path in write_compressed_images(dir.path(), &data)? {
            let one_by_one = |reader: &EwfReader| -> Result<Vec<u8>> {
                let mut out = vec![0u8; data.len()];
                for (i, piece) in out.chunks_mut(chunk_size).enumerate() {
                    reader.read_exact_at((i * chunk_size) as u64, piece)?;
                }
                Ok(out)
            };
            let whole = |reader: &EwfReader| -> Result<Vec<u8>> {
                let mut out = vec![0u8; data.len()];
                reader.read_exact_at(0, &mut out)?;
                Ok(out)
            };
            assert_eq!(whole(&EwfReader::open(&path)?)?, data, "{path:?}");
            assert_eq!(one_by_one(&EwfReader::open(&path)?)?, data, "{path:?}");
            EwfReader::open(&path)?.verify(VerifyOptions::default())?;

            // Damage the stored bytes of chunk 37 in the middle.
            let bad = 37u64;
            let (segment, start, end) = stored_chunk_range(&EwfReader::open(&path)?, bad)?;
            assert!(
                end - start > 64,
                "chunk {bad} is stored compressed: {start}..{end}"
            );
            let mut bytes = std::fs::read(&segment)?;
            let mid = ((start + end) / 2) as usize;
            for b in &mut bytes[mid - 16..mid + 16] {
                *b ^= 0x5A;
            }
            std::fs::write(&segment, &bytes)?;

            let err = whole(&EwfReader::open(&path)?).unwrap_err();
            let reader = EwfReader::open(&path)?;
            let mut piece = vec![0u8; chunk_size];
            let single = reader
                .read_exact_at(bad * chunk_size as u64, &mut piece)
                .unwrap_err();
            assert_eq!(err.to_string(), single.to_string(), "{path:?}");
            let err = one_by_one(&reader).unwrap_err();
            assert_eq!(err.to_string(), single.to_string(), "{path:?}");
            let err = EwfReader::open(&path)?
                .verify(VerifyOptions::default())
                .unwrap_err();
            assert_eq!(err.to_string(), single.to_string(), "{path:?}");
            // The chunks around it still read.
            let mut around = vec![0u8; 2 * chunk_size];
            reader.read_exact_at((bad - 2) * chunk_size as u64, &mut around)?;
            assert_eq!(
                around,
                data[(bad as usize - 2) * chunk_size..bad as usize * chunk_size]
            );
        }
        Ok(())
    }

    #[test]
    fn test_pattern_copy_matches_the_pattern_at_every_offset() {
        let pattern = [10u8, 11, 12, 13, 14, 15, 16, 17];
        for within in [0usize, 1, 7, 8, 13, (1 << 30) + 3] {
            for len in [0usize, 1, 7, 8, 9, 31] {
                let mut buf = vec![0xAAu8; len];
                copy_pattern(&pattern, within, &mut buf);
                let expected: Vec<u8> = (0..len).map(|i| pattern[(within + i) % 8]).collect();
                assert_eq!(buf, expected, "within {within}, len {len}");
            }
        }
    }

    #[test]
    fn test_cached_chunks_share_the_decoded_bytes() -> Result<()> {
        let size = 32 * 1024;
        let address = AtomicUsize::new(0);
        let decode = |_| {
            let bytes = vec![7; size];
            address.store(bytes.as_ptr() as usize, Ordering::Relaxed);
            Ok(Chunk::Data(Arc::new(bytes)))
        };
        let cache = new_cache(1);
        let mut out = [0; 1];
        Chunks::new(size as u64, size, &cache, &decode).read(0, &mut out)?;
        assert_eq!(out, [7]);
        let cache = cache.lock().unwrap();
        let Some(Chunk::Data(bytes)) = cache.peek(&0) else {
            panic!("missing chunk");
        };
        assert_eq!(bytes.as_ptr() as usize, address.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn test_inflate_capacity_stays_within_the_cache_budget() -> Result<()> {
        // An odd number of sectors can make a growing Vec reserve more than the
        // nominal size of a chunk. The cache must not retain that extra allocation.
        for size in [32 * 1024, 601 * 512] {
            let compressed = zlib_compress(&vec![7; size]);
            let bytes = inflate_chunk(&compressed, size, size)?;
            assert_eq!(bytes.len(), size);
            assert!(
                bytes.capacity() * chunk_cache_capacity(size).get() <= CHUNK_CACHE_BYTES,
                "size {size}, capacity {}",
                bytes.capacity()
            );
        }
        Ok(())
    }

    #[test]
    fn test_chunk_copy_reads_zeros_past_the_decoded_bytes() {
        let chunk = Chunk::Data(vec![1u8, 2, 3, 4].into());
        let mut buf = [0xAAu8; 6];
        chunk.copy_to(2, &mut buf);
        assert_eq!(buf, [3, 4, 0, 0, 0, 0]);
        let mut buf = [0xAAu8; 3];
        chunk.copy_to(1 << 40, &mut buf);
        assert_eq!(buf, [0, 0, 0]);

        // A pattern-fill chunk needs no buffer at all, however large the chunk size is.
        let chunk = Chunk::Pattern([0, 1, 2, 3, 4, 5, 6, 7]);
        let mut buf = [0xAAu8; 10];
        chunk.copy_to(13, &mut buf);
        assert_eq!(buf, [5, 6, 7, 0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn test_compressed_chunk_is_cut_at_the_chunk_size() -> Result<()> {
        let compressed = zlib_compress(&vec![3u8; 10_000]);
        let out = decode_chunk_v1(&compressed, true, 4096, 4096)?;
        assert_eq!(out, vec![3u8; 4096]);
        Ok(())
    }

    #[test]
    fn test_highly_compressible_chunk_still_decodes() -> Result<()> {
        // 1 MiB of zeros deflates at close to the format's best ratio.
        let chunk_size = 1024 * 1024;
        let compressed = zlib_compress(&vec![0u8; chunk_size]);
        assert!(compressed.len() * 1000 < chunk_size);
        let out = decode_chunk_v1(&compressed, true, chunk_size, chunk_size)?;
        assert_eq!(out.len(), chunk_size);
        assert!(out.iter().all(|&b| b == 0));
        Ok(())
    }

    #[test]
    fn test_chunk_cache_is_bounded_in_bytes() {
        assert_eq!(chunk_cache_capacity(512).get(), 256);
        assert_eq!(chunk_cache_capacity(32 * 1024).get(), 256);
        assert_eq!(chunk_cache_capacity(16 * 1024 * 1024).get(), 4);
        assert_eq!(chunk_cache_capacity(usize::MAX).get(), 1);
    }

    #[test]
    fn test_expected_chunk_len() {
        // 20 sectors in chunks of 16.
        assert_eq!(expected_chunk_len(20 * 512, 16 * 512, 0), 16 * 512);
        assert_eq!(expected_chunk_len(20 * 512, 16 * 512, 1), 4 * 512);
        assert_eq!(expected_chunk_len(32 * 512, 16 * 512, 1), 16 * 512);
        // No chunk exists at or past the end of the media. One that is asked for anyway must
        // not be accepted with nothing in it.
        assert_eq!(expected_chunk_len(32 * 512, 16 * 512, 2), 16 * 512);
        assert_eq!(expected_chunk_len(20 * 512, 16 * 512, 7), 16 * 512);
        assert_eq!(expected_chunk_len(0, 16 * 512, 0), 16 * 512);

        let truncated = zlib_compress(&[7u8; 100]);
        let len = expected_chunk_len(32 * 512, 16 * 512, 2);
        assert!(decode_chunk_v1(&truncated, true, 16 * 512, len).is_err());
    }
}
