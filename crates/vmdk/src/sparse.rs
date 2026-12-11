//! Hosted sparse extents (`KDMV`): `monolithicSparse`, `twoGbMaxExtentSparse` and
//! `streamOptimized` disks.
//!
//! Follows VMware's "Virtual Disk Format 1.1" (and 5.0 for stream-optimized extents), section
//! "Hosted Sparse Extents", and the libvmdk notes on the same structures.

use std::io::Read;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::ZlibDecoder;
use forensic_image::{RawImage, ReadAt};
use lru::LruCache;

use crate::descriptor::MAX_DESCRIPTOR_BYTES;
use crate::error::{Error, Result};

pub(crate) const SECTOR: u64 = 512;
pub(crate) const SPARSE_MAGIC: &[u8; 4] = b"KDMV";

const FLAG_NEWLINE_TEST: u32 = 0x1;
const FLAG_REDUNDANT_GRAIN_TABLE: u32 = 0x2;
const FLAG_ZEROED_GRAIN_GTE: u32 = 0x4;
const FLAG_COMPRESSED: u32 = 0x1_0000;

const COMPRESSION_DEFLATE: u16 = 1;
/// `gdOffset` of a stream-optimized extent whose grain directory is found through the footer.
const GD_AT_END: u64 = u64::MAX;
const MARKER_FOOTER: u32 = 3;

/// Largest grain read: 32 MiB. VMware and qemu write 64 KiB grains.
const MAX_GRAIN_SECTORS: u64 = 1 << 16;
/// VMware's grain tables hold 512 entries; a larger table is refused.
const MAX_GTES_PER_GT: u32 = 512;
/// Grain tables kept in memory: 512 tables of 2 KiB, which map 16 GiB of 64 KiB grains.
const GRAIN_TABLE_CACHE: usize = 512;
/// Memory for decompressed grains of a compressed extent.
const GRAIN_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// The 512-byte header of a hosted sparse extent (the `SparseExtentHeader` of the spec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SparseHeader {
    pub version: u32,
    pub flags: u32,
    pub capacity: u64,
    pub grain_size: u64,
    pub descriptor_offset: u64,
    pub descriptor_size: u64,
    pub num_gtes_per_gt: u32,
    pub rgd_offset: u64,
    pub gd_offset: u64,
    pub unclean_shutdown: bool,
    pub compress_algorithm: u16,
}

fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

impl SparseHeader {
    fn parse(b: &[u8; 512], where_: &str) -> Result<Self> {
        if &b[0..4] != SPARSE_MAGIC {
            return Err(Error::Corrupt(format!("{where_}: no KDMV signature")));
        }
        let h = SparseHeader {
            version: le_u32(b, 4),
            flags: le_u32(b, 8),
            capacity: le_u64(b, 12),
            grain_size: le_u64(b, 20),
            descriptor_offset: le_u64(b, 28),
            descriptor_size: le_u64(b, 36),
            num_gtes_per_gt: le_u32(b, 44),
            rgd_offset: le_u64(b, 48),
            gd_offset: le_u64(b, 56),
            unclean_shutdown: b[72] != 0,
            compress_algorithm: le_u16(b, 77),
        };
        if !(1..=3).contains(&h.version) {
            return Err(Error::Unsupported(format!(
                "{where_}: sparse extent version {}",
                h.version
            )));
        }
        if h.flags & FLAG_NEWLINE_TEST != 0 && b[73..77] != *b"\n \r\n" {
            return Err(Error::Corrupt(format!(
                "{where_}: the line-ending check bytes are {:02x?}, not 0a 20 0d 0a: the file was \
                 changed by a text-mode transfer",
                &b[73..77]
            )));
        }
        if !h.grain_size.is_power_of_two() {
            return Err(Error::Corrupt(format!(
                "{where_}: grain size {} sectors is not a power of two",
                h.grain_size
            )));
        }
        if h.grain_size > MAX_GRAIN_SECTORS {
            return Err(Error::Unsupported(format!(
                "{where_}: grain size {} sectors (more than {MAX_GRAIN_SECTORS})",
                h.grain_size
            )));
        }
        if h.num_gtes_per_gt == 0 {
            return Err(Error::Corrupt(format!(
                "{where_}: grain tables have 0 entries"
            )));
        }
        if h.num_gtes_per_gt > MAX_GTES_PER_GT {
            return Err(Error::Unsupported(format!(
                "{where_}: grain tables of {} entries (more than {MAX_GTES_PER_GT})",
                h.num_gtes_per_gt
            )));
        }
        if h.flags & FLAG_COMPRESSED != 0 && h.compress_algorithm != COMPRESSION_DEFLATE {
            return Err(Error::Unsupported(format!(
                "{where_}: compression algorithm {}",
                h.compress_algorithm
            )));
        }
        Ok(h)
    }

    fn compressed(&self) -> bool {
        self.flags & FLAG_COMPRESSED != 0
    }
}

/// Where a grain's data is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grain {
    /// Not allocated: the parent's data, or zeros when there is no parent.
    Unallocated,
    /// A zeroed grain (`zeroed-grain GTE`): zeros, whatever the parent holds.
    Zero,
    /// At this byte offset in the extent file; compressed when the extent is.
    At(u64),
}

/// A part of a read, as the extent resolves it.
pub(crate) enum Piece {
    /// Fill with zeros.
    Zero,
    /// Read from the parent (or zeros without one).
    Parent,
}

/// Grain tables by (from the redundant directory, index in the directory).
type GrainTableCache = LruCache<(bool, u32), Arc<[u32]>>;

/// An open hosted sparse extent.
pub(crate) struct SparseExtent {
    path: PathBuf,
    file: RawImage,
    pub header: SparseHeader,
    grain_bytes: u64,
    capacity_bytes: u64,
    grain_directory: Vec<u32>,
    /// The redundant grain directory, used for a table that the primary one places outside the
    /// file.
    backup_directory: Option<Vec<u32>>,
    grain_tables: Mutex<GrainTableCache>,
    grains: Mutex<LruCache<u64, Arc<Vec<u8>>>>,
}

impl std::fmt::Debug for SparseExtent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseExtent")
            .field("path", &self.path)
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl SparseExtent {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let file = RawImage::open(path)?;
        let name = path.display().to_string();
        let file_len = file.len();
        let mut buf = [0u8; 512];
        if file_len < SECTOR {
            return Err(Error::Corrupt(format!(
                "{name}: shorter than a sparse header"
            )));
        }
        file.read_exact_at(0, &mut buf)?;
        let mut header = SparseHeader::parse(&buf, &name)?;

        if header.gd_offset == GD_AT_END {
            // Stream-optimized: the footer (a copy of the header with the real gdOffset) is the
            // second-to-last sector, after a footer marker.
            if file_len < 3 * SECTOR {
                return Err(Error::Corrupt(format!(
                    "{name}: grain directory is at the end, but the file has no room for a footer"
                )));
            }
            let mut marker = [0u8; 512];
            file.read_exact_at(file_len - 3 * SECTOR, &mut marker)?;
            if le_u32(&marker, 8) != 0 || le_u32(&marker, 12) != MARKER_FOOTER {
                return Err(Error::Corrupt(format!(
                    "{name}: no footer marker at offset {}",
                    file_len - 3 * SECTOR
                )));
            }
            file.read_exact_at(file_len - 2 * SECTOR, &mut buf)?;
            let footer = SparseHeader::parse(
                &buf,
                &format!("{name}: footer at {}", file_len - 2 * SECTOR),
            )?;
            if footer.gd_offset == GD_AT_END
                || footer.capacity != header.capacity
                || footer.grain_size != header.grain_size
                || footer.num_gtes_per_gt != header.num_gtes_per_gt
            {
                return Err(Error::Corrupt(format!(
                    "{name}: footer does not match the header or has no grain directory"
                )));
            }
            header = footer;
        }

        if header.unclean_shutdown {
            log::warn!("{name}: the extent was not closed cleanly (uncleanShutdown is set)");
        }

        let grain_bytes = header.grain_size * SECTOR;
        let capacity_bytes = header.capacity.checked_mul(SECTOR).ok_or_else(|| {
            Error::Corrupt(format!(
                "{name}: capacity {} sectors overflows",
                header.capacity
            ))
        })?;
        let grains_per_table = u64::from(header.num_gtes_per_gt) * header.grain_size;
        let entries = header.capacity.div_ceil(grains_per_table);

        let read_directory = |sector: u64| -> Option<Vec<u32>> {
            let start = sector.checked_mul(SECTOR)?;
            let bytes = entries.checked_mul(4)?;
            if sector == 0 || start.checked_add(bytes)? > file_len {
                return None;
            }
            let mut raw = vec![0u8; usize::try_from(bytes).ok()?];
            file.read_exact_at(start, &mut raw).ok()?;
            Some(
                raw.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect(),
            )
        };
        let primary = read_directory(header.gd_offset);
        let redundant = if header.flags & FLAG_REDUNDANT_GRAIN_TABLE != 0 {
            read_directory(header.rgd_offset)
        } else {
            None
        };
        let (grain_directory, backup_directory) = match (primary, redundant) {
            (Some(p), r) => (p, r),
            (None, Some(r)) => {
                log::warn!(
                    "{name}: grain directory at sector {} is outside the file; using the \
                     redundant one at sector {}",
                    header.gd_offset,
                    header.rgd_offset
                );
                (r, None)
            }
            (None, None) => {
                return Err(Error::Corrupt(format!(
                    "{name}: grain directory of {entries} entries at sector {} is outside the \
                     file ({file_len} bytes)",
                    header.gd_offset
                )));
            }
        };

        let grain_cache = (GRAIN_CACHE_BYTES / grain_bytes).clamp(1, 256) as usize;
        Ok(SparseExtent {
            path: path.to_path_buf(),
            file,
            header,
            grain_bytes,
            capacity_bytes,
            grain_directory,
            backup_directory,
            grain_tables: Mutex::new(LruCache::new(
                NonZeroUsize::new(GRAIN_TABLE_CACHE).expect("nonzero"),
            )),
            grains: Mutex::new(LruCache::new(
                NonZeroUsize::new(grain_cache).expect("clamped to at least 1"),
            )),
        })
    }

    pub(crate) fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Reads the embedded descriptor, or `None` when the extent has none or an empty one.
    pub(crate) fn embedded_descriptor(&self) -> Result<Option<Vec<u8>>> {
        let h = &self.header;
        if h.descriptor_size == 0 {
            return Ok(None);
        }
        let start = h.descriptor_offset.checked_mul(SECTOR);
        let len = h.descriptor_size.checked_mul(SECTOR);
        match (start, len) {
            (Some(start), Some(len))
                if len <= MAX_DESCRIPTOR_BYTES
                    && start
                        .checked_add(len)
                        .is_some_and(|end| end <= self.file.len()) =>
            {
                let mut buf = vec![0u8; len as usize];
                self.file.read_exact_at(start, &mut buf)?;
                // qemu reserves room for a descriptor in every extent of a split disk, but only
                // the descriptor file holds one.
                let text = &buf[..buf.iter().position(|&b| b == 0).unwrap_or(buf.len())];
                Ok((!text.trim_ascii().is_empty()).then_some(buf))
            }
            _ => Err(Error::Corrupt(format!(
                "{}: embedded descriptor of {} sectors at sector {} is outside the file or larger \
                 than {MAX_DESCRIPTOR_BYTES} bytes",
                self.path.display(),
                h.descriptor_size,
                h.descriptor_offset
            ))),
        }
    }

    fn grain_table(&self, backup: bool, index: u32, sector: u32) -> Result<Option<Arc<[u32]>>> {
        if let Some(t) = self
            .grain_tables
            .lock()
            .expect("poisoned")
            .get(&(backup, index))
        {
            return Ok(Some(t.clone()));
        }
        let start = u64::from(sector) * SECTOR;
        let bytes = u64::from(self.header.num_gtes_per_gt) * 4;
        if start + bytes > self.file.len() {
            return Ok(None);
        }
        let mut raw = vec![0u8; bytes as usize];
        self.file.read_exact_at(start, &mut raw)?;
        let table: Arc<[u32]> = raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        self.grain_tables
            .lock()
            .expect("poisoned")
            .put((backup, index), table.clone());
        Ok(Some(table))
    }

    /// Finds grain `grain` (counted from the start of the extent).
    pub(crate) fn grain(&self, grain: u64) -> Result<Grain> {
        let per_table = u64::from(self.header.num_gtes_per_gt);
        let gd_index = grain / per_table;
        let gt_index = (grain % per_table) as usize;
        let zeroed_gte = self.header.flags & FLAG_ZEROED_GRAIN_GTE != 0;

        let gde = self.grain_directory[gd_index as usize];
        if gde == 0 {
            return Ok(Grain::Unallocated);
        }
        if zeroed_gte && gde == 1 {
            return Ok(Grain::Zero);
        }
        let mut table = self.grain_table(false, gd_index as u32, gde)?;
        if table.is_none()
            && let Some(backup) = &self.backup_directory
            && backup[gd_index as usize] > 1
        {
            log::warn!(
                "{}: grain table {gd_index} at sector {gde} is outside the file; using the \
                 redundant copy",
                self.path.display()
            );
            table = self.grain_table(true, gd_index as u32, backup[gd_index as usize])?;
        }
        let Some(table) = table else {
            return Err(Error::Corrupt(format!(
                "{}: grain table {gd_index} at sector {gde} is outside the file ({} bytes)",
                self.path.display(),
                self.file.len()
            )));
        };
        Ok(match table[gt_index] {
            0 => Grain::Unallocated,
            1 if zeroed_gte => Grain::Zero,
            sector => Grain::At(u64::from(sector) * SECTOR),
        })
    }

    /// Reads `buf.len()` bytes at `offset` in the extent's data. Returns the parts the caller
    /// must fill itself (zeros or the parent), as `(start in buf, length, what)`.
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> Result<Vec<(usize, usize, Piece)>> {
        let mut todo = Vec::new();
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let index = pos / self.grain_bytes;
            let within = pos % self.grain_bytes;
            let mut n = (self.grain_bytes - within).min((buf.len() - done) as u64) as usize;
            match self.grain(index)? {
                Grain::Unallocated => todo.push((done, n, Piece::Parent)),
                Grain::Zero => todo.push((done, n, Piece::Zero)),
                Grain::At(at) if self.header.compressed() => {
                    let data = self.decompressed(index, at)?;
                    buf[done..done + n]
                        .copy_from_slice(&data[within as usize..within as usize + n]);
                }
                Grain::At(at) => {
                    // Extend the read over the following grains while they are stored next to
                    // each other, as they are in a file written in order.
                    let mut next = index + 1;
                    while done + n < buf.len() {
                        if self.grain(next)? != Grain::At(at + (next - index) * self.grain_bytes) {
                            break;
                        }
                        n = (n as u64 + self.grain_bytes).min((buf.len() - done) as u64) as usize;
                        next += 1;
                    }
                    self.read_file(at + within, &mut buf[done..done + n], index)?;
                }
            }
            done += n;
        }
        Ok(todo)
    }

    fn read_file(&self, at: u64, buf: &mut [u8], grain: u64) -> Result<()> {
        if at
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.file.len())
        {
            return Err(Error::Corrupt(format!(
                "{}: grain {grain} data at offset {at} runs past the end of the file ({} bytes)",
                self.path.display(),
                self.file.len()
            )));
        }
        Ok(self.file.read_exact_at(at, buf)?)
    }

    /// Decompresses grain `grain`, stored at `at` as a grain marker (LBA, size, zlib data).
    fn decompressed(&self, grain: u64, at: u64) -> Result<Arc<Vec<u8>>> {
        if let Some(g) = self.grains.lock().expect("poisoned").get(&grain) {
            return Ok(g.clone());
        }
        let name = self.path.display();
        let mut head = [0u8; 12];
        self.read_file(at, &mut head, grain)?;
        let lba = le_u64(&head, 0);
        let size = u64::from(le_u32(&head, 8));
        let expected_lba = grain * self.header.grain_size;
        if lba != expected_lba {
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} is for sector {lba}, not {expected_lba}"
            )));
        }
        // Deflate can make data a little larger; anything this far past the grain size is not a
        // grain.
        if size == 0 || size > 2 * self.grain_bytes + 4096 {
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} has size {size} (grain is {} bytes)",
                self.grain_bytes
            )));
        }
        let mut compressed = vec![0u8; size as usize];
        self.read_file(at + 12, &mut compressed, grain)?;
        let mut data = Vec::with_capacity(self.grain_bytes as usize);
        ZlibDecoder::new(compressed.as_slice())
            .take(self.grain_bytes + 1)
            .read_to_end(&mut data)
            .map_err(|e| {
                Error::Corrupt(format!(
                    "{name}: compressed grain at offset {at} does not inflate: {e}"
                ))
            })?;
        // The last grain of an extent whose capacity is not a whole number of grains may be
        // shorter.
        let needed = self
            .grain_bytes
            .min(self.capacity_bytes - grain * self.grain_bytes);
        if data.len() as u64 > self.grain_bytes || (data.len() as u64) < needed {
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} inflates to {} bytes, expected {needed}",
                data.len()
            )));
        }
        data.resize(self.grain_bytes as usize, 0);
        let data = Arc::new(data);
        self.grains
            .lock()
            .expect("poisoned")
            .put(grain, data.clone());
        Ok(data)
    }
}
