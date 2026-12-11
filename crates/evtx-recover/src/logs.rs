//! Everything that uses the `evtx` crate: carving the image, giving the rebuild the files read
//! through NTFS and the carve as inputs of their own, and telling where in the image each
//! carved chunk and lone record is.
//!
//! # The inputs of the rebuild
//!
//! Each `.evtx` file read through NTFS is one input of `evtx::rebuild::Rebuild`, read from the
//! image as the rebuild asks for it, through the file's data runs. The carve is the last input.
//! Of copies of a record, the rebuild writes the one from the most certain place (a chunk, then
//! a compressed chunk, then a chunk's slack, then a lone record), and of copies from the same
//! kind of place, the one from the first input. So a record that a file holds in a chunk is
//! written from the file. A record written from the carve was found in no file, or found in a
//! file only in a chunk's slack while the carve found it in a chunk. The rebuild's report does
//! not say which records were found in both: see `RebuiltFile::inputs`.
//!
//! A file is given to the rebuild with a file header made here in place of its own first
//! 4 KiB. A file header holds no records, and chunks are at fixed offsets after it, so this
//! changes no record. It lets the rebuild read the chunks of a file whose header was
//! overwritten, as a deleted file's can be, which would otherwise stop the whole rebuild.

use std::io;
use std::ops::Range;
use std::sync::{Arc, LazyLock};

use evtx::carve::{CarveOptions, CarvedEvtx, ChunkOrigin, Scan};
use evtx::rebuild::Rebuild;
use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE};
use forensic_image::{ReadAt, ReadAtCursor};
use serde::Serialize;

use crate::files::{CutShort, FileHeader, FileRead, FoundFile, NotRead};

const FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const HEADER: u64 = EVTX_FILE_HEADER_SIZE as u64;
/// The most an EVTX file can hold: its header and 65,535 chunks, as many as a file header can
/// count. A file read through NTFS is read up to here, whatever size its record states.
pub(crate) const MAX_EVTX_FILE_SIZE: u64 = HEADER + u16::MAX as u64 * EVTX_CHUNK_SIZE as u64;
/// How many files the rebuild is given at most: it takes 65,536 inputs, and the carve is one.
pub(crate) const MAX_FILE_INPUTS: usize = u16::MAX as usize;

/// The carve of the image.
pub(crate) type Carve = CarvedEvtx<ReadAtCursor<Arc<dyn ReadAt>>>;

/// Carves `image` for what `scan` says.
pub(crate) fn carve(image: Arc<dyn ReadAt>, scan: Scan) -> io::Result<Carve> {
    CarvedEvtx::with_options(ReadAtCursor::new(image), CarveOptions::new().scan(scan))
}

/// A file read through NTFS, as the rebuild reads it: the file header made here, then the
/// file's bytes after its own header, up to `len`.
struct FileInput {
    stream: Arc<dyn ReadAt>,
    len: u64,
}

/// The header that each file is given (see the [module docs](self)).
static FILE_HEADER: LazyLock<Vec<u8>> = LazyLock::new(file_header);

impl ReadAt for FileInput {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= self.len)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let in_header = HEADER.min(end).saturating_sub(offset) as usize;
        if in_header > 0 {
            let start = offset as usize;
            buf[..in_header].copy_from_slice(&FILE_HEADER[start..start + in_header]);
        }
        let rest = &mut buf[in_header..];
        if rest.is_empty() {
            return Ok(());
        }
        self.stream.read_exact_at(offset.max(HEADER), rest)
    }
}

/// An EVTX file header for a file of chunks at their fixed offsets, as `evtx` writes the one
/// of a carve: version 3.1, marked dirty, with its CRC32. The parser counts the chunks from the
/// file's size and finds the oldest from their headers, so the counts here are no matter.
fn file_header() -> Vec<u8> {
    let mut header = vec![0u8; EVTX_FILE_HEADER_SIZE];
    header[..8].copy_from_slice(FILE_MAGIC);
    header[32..36].copy_from_slice(&128u32.to_le_bytes());
    header[36..38].copy_from_slice(&1u16.to_le_bytes());
    header[38..40].copy_from_slice(&3u16.to_le_bytes());
    header[40..42].copy_from_slice(&(EVTX_FILE_HEADER_SIZE as u16).to_le_bytes());
    // Dirty.
    header[120..124].copy_from_slice(&1u32.to_le_bytes());
    let checksum = crc32fast::hash(&header[..120]);
    header[124..128].copy_from_slice(&checksum.to_le_bytes());
    header
}

/// Adds each file of `files` that can be read to `rebuild`, in order, up to `budget` bytes of
/// all of them, and sets what each file's report says about it. Returns the rebuild.
pub(crate) fn add_files<'a>(
    mut rebuild: Rebuild<'a>,
    files: &mut [FoundFile],
    mut budget: u64,
) -> Rebuild<'a> {
    let mut input = 0usize;
    for file in files {
        let stream = match &file.stream {
            Ok(stream) => Arc::clone(stream),
            Err(reason) => {
                file.report.read = FileRead::NotRead {
                    reason: reason.clone(),
                };
                continue;
            }
        };
        let size = stream.len();
        if size <= HEADER {
            file.report.read = FileRead::NotRead {
                reason: NotRead::TooSmall,
            };
            continue;
        }
        let mut len = size;
        let mut cut_short = None;
        if len > MAX_EVTX_FILE_SIZE {
            len = MAX_EVTX_FILE_SIZE;
            cut_short = Some(CutShort::LargerThanEvtx);
        }
        if len > budget {
            len = budget;
            cut_short = Some(CutShort::ByteLimit);
        }
        if len <= HEADER {
            file.report.read = FileRead::NotRead {
                reason: NotRead::ByteLimit,
            };
            budget = 0;
            continue;
        }
        budget -= len;
        let mut magic = [0u8; 8];
        let file_header = match stream.read_exact_at(0, &mut magic) {
            Ok(()) if &magic == FILE_MAGIC => FileHeader::Evtx,
            Ok(()) => FileHeader::NotEvtx,
            Err(_) => FileHeader::Unreadable,
        };
        file.report.read = FileRead::Input {
            input,
            file_header,
            bytes: len,
            cut_short,
        };
        input += 1;
        rebuild = rebuild.evtx(ReadAtCursor::new(FileInput { stream, len }));
    }
    rebuild
}

/// How many carved chunks, or lone records, are where in the image, compared with the
/// clusters of the allocated `.evtx` files read through NTFS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PlaceCounts {
    /// All of their bytes are in the clusters of allocated `.evtx` files.
    pub inside_allocated_evtx_files: u64,
    /// Some of their bytes are, and some are not.
    pub partly_inside: u64,
    /// None of their bytes are: in free clusters (deleted files among them), in other files,
    /// in file slack, or outside any volume that was read.
    pub outside_allocated_evtx_files: u64,
}

impl PlaceCounts {
    fn add(&mut self, inside: u64, total: u64) {
        if inside == 0 {
            self.outside_allocated_evtx_files += 1;
        } else if inside >= total {
            self.inside_allocated_evtx_files += 1;
        } else {
            self.partly_inside += 1;
        }
    }
}

/// What the carve found, and where.
pub(crate) struct CarveCounts {
    pub chunks: u64,
    pub compressed_chunks: u64,
    pub reassembled_chunks: u64,
    pub chunks_by_place: Option<PlaceCounts>,
    pub lone_records: u64,
    pub lone_records_with_synthetic_templates: u64,
    pub lone_records_by_place: Option<PlaceCounts>,
    pub template_manifests: u64,
}

/// Counts what `carve` found, and where each carved chunk and lone record is compared with the
/// clusters of allocated files. Without a complete map, count only what was found.
pub(crate) fn carve_counts(carve: &Carve, files: Option<&[FoundFile]>) -> CarveCounts {
    let allocated = files.map(AllocatedFiles::new);
    let mut counts = CarveCounts {
        chunks: 0,
        compressed_chunks: 0,
        reassembled_chunks: 0,
        chunks_by_place: files.map(|_| PlaceCounts::default()),
        lone_records: carve.lone_records().len() as u64,
        lone_records_with_synthetic_templates: carve
            .lone_records()
            .iter()
            .filter(|record| record.has_synthetic_template())
            .count() as u64,
        lone_records_by_place: files.map(|_| PlaceCounts::default()),
        template_manifests: carve.template_manifests().len() as u64,
    };
    for n in 0..carve.chunk_count() {
        let extents = match carve.chunk_origin(n) {
            Some(ChunkOrigin::Raw { extents, .. }) => extents,
            Some(ChunkOrigin::Lznt1 { extents, .. }) => {
                counts.compressed_chunks += 1;
                extents
            }
            _ => continue,
        };
        counts.chunks += 1;
        if extents.len() > 1 {
            counts.reassembled_chunks += 1;
        }
        if let (Some(map), Some(places)) = (&allocated, &mut counts.chunks_by_place) {
            let (inside, total) = map.overlap(extents.iter().cloned());
            places.add(inside, total);
        }
    }
    if let (Some(map), Some(places)) = (&allocated, &mut counts.lone_records_by_place) {
        for record in carve.lone_records() {
            let range = record.offset..record.offset.saturating_add(u64::from(record.size));
            let (inside, total) = map.overlap(std::iter::once(range));
            places.add(inside, total);
        }
    }
    counts
}

/// The bytes of the image that allocated `.evtx` files are in, sorted and merged.
struct AllocatedFiles(Vec<Range<u64>>);

impl AllocatedFiles {
    fn new(files: &[FoundFile]) -> Self {
        let mut ranges: Vec<Range<u64>> = files
            .iter()
            .filter(|f| f.report.state == crate::FileState::Allocated)
            .flat_map(|f| f.extents.iter().cloned())
            .collect();
        ranges.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
        AllocatedFiles(merged)
    }

    /// How many bytes of `ranges` are in the files, and how many there are.
    fn overlap(&self, ranges: impl Iterator<Item = Range<u64>>) -> (u64, u64) {
        let (mut inside, mut total) = (0u64, 0u64);
        for range in ranges {
            total = total.saturating_add(range.end.saturating_sub(range.start));
            let first = self.0.partition_point(|r| r.end <= range.start);
            for file in self.0[first..]
                .iter()
                .take_while(|file| file.start < range.end)
            {
                let start = file.start.max(range.start);
                let end = file.end.min(range.end);
                inside = inside.saturating_add(end.saturating_sub(start));
            }
        }
        (inside, total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_header_reads_as_one() {
        let header = file_header();
        let parsed = evtx::EvtxFileHeader::from_stream(&mut io::Cursor::new(&header)).unwrap();
        assert!(parsed.validate_checksum());
        assert_eq!(parsed.header_block_size, 4096);
    }

    struct Mem(Vec<u8>);

    impl ReadAt for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let start = offset as usize;
            let src = self
                .0
                .get(start..start + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn a_file_input_has_the_made_up_header_then_the_file() {
        let input = FileInput {
            stream: Arc::new(Mem(vec![7u8; 5000])),
            len: 4500,
        };
        let mut buf = vec![0u8; 200];
        input.read_exact_at(4000, &mut buf).unwrap();
        assert_eq!(&buf[..96], &FILE_HEADER[4000..]);
        assert!(buf[96..].iter().all(|&b| b == 7));
        assert!(input.read_exact_at(4400, &mut buf).is_err());
        assert!(input.read_exact_at(u64::MAX, &mut buf).is_err());
    }

    #[test]
    fn overlap_counts_the_bytes_in_merged_files() {
        let files = AllocatedFiles(vec![10..20, 30..40]);
        assert_eq!(files.overlap(std::iter::once(0..5)), (0, 5));
        assert_eq!(files.overlap(std::iter::once(12..18)), (6, 6));
        assert_eq!(files.overlap([15..35, 39..50].into_iter()), (11, 31));
        let mut places = PlaceCounts::default();
        places.add(0, 5);
        places.add(6, 6);
        places.add(11, 31);
        assert_eq!(
            places,
            PlaceCounts {
                inside_allocated_evtx_files: 1,
                partly_inside: 1,
                outside_allocated_evtx_files: 1
            }
        );
    }
}
