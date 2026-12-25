//! Read NTFS files through their data runs and locate carved data relative to their clusters.
//! Each file is a separate rebuild input. The whole-image carve, when enabled, comes last.

use std::io;
use std::ops::Range;
use std::sync::Arc;

use evtx::carve::{CarvedEvtx, ChunkOrigin};
use evtx::rebuild::{EvtxInput, Rebuild};
use evtx::{EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE};
use forensic_image::{ReadAt, ReadAtCursor};
use serde::Serialize;

use crate::CarveReport;
use crate::files::{CutShort, FileHeader, FilePrefix, FileRead, FileState, FoundFile, NotRead};

const FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const HEADER: u64 = EVTX_FILE_HEADER_SIZE as u64;
/// The most an EVTX file can hold: its header and 65,535 chunks, as many as a file header can
/// count. A file read through NTFS is read up to here, whatever size its record states.
pub(crate) const MAX_EVTX_FILE_SIZE: u64 = HEADER + u16::MAX as u64 * EVTX_CHUNK_SIZE as u64;
/// How many files the rebuild is given at most: it takes 65,536 inputs, and the carve is one.
pub(crate) const MAX_FILE_INPUTS: usize = u16::MAX as usize;

/// The carve of the image.
pub(crate) type Carve = CarvedEvtx<ReadAtCursor<Arc<dyn ReadAt>>>;

/// Search the image for chunks, lone records and their templates.
pub(crate) fn carve(image: Arc<dyn ReadAt>) -> io::Result<Carve> {
    CarvedEvtx::new(ReadAtCursor::new(image))
}

/// Offer allocated files first, so a deleted file naming reused clusters cannot win a tie.
/// Keep discovery order in the report. Return the rebuild and the next input number.
pub(crate) fn add_files<'a>(
    mut rebuild: Rebuild<'a>,
    files: &mut [FoundFile],
    mut budget: u64,
) -> (Rebuild<'a>, usize) {
    let mut input = 0usize;
    for allocated in [true, false] {
        for file in files
            .iter_mut()
            .filter(|file| (file.report.state == FileState::Allocated) == allocated)
        {
            let Ok(stream) = &file.stream else {
                // The MFT scan already recorded why this stream could not be opened.
                continue;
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
            let report = &file.report;
            let label = format!(
                "volume {}, MFT {}-{}, {}",
                report.volume, report.record, report.sequence, report.path
            );
            let reader = ReadAtCursor::new(FilePrefix {
                stream: Arc::clone(stream),
                len,
            });
            rebuild = rebuild.evtx(EvtxInput::from_reader(label, reader));
        }
    }
    (rebuild, input)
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
    /// Chunks that NTFS compressed, read from a range that is partly in the clusters of
    /// allocated `.evtx` files. Such a range ([`evtx::carve::CarvedChunk::extents`]) can include
    /// clusters that are not the chunk's: Windows can leave clusters free between the
    /// compressed pieces of a file. So the range does not show whether all, some or none of the chunk's own bytes
    /// are in those files. Many chunks of a compressed log on a volume that Windows wrote are
    /// counted here, the chunks of the allocated logs among them. Always 0 for lone records.
    // TODO: count these in the three fields above when `evtx` gives the ranges of a compressed
    // chunk's own bytes.
    pub compressed_unknown: u64,
}

impl PlaceCounts {
    /// Counts a chunk or a lone record with `inside` of the `total` bytes of its ranges in the
    /// files. `compressed` is true for a chunk whose ranges can hold bytes that are not its own.
    fn add(&mut self, inside: u64, total: u64, compressed: bool) {
        if inside == 0 {
            self.outside_allocated_evtx_files += 1;
        } else if inside >= total {
            self.inside_allocated_evtx_files += 1;
        } else if compressed {
            self.compressed_unknown += 1;
        } else {
            self.partly_inside += 1;
        }
    }
}

/// Counts what `carve` found, and where each carved chunk and lone record is compared with the
/// clusters of allocated files. Without a complete map, count only what was found.
pub(crate) fn carve_report(
    carve: &Carve,
    input: usize,
    files: Option<&[FoundFile]>,
) -> CarveReport {
    let allocated = files.map(AllocatedFiles::new);
    let mut counts = CarveReport {
        input,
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
    for origin in carve.chunk_origins() {
        let ChunkOrigin::Carved(chunk) = origin else {
            continue;
        };
        counts.chunks += 1;
        counts.compressed_chunks += u64::from(chunk.compression.is_some());
        counts.reassembled_chunks += u64::from(chunk.is_reassembled());
        if let (Some(map), Some(places)) = (&allocated, &mut counts.chunks_by_place) {
            let (inside, total) = map.overlap(chunk.extents.iter().cloned());
            places.add(inside, total, chunk.compression.is_some());
        }
    }
    if let (Some(map), Some(places)) = (&allocated, &mut counts.lone_records_by_place) {
        for record in carve.lone_records() {
            let range = record.offset..record.offset.saturating_add(u64::from(record.size));
            let (inside, total) = map.overlap(std::iter::once(range));
            places.add(inside, total, false);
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
            .filter(|f| f.report.state == FileState::Allocated)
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
    fn a_limited_stream_keeps_the_original_header_and_stops_at_its_limit() {
        use std::io::{Read, Seek, SeekFrom};

        let input = FilePrefix {
            stream: Arc::new(crate::synth::MemImage(vec![7; 5000])),
            len: 4500,
        };
        let mut buf = [0; 200];
        input.read_exact_at(4000, &mut buf).unwrap();
        assert_eq!(buf, [7; 200]);
        for offset in [4400, u64::MAX] {
            assert_eq!(
                input.read_exact_at(offset, &mut buf).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut cursor = ReadAtCursor::new(input);
        assert_eq!(cursor.seek(SeekFrom::End(-100)).unwrap(), 4400);
        assert_eq!(cursor.read(&mut buf).unwrap(), 100);
        assert_eq!(cursor.read(&mut buf).unwrap(), 0);
    }

    #[test]
    fn overlap_counts_the_bytes_in_merged_files() {
        let files = AllocatedFiles(vec![10..20, 30..40]);
        assert_eq!(files.overlap(std::iter::once(0..5)), (0, 5));
        assert_eq!(files.overlap(std::iter::once(12..18)), (6, 6));
        assert_eq!(files.overlap([15..35, 39..50].into_iter()), (11, 31));
        let mut places = PlaceCounts::default();
        for compressed in [false, true] {
            places.add(0, 5, compressed);
            places.add(6, 6, compressed);
            places.add(11, 31, compressed);
        }
        // Only a range that is partly in the files leaves open where a compressed chunk is.
        assert_eq!(
            places,
            PlaceCounts {
                inside_allocated_evtx_files: 2,
                partly_inside: 1,
                outside_allocated_evtx_files: 2,
                compressed_unknown: 1
            }
        );
    }
}
