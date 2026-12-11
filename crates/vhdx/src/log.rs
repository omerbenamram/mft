//! The VHDX log ([MS-VHDX] 2.3): finding the active sequence and replaying it in memory.
//!
//! A VHDX that was not closed cleanly (a crashed host, a disk copied from a running VM) has a
//! non-zero `LogGuid` in its header, and its metadata (BAT, metadata region) is only correct once
//! the log is replayed. Replay writes to the file; this reader never writes, so it applies the
//! replayed sectors as an overlay that every later read of the file goes through, as [MS-VHDX]
//! product note 5 describes for read-only opens.

use std::collections::BTreeMap;
use std::io;

use forensic_image::{RawImage, ReadAt};

use crate::error::{Error, Result};
use crate::util::{Guid, crc32c_matches, le_u32, le_u64};

const LOG_SECTOR: u64 = 4096;
const MIB: u64 = 1024 * 1024;
/// Largest log replayed: it is read into memory. Hyper-V and qemu make 1 MiB logs.
const MAX_LOG_BYTES: u64 = 32 * MIB;

/// What a range of the replayed file holds instead of the bytes on disk.
#[derive(Debug, Clone)]
enum Patch {
    Zero,
    Data(Vec<u8>),
}

/// The VHDX file as the log's replay leaves it: the file's bytes, overlaid with the sectors the
/// log writes and zeroes, and extended to the size the log records.
pub(crate) struct LoggedFile {
    file: RawImage,
    len: u64,
    /// Non-overlapping ranges, by start offset: `start -> (end, patch)`.
    patches: BTreeMap<u64, (u64, Patch)>,
}

impl LoggedFile {
    pub(crate) fn plain(file: RawImage) -> Self {
        let len = file.len();
        LoggedFile {
            file,
            len,
            patches: BTreeMap::new(),
        }
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn is_replayed(&self) -> bool {
        !self.patches.is_empty() || self.len != self.file.len()
    }

    /// Reads `buf.len()` bytes at `offset`; `UnexpectedEof` past the end.
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= self.len)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        // Past the end of the file (extended by the log), the bytes are zeros.
        let on_disk = (self.file.len().clamp(offset, end) - offset) as usize;
        if on_disk > 0 {
            self.file.read_exact_at(offset, &mut buf[..on_disk])?;
        }
        buf[on_disk..].fill(0);

        for (&start, (patch_end, patch)) in self.patches.range(..end).rev() {
            if *patch_end <= offset {
                break;
            }
            let from = start.max(offset);
            let to = (*patch_end).min(end);
            let out = &mut buf[(from - offset) as usize..(to - offset) as usize];
            match patch {
                Patch::Zero => out.fill(0),
                Patch::Data(data) => {
                    out.copy_from_slice(&data[(from - start) as usize..(to - start) as usize]);
                }
            }
        }
        Ok(())
    }

    /// Records that `[start, end)` now holds `patch`, replacing what earlier patches put there.
    fn patch(&mut self, start: u64, end: u64, patch: Patch) {
        if start >= end {
            return;
        }
        let overlapping: Vec<u64> = self
            .patches
            .range(..end)
            .rev()
            .take_while(|(_, (e, _))| *e > start)
            .map(|(&s, _)| s)
            .collect();
        for s in overlapping {
            let (e, old) = self.patches.remove(&s).expect("listed");
            if s < start {
                self.patches.insert(s, (start, slice(&old, s, s, start)));
            }
            if e > end {
                self.patches.insert(end, (e, slice(&old, s, end, e)));
            }
        }
        self.patches.insert(start, (end, patch));
        self.len = self.len.max(end);
    }

    /// Finds the log's active sequence and replays it ([MS-VHDX] 2.3.3).
    pub(crate) fn replay(
        file: RawImage,
        name: &str,
        log_guid: Guid,
        log_offset: u64,
        log_length: u64,
    ) -> Result<Self> {
        let file_len = file.len();
        if log_length == 0
            || log_offset < MIB
            || !log_offset.is_multiple_of(MIB)
            || !log_length.is_multiple_of(MIB)
            || log_offset
                .checked_add(log_length)
                .is_none_or(|end| end > file_len)
        {
            return Err(Error::Corrupt(format!(
                "{name}: the log ({log_length} bytes at {log_offset}) is not a whole number of \
                 MiB inside the file ({file_len} bytes)"
            )));
        }
        if log_length > MAX_LOG_BYTES {
            return Err(Error::Unsupported(format!(
                "{name}: the log needs replay and is {log_length} bytes (more than \
                 {MAX_LOG_BYTES})"
            )));
        }
        let mut log = vec![0u8; log_length as usize];
        file.read_exact_at(log_offset, &mut log)?;

        let sequence = active_sequence(&log, log_guid).ok_or_else(|| {
            Error::Corrupt(format!(
                "{name}: the header says the log needs replay, but the log at {log_offset} has \
                 no valid sequence of entries"
            ))
        })?;
        let head = sequence.last().expect("non-empty sequence");
        if file_len < head.flushed_file_offset {
            return Err(Error::Corrupt(format!(
                "{name}: the file is {file_len} bytes, but the log says it was at least {} \
                 bytes: it was truncated",
                head.flushed_file_offset
            )));
        }

        let mut out = LoggedFile::plain(file);
        for entry in &sequence {
            for d in &entry.descriptors {
                match d {
                    Descriptor::Zero { offset, length } => {
                        out.patch(*offset, offset + length, Patch::Zero);
                    }
                    Descriptor::Data { offset, sector } => {
                        out.patch(*offset, offset + LOG_SECTOR, Patch::Data(sector.clone()));
                    }
                }
            }
        }
        out.len = out.len.max(head.last_file_offset);
        log::info!(
            "{name}: replayed {} log entries (sequence numbers {} to {}) in memory",
            sequence.len(),
            sequence[0].sequence_number,
            head.sequence_number
        );
        Ok(out)
    }
}

fn slice(patch: &Patch, start: u64, from: u64, to: u64) -> Patch {
    match patch {
        Patch::Zero => Patch::Zero,
        Patch::Data(d) => Patch::Data(d[(from - start) as usize..(to - start) as usize].to_vec()),
    }
}

#[derive(Debug, Clone)]
enum Descriptor {
    Zero {
        offset: u64,
        length: u64,
    },
    /// `sector` is the full 4 KiB to write: leading bytes, data, trailing bytes.
    Data {
        offset: u64,
        sector: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
struct Entry {
    /// Where the entry starts in the log.
    position: u64,
    length: u64,
    tail: u64,
    sequence_number: u64,
    flushed_file_offset: u64,
    last_file_offset: u64,
    descriptors: Vec<Descriptor>,
}

/// Copies `len` bytes of the circular log starting at `position`, wrapping at its end.
fn log_bytes(log: &[u8], position: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len as usize);
    let mut pos = position as usize;
    while out.len() < len as usize {
        let n = (len as usize - out.len()).min(log.len() - pos);
        out.extend_from_slice(&log[pos..pos + n]);
        pos = (pos + n) % log.len();
    }
    out
}

/// Reads and validates the log entry at `position` ([MS-VHDX] 2.3.1): signature, sizes, log
/// GUID, checksum, and every descriptor and data sector with its sequence number.
fn parse_entry(log: &[u8], position: u64, log_guid: Guid) -> Option<Entry> {
    let log_len = log.len() as u64;
    let head = log_bytes(log, position, 64);
    if &head[0..4] != b"loge" {
        return None;
    }
    let length = u64::from(le_u32(&head, 8));
    let tail = u64::from(le_u32(&head, 12));
    let sequence_number = le_u64(&head, 16);
    let descriptor_count = u64::from(le_u32(&head, 24));
    if length == 0
        || length % LOG_SECTOR != 0
        || length > log_len
        || tail % LOG_SECTOR != 0
        || tail >= log_len
        || sequence_number == 0
        || Guid::read(&head, 32) != log_guid
    {
        return None;
    }
    // The first descriptor sector holds the 64-byte header and 126 descriptors, the others 128.
    let descriptor_sectors = (descriptor_count + 2).div_ceil(128);
    if descriptor_sectors > length / LOG_SECTOR {
        return None;
    }
    let bytes = log_bytes(log, position, length);
    if !crc32c_matches(&bytes, 4) {
        return None;
    }

    let mut descriptors = Vec::with_capacity(descriptor_count as usize);
    let mut data_sector = descriptor_sectors;
    for i in 0..descriptor_count {
        let d = &bytes[(64 + 32 * i) as usize..(96 + 32 * i) as usize];
        if le_u64(d, 24) != sequence_number {
            return None;
        }
        let offset = le_u64(d, 16);
        if !offset.is_multiple_of(LOG_SECTOR) {
            return None;
        }
        match &d[0..4] {
            b"zero" => {
                let length = le_u64(d, 8);
                if !length.is_multiple_of(LOG_SECTOR) || offset.checked_add(length).is_none() {
                    return None;
                }
                descriptors.push(Descriptor::Zero { offset, length });
            }
            b"desc" => {
                if data_sector >= length / LOG_SECTOR || offset.checked_add(LOG_SECTOR).is_none() {
                    return None;
                }
                let s = &bytes[(data_sector * LOG_SECTOR) as usize..][..LOG_SECTOR as usize];
                if &s[0..4] != b"data"
                    || u64::from(le_u32(s, 4)) != sequence_number >> 32
                    || u64::from(le_u32(s, 4092)) != sequence_number & 0xffff_ffff
                {
                    return None;
                }
                let mut sector = Vec::with_capacity(LOG_SECTOR as usize);
                sector.extend_from_slice(&d[8..16]);
                sector.extend_from_slice(&s[8..4092]);
                sector.extend_from_slice(&d[4..8]);
                descriptors.push(Descriptor::Data { offset, sector });
                data_sector += 1;
            }
            _ => return None,
        }
    }
    Some(Entry {
        position,
        length,
        tail,
        sequence_number,
        flushed_file_offset: le_u64(&head, 48),
        last_file_offset: le_u64(&head, 56),
        descriptors,
    })
}

/// Finds the active sequence with the procedure of [MS-VHDX] 2.3.3, and returns its entries from
/// the tail entry to the head entry.
fn active_sequence(log: &[u8], log_guid: Guid) -> Option<Vec<Entry>> {
    let log_len = log.len() as u64;
    let sectors = (log_len / LOG_SECTOR) as usize;
    // Each position is parsed at most once: the scan below can revisit it many times.
    let mut parsed: Vec<Option<Option<Entry>>> = vec![None; sectors];
    let mut entry_at = |position: u64| -> Option<Entry> {
        parsed[(position / LOG_SECTOR) as usize]
            .get_or_insert_with(|| parse_entry(log, position, log_guid))
            .clone()
    };

    let mut candidate: Option<Vec<Entry>> = None;
    let mut current_tail = 0u64;
    let mut old_tail = 0u64;
    loop {
        let mut sequence: Vec<Entry> = Vec::new();
        let mut head = current_tail;
        let mut total = 0u64;
        while let Some(entry) = entry_at(head) {
            if let Some(last) = sequence.last()
                && entry.sequence_number != last.sequence_number.wrapping_add(1)
            {
                break;
            }
            // A sequence cannot be longer than the log; without this a wrapped log could be
            // walked round forever.
            if total + entry.length > log_len {
                break;
            }
            total += entry.length;
            head = (head + entry.length) % log_len;
            sequence.push(entry);
        }

        let valid = sequence
            .last()
            .is_some_and(|last| sequence.iter().any(|e| e.position == last.tail));
        if valid {
            let number = sequence.last().expect("valid").sequence_number;
            let better = candidate
                .as_ref()
                .is_none_or(|c| number > c.last().expect("non-empty").sequence_number);
            if better {
                let tail = sequence.last().expect("valid").tail;
                let from = sequence
                    .iter()
                    .position(|e| e.position == tail)
                    .expect("valid");
                sequence.drain(..from);
                candidate = Some(sequence);
            }
            current_tail = head;
        } else {
            current_tail = (current_tail + LOG_SECTOR) % log_len;
        }
        // The spec stops when the tail moves backwards. It can also come back to where it
        // started, after a sequence that fills the whole log.
        if current_tail <= old_tail {
            break;
        }
        old_tail = current_tail;
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_of(bytes: &[u8]) -> (tempfile::NamedTempFile, RawImage) {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), bytes).unwrap();
        let raw = RawImage::open(tmp.path()).unwrap();
        (tmp, raw)
    }

    #[test]
    fn patches_replace_overlapping_ranges_in_order() {
        let (_tmp, raw) = file_of(&[1u8; 16 * 1024]);
        let mut f = LoggedFile::plain(raw);
        f.patch(0, 12 * 1024, Patch::Zero);
        f.patch(4096, 8192, Patch::Data(vec![7u8; 4096]));
        f.patch(20 * 1024, 24 * 1024, Patch::Data(vec![9u8; 4096]));
        assert_eq!(f.len(), 24 * 1024);

        let mut buf = vec![0xffu8; 24 * 1024];
        f.read(0, &mut buf).unwrap();
        assert!(buf[..4096].iter().all(|&b| b == 0));
        assert!(buf[4096..8192].iter().all(|&b| b == 7));
        assert!(buf[8192..12 * 1024].iter().all(|&b| b == 0));
        assert!(buf[12 * 1024..16 * 1024].iter().all(|&b| b == 1));
        assert!(buf[16 * 1024..20 * 1024].iter().all(|&b| b == 0));
        assert!(buf[20 * 1024..].iter().all(|&b| b == 9));
        // Wholly past the end of the file on disk.
        let mut past = [0u8; 4096];
        f.read(16 * 1024, &mut past).unwrap();
        assert_eq!(past, [0u8; 4096]);

        // A later zero range over part of a zero patch and part of a data patch.
        f.patch(2048, 6144, Patch::Zero);
        f.patch(100, 100, Patch::Data(Vec::new()));
        let mut piece = [0xffu8; 10];
        f.read(4095, &mut piece).unwrap();
        assert_eq!(piece, [0u8; 10]);
        f.read(6140, &mut piece).unwrap();
        assert_eq!(piece, [0, 0, 0, 0, 7, 7, 7, 7, 7, 7]);
        f.read(0, &mut piece).unwrap();
        assert_eq!(piece, [0u8; 10]);
        assert!(f.read(24 * 1024 - 1, &mut [0u8; 2]).is_err());
    }
}
