//! The VHDX log ([MS-VHDX] 2.3): finding the active sequence and replaying it in memory.
//!
//! A VHDX that was not closed cleanly (a crashed host, a disk copied from a running VM) has a
//! non-zero `LogGuid` in its header, and its metadata (BAT, metadata region) is only correct once
//! the log is replayed. Replay writes to the file; this reader never writes, so it applies the
//! replayed sectors as an overlay that every later read of the file goes through, as [MS-VHDX]
//! product note 5 describes for read-only opens.
//!
//! Replay would also extend the file to the size the log records (`LastFileOffset`). This reader
//! keeps the file at its real size instead: the log only holds metadata, so the bytes past the
//! real end were never saved, and a payload block that the replayed BAT places there is read as
//! an error ("outside the file"), never as zeros. The parts of logged writes that lie past the
//! real end are dropped for the same reason.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;

use forensic_image::{Error, RawImage, ReadAt, Result};

use crate::util::{Guid, crc32c_matches, le_u32, le_u64};

const LOG_SECTOR: u64 = 4096;
const MIB: u64 = 1024 * 1024;
/// Largest log replayed: it is read into memory. Hyper-V and qemu make 1 MiB logs.
const MAX_LOG_BYTES: u64 = 32 * MIB;
/// Most bytes of log entries checksummed while one log is searched, as a multiple of the log's
/// length. The entries of a real log do not overlap, so their lengths add up to at most the log's
/// length; a crafted log with an entry header at every sector, each claiming the whole log, would
/// otherwise be checksummed once per sector.
const CHECKSUM_BUDGET_LOGS: u64 = 4;

/// What a range of the replayed file holds instead of the bytes on disk.
#[derive(Debug, Clone)]
enum Patch {
    Zero,
    Data(Vec<u8>),
}

/// The VHDX file as the log's replay leaves it: the file's bytes, overlaid with the sectors the
/// log writes and zeroes.
pub(crate) struct LoggedFile {
    file: RawImage,
    /// Non-overlapping ranges, by start offset: `start -> (end, patch)`.
    patches: BTreeMap<u64, (u64, Patch)>,
    replayed: bool,
}

impl LoggedFile {
    pub(crate) fn plain(file: RawImage) -> Self {
        LoggedFile {
            file,
            patches: BTreeMap::new(),
            replayed: false,
        }
    }

    pub(crate) fn len(&self) -> u64 {
        self.file.len()
    }

    pub(crate) fn is_replayed(&self) -> bool {
        self.replayed
    }

    /// Reads `buf.len()` bytes at `offset`; `UnexpectedEof` past the end of the file.
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(offset, buf)?;
        let end = offset + buf.len() as u64;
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
    /// The part past the end of the file is dropped.
    fn patch(&mut self, start: u64, end: u64, patch: Patch) {
        let end = end.min(self.len());
        if start >= end {
            return;
        }
        let patch = match patch {
            Patch::Data(mut data) => {
                data.truncate((end - start) as usize);
                Patch::Data(data)
            }
            zero => zero,
        };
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

        let sequence = active_sequence(&log, log_guid, name)?.ok_or_else(|| {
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
        if file_len < head.last_file_offset {
            log::warn!(
                "{name}: the log says the file was {} bytes, but it is {file_len}: data past its \
                 end was not saved, and reads of it fail",
                head.last_file_offset
            );
        }

        let mut out = LoggedFile::plain(file);
        out.replayed = true;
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

#[derive(Debug)]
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

#[derive(Debug)]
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

/// The `len` bytes of the circular log starting at `position`, copied only when they wrap past
/// its end.
fn log_bytes(log: &[u8], position: u64, len: u64) -> Cow<'_, [u8]> {
    let (position, len) = (position as usize, len as usize);
    if position + len <= log.len() {
        return Cow::Borrowed(&log[position..position + len]);
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&log[position..]);
    out.extend_from_slice(&log[..len - (log.len() - position)]);
    Cow::Owned(out)
}

/// Bytes of log entries that may still be checksummed while one log is searched.
struct Budget {
    left: u64,
    /// Set when an entry was skipped because the budget did not cover it.
    exceeded: bool,
}

/// Reads and validates the log entry at `position` ([MS-VHDX] 2.3.1): signature, sizes, log
/// GUID, checksum, and every descriptor and data sector with its sequence number.
///
/// The entry's length is taken from `budget` before the entry is copied or checksummed. An entry
/// that the budget does not cover is not read, and `budget.exceeded` is set.
fn parse_entry(log: &[u8], position: u64, log_guid: Guid, budget: &mut Budget) -> Option<Entry> {
    let log_len = log.len() as u64;
    // The header is checked first, in place: most positions hold no entry. Positions are whole
    // log sectors, so the 64-byte header never wraps.
    let head = &log[position as usize..position as usize + 64];
    if &head[0..4] != b"loge" {
        return None;
    }
    let length = u64::from(le_u32(head, 8));
    let tail = u64::from(le_u32(head, 12));
    let sequence_number = le_u64(head, 16);
    let descriptor_count = u64::from(le_u32(head, 24));
    if length == 0
        || length % LOG_SECTOR != 0
        || length > log_len
        || tail % LOG_SECTOR != 0
        || tail >= log_len
        || sequence_number == 0
        || Guid::read(head, 32) != log_guid
    {
        return None;
    }
    // The first descriptor sector holds the 64-byte header and 126 descriptors, the others 128.
    let descriptor_sectors = (descriptor_count + 2).div_ceil(128);
    if descriptor_sectors > length / LOG_SECTOR {
        return None;
    }
    let Some(left) = budget.left.checked_sub(length) else {
        budget.exceeded = true;
        return None;
    };
    budget.left = left;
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
        flushed_file_offset: le_u64(head, 48),
        last_file_offset: le_u64(head, 56),
        descriptors,
    })
}

/// Finds the active sequence with the procedure of [MS-VHDX] 2.3.3, and returns its entries from
/// the tail entry to the head entry. Fails when the log holds more entry bytes than
/// [`CHECKSUM_BUDGET_LOGS`] logs: no real log does, and the result could depend on the entries
/// that were not read.
fn active_sequence(log: &[u8], log_guid: Guid, name: &str) -> Result<Option<Vec<Rc<Entry>>>> {
    let log_len = log.len() as u64;
    let sectors = (log_len / LOG_SECTOR) as usize;
    let mut budget = Budget {
        left: CHECKSUM_BUDGET_LOGS * log_len,
        exceeded: false,
    };
    // Each position is parsed at most once: the scan below can revisit it many times.
    let mut parsed: Vec<Option<Option<Rc<Entry>>>> = vec![None; sectors];
    let mut entry_at = |position: u64| -> Option<Rc<Entry>> {
        parsed[(position / LOG_SECTOR) as usize]
            .get_or_insert_with(|| parse_entry(log, position, log_guid, &mut budget).map(Rc::new))
            .clone()
    };
    // Positions known to start no valid sequence. A walk that ends for any reason but the log's
    // length gives the same last entry from each of its entries, so none of them can start a
    // valid sequence either: without this, a log of chained entries with a bad tail is walked
    // once from each of its entries.
    let mut no_sequence = vec![false; sectors];

    let mut candidate: Option<Vec<Rc<Entry>>> = None;
    let mut current_tail = 0u64;
    let mut old_tail = 0u64;
    loop {
        let mut sequence: Vec<Rc<Entry>> = Vec::new();
        let mut head = current_tail;
        let mut total = 0u64;
        let mut ran_out_of_log = false;
        let known_invalid = no_sequence[(current_tail / LOG_SECTOR) as usize];
        while !known_invalid && let Some(entry) = entry_at(head) {
            if let Some(last) = sequence.last()
                && entry.sequence_number != last.sequence_number.wrapping_add(1)
            {
                break;
            }
            // A sequence cannot be longer than the log; without this a wrapped log could be
            // walked round forever.
            if total + entry.length > log_len {
                ran_out_of_log = true;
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
            if !ran_out_of_log {
                for e in &sequence {
                    no_sequence[(e.position / LOG_SECTOR) as usize] = true;
                }
            }
            current_tail = (current_tail + LOG_SECTOR) % log_len;
        }
        // The spec stops when the tail moves backwards. It can also come back to where it
        // started, after a sequence that fills the whole log.
        if current_tail <= old_tail {
            break;
        }
        old_tail = current_tail;
    }
    if budget.exceeded {
        return Err(Error::Corrupt(format!(
            "{name}: the log's entries claim more than {CHECKSUM_BUDGET_LOGS} times its {log_len} \
             bytes; it cannot be the log of a real disk"
        )));
    }
    Ok(candidate)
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
        // Past the end of the file: dropped, and the file keeps its size.
        f.patch(14 * 1024, 24 * 1024, Patch::Data(vec![9u8; 10 * 1024]));
        f.patch(20 * 1024, 24 * 1024, Patch::Zero);
        assert_eq!(f.len(), 16 * 1024);

        let mut buf = vec![0xffu8; 16 * 1024];
        f.read(0, &mut buf).unwrap();
        assert!(buf[..4096].iter().all(|&b| b == 0));
        assert!(buf[4096..8192].iter().all(|&b| b == 7));
        assert!(buf[8192..12 * 1024].iter().all(|&b| b == 0));
        assert!(buf[12 * 1024..14 * 1024].iter().all(|&b| b == 1));
        assert!(buf[14 * 1024..].iter().all(|&b| b == 9));
        assert!(f.read(16 * 1024, &mut [0u8; 1]).is_err());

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
        assert!(f.read(16 * 1024 - 1, &mut [0u8; 2]).is_err());
    }
}
