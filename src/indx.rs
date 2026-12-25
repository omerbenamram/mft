//! Index records (`INDX`), the nodes of a large index kept in `$INDEX_ALLOCATION`.
//!
//! A directory's `$I30` index starts in its `$INDEX_ROOT` attribute; once it outgrows the entry,
//! the rest lives in `INDX` records in the directory's `$INDEX_ALLOCATION` stream. Each record
//! holds sorted `$FILE_NAME` entries. When entries move or files are deleted, the old entries are
//! left behind the record's last entry, in its slack space, until something overwrites them. Those
//! slack entries are evidence of deleted and renamed files.
//!
//! [`IndxRecord::from_buffer`] parses one record, and [`IndxRecord::entries`] gives its entries
//! and [`IndxRecord::slack_entries`] the ones recovered from its slack. [`IndxFile`] reads the
//! records of an extracted `$INDEX_ALLOCATION:$I30` stream.
//!
//! <https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc#index-entry>

use std::io::{self, Read};
use std::path::PathBuf;

use jiff::Timestamp;
use serde::Serialize;

use crate::attribute::FileAttributeFlags;
use crate::attribute::header::END_MARKER;
use crate::attribute::x30::{FileNameAttr, FileNamespace};
use crate::attribute::x90::IndexEntryFlags;
use crate::err::{Error, Result};
use crate::impl_serialize_for_bitflags;
use crate::utils::{read_u16, read_u32, read_u64};
use crate::{MftEntry, MftReference};
use bitflags::bitflags;

/// The size of an index record when the input doesn't say otherwise.
pub const DEFAULT_INDX_RECORD_SIZE: usize = 4096;

/// Where the index node header starts in a record.
const NODE_HEADER_OFFSET: usize = 0x18;
/// The size of an index entry's header, before its `$FILE_NAME`.
pub(crate) const ENTRY_HEADER_SIZE: usize = 0x10;
/// The size of a `$FILE_NAME` with an empty name.
const FILE_NAME_HEADER_SIZE: usize = 0x42;

bitflags! {
    /// The index node's flags.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct IndexNodeFlags: u32 {
        /// The node's entries point at child nodes.
        const HAS_CHILDREN = 0x01;
        const _ = !0;
    }
}

impl_serialize_for_bitflags! {IndexNodeFlags}

/// One `INDX` record, with its update sequence fixups applied.
#[derive(Debug, Clone)]
pub struct IndxRecord {
    /// Where the record starts in the input, in bytes.
    pub offset: u64,
    /// The `$LogFile` sequence number of the record's last change.
    pub lsn: u64,
    /// The record's virtual cluster number in the index.
    pub vcn: u64,
    pub flags: IndexNodeFlags,
    /// Whether every sector of the record ended with the update sequence number. A record that
    /// doesn't was torn by an interrupted write, so its entries may be partly stale.
    pub valid_fixup: bool,
    /// Where the node's first entry starts in the record.
    entries_start: usize,
    /// Where the node's entries end in the record.
    entries_end: usize,
    /// Where the node's allocated space ends in the record.
    allocated_end: usize,
    data: Vec<u8>,
}

/// One `$FILE_NAME` entry of an index record, or one left in the slack of a FILE record.
#[derive(Serialize, Debug, Clone)]
pub struct IndxEntry<'a> {
    /// Where the entry starts, in bytes: in the input for an entry of an index record, and in the
    /// record for one from [`MftEntry::slack_file_names`].
    pub offset: u64,
    /// Whether the entry was recovered from the record's slack space, rather than being one of
    /// the index's current entries.
    pub from_slack: bool,
    /// The file the entry names. A slack entry whose header was overwritten has only its
    /// `$FILE_NAME`, so no reference.
    pub mft_reference: Option<MftReference>,
    pub flags: Option<IndexEntryFlags>,
    /// In slack, the parent can have been overwritten: by the end marker of the attributes in a
    /// FILE record, or by the child node's VCN in the end entry of an index record. `parent` is
    /// then entry 0 with sequence number 0, as NTFS writes no reference.
    pub file_name: FileNameAttr<'a>,
}

impl IndxRecord {
    /// Parses the record in `data`, which must be the whole record. `offset` is the record's
    /// offset in the input, for the record and its errors.
    pub fn from_buffer(mut data: Vec<u8>, offset: u64) -> Result<IndxRecord> {
        let invalid = |detail: String| Error::InvalidIndexRecord { offset, detail };
        if data.get(..4) != Some(b"INDX") {
            return Err(invalid(format!(
                "signature {:02x?} isn't INDX",
                data.get(..4).unwrap_or(&data)
            )));
        }
        let header = |at| read_u32(&data, at).map(|v| v as usize);
        let (Some(usa_offset), Some(usa_count), Some(lsn), Some(vcn)) = (
            read_u16(&data, 4),
            read_u16(&data, 6),
            read_u64(&data, 8),
            read_u64(&data, 16),
        ) else {
            return Err(invalid("record header cut short".to_string()));
        };
        let (Some(entries_offset), Some(used), Some(allocated), Some(flags)) = (
            header(NODE_HEADER_OFFSET),
            header(NODE_HEADER_OFFSET + 4),
            header(NODE_HEADER_OFFSET + 8),
            read_u32(&data, NODE_HEADER_OFFSET + 12),
        ) else {
            return Err(invalid("node header cut short".to_string()));
        };

        let valid_fixup = crate::ntfs::apply_update_sequence_array_fixups_in_place_with(
            &mut data,
            usa_offset,
            usa_count,
            |_| {},
        )
        .map_err(|e| invalid(format!("update sequence array: {e}")))?;

        let entries_start = NODE_HEADER_OFFSET.saturating_add(entries_offset);
        let entries_end = NODE_HEADER_OFFSET.saturating_add(used);
        let allocated_end = NODE_HEADER_OFFSET.saturating_add(allocated);
        if entries_start > entries_end || entries_end > allocated_end || allocated_end > data.len()
        {
            return Err(invalid(format!(
                "node entries at {entries_start}..{entries_end}, allocated up to {allocated_end}, \
                 in a record of {} bytes",
                data.len()
            )));
        }

        Ok(IndxRecord {
            offset,
            lsn,
            vcn,
            flags: IndexNodeFlags::from_bits_retain(flags & 0xFF),
            valid_fixup,
            entries_start,
            entries_end,
            allocated_end,
            data,
        })
    }

    /// The node's current entries, up to its end entry.
    pub fn entries(&self) -> Result<Vec<IndxEntry<'_>>> {
        match self.entries_until_error() {
            (entries, None) => Ok(entries),
            (_, Some(error)) => Err(error),
        }
    }

    /// Like [`IndxRecord::entries`], but on a damaged entry gives the entries before it along
    /// with the error, rather than only the error.
    pub fn entries_until_error(&self) -> (Vec<IndxEntry<'_>>, Option<Error>) {
        let walk = self.walk_live();
        (walk.entries, walk.error)
    }

    /// The entries found in the node's slack space: the bytes after the header of its end entry, up
    /// to the end of its allocation. When an entry before the end entry is damaged, the scan starts at that
    /// entry instead, so the intact entries after it are still found. Each 8-byte boundary is
    /// tried as the start of an entry, and then as the start of a bare `$FILE_NAME`, for an entry
    /// whose header was overwritten. In a node with child nodes, the end entry has a VCN after
    /// its header, which can lie over the parent of such a `$FILE_NAME`: see
    /// [`IndxEntry::file_name`]. Only names that look whole are kept: a known namespace, a name
    /// without control characters, and timestamps from 1980 to 2100.
    pub fn slack_entries(&self) -> Vec<IndxEntry<'_>> {
        let node = &self.data[..self.allocated_end];
        scan_slack(
            node,
            self.walk_live().slack_start,
            self.offset,
            SlackOf::IndxRecord,
        )
    }

    /// Walks the node's current entries up to its end entry, or up to the first damaged one.
    fn walk_live(&self) -> LiveWalk<'_> {
        let invalid = |detail: String| Error::InvalidIndexRecord {
            offset: self.offset,
            detail,
        };
        let mut entries = Vec::new();
        let mut at = self.entries_start;
        while at + ENTRY_HEADER_SIZE <= self.entries_end {
            let length = usize::from(read_u16(&self.data, at + 8).expect("in the node"));
            let flags = IndexEntryFlags::from_bits_retain(u32::from(
                read_u16(&self.data, at + 12).expect("in the node"),
            ));
            // An end entry has no key, but NTFS leaves its key length undefined: the end flag
            // ends the entries unless the entry says it has a key and is long enough to hold
            // a `$FILE_NAME` one. A named entry with a stray end flag is read as an entry.
            let key_length = read_u16(&self.data, at + 10).expect("in the node");
            if flags.contains(IndexEntryFlags::INDEX_ENTRY_END)
                && (key_length == 0 || length < ENTRY_HEADER_SIZE + FILE_NAME_HEADER_SIZE)
            {
                return LiveWalk {
                    entries,
                    error: None,
                    // Not after the VCN that can follow the header, which can lie over the parent
                    // of a `$FILE_NAME`. The entry's length can be bogus, so it isn't used.
                    slack_start: at + ENTRY_HEADER_SIZE,
                };
            }
            let parsed = if length < ENTRY_HEADER_SIZE + FILE_NAME_HEADER_SIZE
                || at + length > self.entries_end
            {
                Err(invalid(format!("entry at {at} has length {length}")))
            } else {
                FileNameAttr::from_slice(&self.data[at + ENTRY_HEADER_SIZE..at + length])
                    .map_err(|e| invalid(format!("entry at {at}: {e}")))
            };
            let file_name = match parsed {
                Ok(file_name) => file_name,
                // The rest of the node is scanned like slack, from the damaged entry on.
                Err(error) => {
                    return LiveWalk {
                        entries,
                        error: Some(error),
                        slack_start: at,
                    };
                }
            };
            entries.push(IndxEntry {
                offset: self.offset + at as u64,
                from_slack: false,
                mft_reference: Some(MftReference::from(
                    read_u64(&self.data, at).expect("in the node"),
                )),
                flags: Some(flags),
                file_name,
            });
            // Entries start on 8-byte boundaries, whatever a damaged length says.
            at = (at + length).next_multiple_of(8);
        }
        // No end entry: whatever is left of the node is scanned like slack.
        LiveWalk {
            entries,
            error: None,
            slack_start: at.min(self.entries_end),
        }
    }
}

/// The node's current entries, as [`IndxRecord::walk_live`] found them.
struct LiveWalk<'a> {
    entries: Vec<IndxEntry<'a>>,
    /// The damaged entry that stopped the walk early.
    error: Option<Error>,
    /// Where the node's slack starts: after the header of its end entry, or at the damaged entry.
    slack_start: usize,
}

/// The `FILETIME` of 1980-01-01 and 2100-01-01: a `$FILE_NAME` timestamp outside them is garbage.
const EARLIEST_FILETIME: u64 = 119_600_064_000_000_000;
const LATEST_FILETIME: u64 = 157_469_184_000_000_000;
/// Sizes past 2^56 bytes (64 PiB) are larger than any NTFS volume.
const LARGEST_SIZE: u64 = 1 << 56;

/// The kind of record whose slack [`scan_slack`] reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlackOf {
    /// The end entry of a node with child nodes ends in a VCN, which can lie over the parent of a
    /// `$FILE_NAME` whose entry header the end entry replaced.
    IndxRecord,
    /// The end marker of a FILE record's attributes can lie over the first reference of what its
    /// slack holds: the file of an index entry, or the parent of a `$FILE_NAME`.
    FileRecord,
}

impl SlackOf {
    /// Whether something else was written over the reference at `at` in `record`.
    fn lost_reference_at(self, record: &[u8], at: usize) -> bool {
        match self {
            SlackOf::IndxRecord => at
                .checked_sub(ENTRY_HEADER_SIZE)
                .is_some_and(|end_entry| is_end_entry_with_child(record, end_entry)),
            SlackOf::FileRecord => read_u32(record, at) == Some(END_MARKER),
        }
    }
}

/// Whether an end entry that holds the VCN of a child node, and nothing else, is at `at`.
fn is_end_entry_with_child(record: &[u8], at: usize) -> bool {
    /// A header, then the VCN.
    const LENGTH: u16 = 24;
    let flags = IndexEntryFlags::INDEX_ENTRY_NODE | IndexEntryFlags::INDEX_ENTRY_END;
    read_u16(record, at + 8) == Some(LENGTH)
        && read_u16(record, at + 12).map(u32::from) == Some(flags.bits())
}

/// The entries left in `record` from `start`, where its slack starts, to its end: whole index
/// entries, and `$FILE_NAME`s without an entry header. `record` has its update sequence array
/// applied, and starts at `record_offset` in the input. See [`IndxRecord::slack_entries`] for
/// what is kept.
pub(crate) fn scan_slack(
    record: &[u8],
    start: usize,
    record_offset: u64,
    slack_of: SlackOf,
) -> Vec<IndxEntry<'_>> {
    // Slack that was never written is zeros, and no name is found in zeros: a name has a length
    // and characters. So the scan stops at the last byte that isn't zero.
    let end = record
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |last| last + 1);

    let mut entries = Vec::new();
    let mut at = start.next_multiple_of(8);
    while at + FILE_NAME_HEADER_SIZE <= end {
        if let Some((mut entry, length)) = slack_entry_at(record, at, slack_of) {
            entry.offset += record_offset;
            entries.push(entry);
            at += length.next_multiple_of(8);
        } else {
            at += 8;
        }
    }
    entries
}

/// The slack entry at `at` in `record`, with its offset in the record, and its length.
fn slack_entry_at(record: &[u8], at: usize, slack_of: SlackOf) -> Option<(IndxEntry<'_>, usize)> {
    if let Some(found) = slack_entry_with_header_at(record, at, slack_of) {
        return Some(found);
    }
    // A `$FILE_NAME` whose entry header was overwritten.
    let file_name = plausible_file_name(record, at, slack_of)?;
    let length = FILE_NAME_HEADER_SIZE + 2 * usize::from(file_name.name_length);
    Some((
        IndxEntry {
            offset: at as u64,
            from_slack: true,
            mft_reference: None,
            flags: None,
            file_name,
        },
        length,
    ))
}

/// A whole entry at `at`: its header, then its `$FILE_NAME`.
fn slack_entry_with_header_at(
    record: &[u8],
    at: usize,
    slack_of: SlackOf,
) -> Option<(IndxEntry<'_>, usize)> {
    let length = usize::from(read_u16(record, at + 8)?);
    let file_name_length = usize::from(read_u16(record, at + 10)?);
    let flags = read_u16(record, at + 12)?;
    let reference = MftReference::from(read_u64(record, at)?);
    if length % 8 != 0
        || flags & !0x3 != 0
        || reference.entry == 0
        || reference.entry >= 1 << 32
        || slack_of.lost_reference_at(record, at)
        || reference.sequence == 0
    {
        return None;
    }
    let file_name = plausible_file_name(record, at + ENTRY_HEADER_SIZE, slack_of)?;
    let needed = FILE_NAME_HEADER_SIZE + 2 * usize::from(file_name.name_length);
    if file_name_length != needed || length < ENTRY_HEADER_SIZE + needed {
        return None;
    }
    let flags = IndexEntryFlags::from_bits_retain(u32::from(flags));
    // A stale length can be longer than the entry; going by it could skip entries after it.
    // An entry is at most its name rounded up to 8 bytes, plus a child node's VCN.
    let child_vcn = if flags.contains(IndexEntryFlags::INDEX_ENTRY_NODE) {
        8
    } else {
        0
    };
    let longest = (ENTRY_HEADER_SIZE + needed).next_multiple_of(8) + child_vcn;
    Some((
        IndxEntry {
            offset: at as u64,
            from_slack: true,
            mft_reference: Some(reference),
            flags: Some(flags),
            file_name,
        },
        length.min(longest).min(record.len() - at),
    ))
}

/// Parses a `$FILE_NAME` at `at` in `record` if it looks like a real one.
fn plausible_file_name(record: &[u8], at: usize, slack_of: SlackOf) -> Option<FileNameAttr<'_>> {
    let buf = record.get(at..)?;
    // A name length that isn't zero, and a known namespace.
    if buf.len() < FILE_NAME_HEADER_SIZE || buf[0x40] == 0 || buf[0x41] > 3 {
        return None;
    }
    // The parent's record number and sequence number aren't zero, unless the parent was
    // overwritten: such a name is kept, with the parent that NTFS writes for no reference, 0/0.
    // The logical size can be larger than the allocated one, for a compressed or sparse file.
    let parent = MftReference::from(read_u64(buf, 0)?);
    let parent_overwritten = slack_of.lost_reference_at(record, at);
    let times_ok = (0..4).all(|i| {
        read_u64(buf, 8 + 8 * i).is_some_and(|t| (EARLIEST_FILETIME..=LATEST_FILETIME).contains(&t))
    });
    if (!parent_overwritten && (parent.entry == 0 || parent.sequence == 0))
        || !times_ok
        || read_u64(buf, 0x28)? >= LARGEST_SIZE
        || read_u64(buf, 0x30)? >= LARGEST_SIZE
    {
        return None;
    }
    let mut file_name = FileNameAttr::from_slice(buf).ok()?;
    if parent_overwritten {
        file_name.parent = MftReference::new(0, 0);
    }
    let name_ok = file_name
        .name
        .with_utf8(|name| !name.chars().any(|c| c.is_control() || c == '\u{FFFD}'));
    name_ok.then_some(file_name)
}

/// Reads the `INDX` records of an extracted `$INDEX_ALLOCATION` stream, such as a directory's
/// `$I30`, in order. Records that are all zeros (allocated but never used) are skipped.
///
/// The record size comes from the first record's update sequence array: one fixup per 512-byte
/// sector, which is 4096 bytes on most volumes. When that array's size is damaged (not a power of
/// two from 512 to 65536 bytes), records are read as 4096 bytes.
///
/// # Example
///
/// ```no_run
/// # fn main() -> mft::err::Result<()> {
/// use mft::indx::IndxFile;
///
/// for record in IndxFile::new(std::fs::File::open("$I30")?) {
///     let record = record?;
///     for entry in record.entries()?.iter().chain(&record.slack_entries()) {
///         println!("{} {}", entry.from_slack, entry.file_name.name);
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct IndxFile<R: Read> {
    reader: R,
    record_size: Option<usize>,
    offset: u64,
    done: bool,
}

impl<R: Read> IndxFile<R> {
    pub fn new(reader: R) -> Self {
        IndxFile {
            reader,
            record_size: None,
            offset: 0,
            done: false,
        }
    }

    /// Appends up to `n` bytes to `buf`, fewer only at the end of the input.
    fn read_up_to(&mut self, buf: &mut Vec<u8>, n: usize) -> io::Result<()> {
        (&mut self.reader).take(n as u64).read_to_end(buf)?;
        Ok(())
    }

    /// Reads the next record that isn't all zeros.
    fn next_record(&mut self) -> Result<Option<IndxRecord>> {
        loop {
            let mut data = Vec::with_capacity(self.record_size.unwrap_or(DEFAULT_INDX_RECORD_SIZE));
            self.read_up_to(&mut data, 512)?;
            if data.is_empty() {
                return Ok(None);
            }
            let record_size = match self.record_size {
                Some(record_size) => record_size,
                // Until the first record, skip zeros a sector at a time, so the size comes from
                // a real record.
                None if data.iter().all(|&b| b == 0) => {
                    self.offset += data.len() as u64;
                    continue;
                }
                None => *self.record_size.insert(record_size_from_header(&data)),
            };
            if data.len() == 512 {
                self.read_up_to(&mut data, record_size.saturating_sub(512))?;
            }
            let offset = self.offset;
            self.offset += data.len() as u64;
            if data.iter().any(|&b| b != 0) {
                return IndxRecord::from_buffer(data, offset).map(Some);
            }
        }
    }
}

/// The record size the update sequence array of the record in `header` gives: one fixup per
/// 512-byte sector, plus the update sequence number. A size that isn't a power of two from 512
/// to 65536 bytes is damage, so [`DEFAULT_INDX_RECORD_SIZE`] is used instead.
fn record_size_from_header(header: &[u8]) -> usize {
    match (header.starts_with(b"INDX"), read_u16(header, 6)) {
        (true, Some(usa_count)) => {
            let size = usize::from(usa_count).saturating_sub(1) * 512;
            if size.is_power_of_two() && (512..=65536).contains(&size) {
                size
            } else {
                DEFAULT_INDX_RECORD_SIZE
            }
        }
        _ => DEFAULT_INDX_RECORD_SIZE,
    }
}

impl<R: Read> Iterator for IndxFile<R> {
    type Item = Result<IndxRecord>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            match self.next_record() {
                Ok(Some(record)) => return Some(Ok(record)),
                Ok(None) => self.done = true,
                Err(e @ Error::IoError { .. }) => {
                    self.done = true;
                    return Some(Err(e));
                }
                Err(e) => return Some(Err(e)),
            }
        }
        None
    }
}

/// Defines the CSV row of an [`IndxEntry`]: its offset, the given columns for the record that
/// holds it, and the entry's own columns, which are the same in every such row. This is a macro
/// because the entry's columns are public fields of [`FlatIndxEntry`]: moving them into a struct
/// that both rows hold would break its users.
macro_rules! flat_indx_entry {
    (
        $(#[$row_attribute:meta])*
        $row:ident from $record:ident: &$Record:ty {
            $($(#[$column_attribute:meta])* $column:ident: $type:ty = $value:expr,)*
        }
    ) => {
        $(#[$row_attribute])*
        #[derive(Serialize, Debug, Clone)]
        #[serde(rename_all = "PascalCase")]
        pub struct $row {
            pub offset: u64,
            $($(#[$column_attribute])* pub $column: $type,)*
            pub from_slack: bool,
            /// The index entry's flags, unless the entry's header was overwritten.
            pub flags: Option<IndexEntryFlags>,
            pub entry_id: Option<u64>,
            pub sequence: Option<u16>,
            pub parent_entry_id: u64,
            pub parent_sequence: u16,
            pub name: String,
            pub namespace: FileNamespace,
            #[serde(serialize_with = "crate::utils::serialize_option_windows_path")]
            pub full_path: Option<PathBuf>,
            #[serde(serialize_with = "crate::utils::serialize_timestamp")]
            pub created: Timestamp,
            #[serde(serialize_with = "crate::utils::serialize_timestamp")]
            pub modified: Timestamp,
            #[serde(serialize_with = "crate::utils::serialize_timestamp")]
            pub mft_modified: Timestamp,
            #[serde(serialize_with = "crate::utils::serialize_timestamp")]
            pub accessed: Timestamp,
            pub logical_size: u64,
            pub physical_size: u64,
            pub file_flags: FileAttributeFlags,
        }

        impl $row {
            pub fn from_entry(
                $record: &$Record,
                entry: &IndxEntry<'_>,
                full_path: Option<PathBuf>,
            ) -> Self {
                let f = &entry.file_name;
                $row {
                    offset: entry.offset,
                    $($column: $value,)*
                    from_slack: entry.from_slack,
                    flags: entry.flags,
                    entry_id: entry.mft_reference.map(|r| r.entry),
                    sequence: entry.mft_reference.map(|r| r.sequence),
                    parent_entry_id: f.parent.entry,
                    parent_sequence: f.parent.sequence,
                    name: f.name.to_utf8_string(),
                    namespace: f.namespace,
                    full_path,
                    created: f.created,
                    modified: f.modified,
                    mft_modified: f.mft_modified,
                    accessed: f.accessed,
                    logical_size: f.logical_size,
                    physical_size: f.physical_size,
                    file_flags: f.flags.clone(),
                }
            }
        }
    };
}

flat_indx_entry! {
    /// An index entry as one CSV row, with the file's full path when it is known.
    FlatIndxEntry from record: &IndxRecord {
        record_vcn: u64 = record.vcn,
        record_lsn: u64 = record.lsn,
        /// `false` when the record was torn by an interrupted write, so its entries may be stale.
        record_valid_fixup: bool = record.valid_fixup,
    }
}

flat_indx_entry! {
    /// A file name from the slack of a FILE record ([`MftEntry::slack_file_names`]) as one CSV
    /// row. The columns of the name are those of [`FlatIndxEntry`]. The `record_*` columns
    /// describe the FILE record, and are named after its own row,
    /// [`FlatMftEntryWithName`](crate::csv::FlatMftEntryWithName).
    FlatSlackFileName from record: &MftEntry {
        record_entry_id: u64 = record.header.record_number,
        record_sequence: u16 = record.header.sequence,
        record_is_deleted: bool = !record.is_allocated(),
        record_lsn: u64 = record.header.metadata_transaction_journal,
        /// `false` when the record was torn by an interrupted write.
        record_valid_fixup: bool = record.valid_fixup == Some(true),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tests::fixtures::apply_update_sequence;
    use std::io::Cursor;

    /// A `$FILE_NAME` index entry for `name` in directory 5, created in 2019.
    pub(crate) fn entry(reference: u64, name: &str, flags: u16) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let file_name_length = FILE_NAME_HEADER_SIZE + name.len();
        let length = (ENTRY_HEADER_SIZE + file_name_length).next_multiple_of(8);
        let mut e = vec![0u8; length];
        e[0..8].copy_from_slice(&reference.to_le_bytes());
        e[8..10].copy_from_slice(&(length as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(file_name_length as u16).to_le_bytes());
        e[12..14].copy_from_slice(&flags.to_le_bytes());
        let f = &mut e[ENTRY_HEADER_SIZE..];
        f[0..8].copy_from_slice(&0x0005_0000_0000_0005u64.to_le_bytes());
        for t in 0..4 {
            f[8 + 8 * t..16 + 8 * t].copy_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        }
        f[0x40] = (name.len() / 2) as u8;
        f[0x41] = 1;
        f[0x42..0x42 + name.len()].copy_from_slice(&name);
        e
    }

    fn end_entry() -> Vec<u8> {
        let mut e = vec![0u8; 16];
        e[8] = 16;
        e[12] = IndexEntryFlags::INDEX_ENTRY_END.bits() as u8;
        e
    }

    /// The end entry of a node with child nodes: a header, then the VCN of the last child.
    fn end_entry_with_child(vcn: u64) -> Vec<u8> {
        let mut e = end_entry();
        e[8] = 24;
        e[12] |= IndexEntryFlags::INDEX_ENTRY_NODE.bits() as u8;
        e.extend_from_slice(&vcn.to_le_bytes());
        e
    }

    /// A 4096-byte record holding `live` entries, then `slack` bytes after the end entry.
    fn record(live: &[Vec<u8>], slack: &[u8]) -> Vec<u8> {
        record_with_end(live, end_entry(), slack)
    }

    /// Like [`record`], with `end` as the end entry.
    fn record_with_end(live: &[Vec<u8>], end: Vec<u8>, slack: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 4096];
        r[0..4].copy_from_slice(b"INDX");
        r[4..6].copy_from_slice(&0x28u16.to_le_bytes());
        r[6..8].copy_from_slice(&9u16.to_le_bytes());
        r[16..24].copy_from_slice(&3u64.to_le_bytes());
        let mut at = 0x40;
        for e in live.iter().chain(std::iter::once(&end)) {
            r[at..at + e.len()].copy_from_slice(e);
            at += e.len();
        }
        r[at..at + slack.len()].copy_from_slice(slack);
        r[0x18..0x1C].copy_from_slice(&(0x40u32 - 0x18).to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&((at - 0x18) as u32).to_le_bytes());
        r[0x20..0x24].copy_from_slice(&(4096u32 - 0x18).to_le_bytes());
        apply_update_sequence(&mut r, 0x28, 1);
        r
    }

    /// The scan stops at the last byte that isn't zero, which is in the last name.
    #[test]
    fn finds_a_bare_name_of_one_character_before_unwritten_slack() {
        for name in ["a", "\u{100}"] {
            let bare = entry(0x0002_0000_0000_0041, name, 0).split_off(ENTRY_HEADER_SIZE);
            let record = IndxRecord::from_buffer(record(&[], &bare), 4096).unwrap();
            let slack = record.slack_entries();
            let names: Vec<_> = slack
                .iter()
                .map(|e| e.file_name.name.to_utf8_string())
                .collect();
            assert_eq!(names, [name]);
        }
    }

    #[test]
    fn reads_entries_and_slack() {
        let live = [entry(0x0001_0000_0000_0040, "live.txt", 0)];
        let mut slack = entry(0x0002_0000_0000_0041, "deleted.txt", 0);
        // A second slack entry whose header was overwritten.
        let mut torn = entry(0x0001_0000_0000_0042, "torn.doc", 0);
        torn[..16].fill(0xEE);
        slack.extend_from_slice(&torn);

        let record = IndxRecord::from_buffer(record(&live, &slack), 4096).unwrap();
        assert!(record.valid_fixup);
        assert_eq!(record.vcn, 3);

        let entries = record.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_name.name.to_utf8_string(), "live.txt");
        assert_eq!(entries[0].mft_reference, Some(MftReference::new(0x40, 1)));

        let slack = record.slack_entries();
        let names: Vec<_> = slack
            .iter()
            .map(|e| (e.file_name.name.to_utf8_string(), e.mft_reference))
            .collect();
        assert_eq!(
            names,
            [
                ("deleted.txt".to_string(), Some(MftReference::new(0x41, 2))),
                ("torn.doc".to_string(), None),
            ]
        );
        assert!(slack.iter().all(|e| e.from_slack));
    }

    fn slack_names(record: &IndxRecord) -> Vec<(String, Option<MftReference>)> {
        record
            .slack_entries()
            .iter()
            .map(|e| (e.file_name.name.to_utf8_string(), e.mft_reference))
            .collect()
    }

    #[test]
    fn keeps_slack_names_of_compressed_files() {
        // A compressed or sparse file's allocated size is smaller than its real size.
        let mut slack = entry(0x0002_0000_0000_0041, "packed.bin", 0);
        slack[ENTRY_HEADER_SIZE + 0x28..ENTRY_HEADER_SIZE + 0x30]
            .copy_from_slice(&4096u64.to_le_bytes());
        slack[ENTRY_HEADER_SIZE + 0x30..ENTRY_HEADER_SIZE + 0x38]
            .copy_from_slice(&65536u64.to_le_bytes());
        let record = IndxRecord::from_buffer(record(&[], &slack), 0).unwrap();
        assert_eq!(
            slack_names(&record),
            [("packed.bin".to_string(), Some(MftReference::new(0x41, 2)))]
        );
    }

    #[test]
    fn keeps_the_parent_of_a_slack_name_that_starts_like_an_end_marker() {
        // In the slack of a FILE record, these bytes are the end marker of its attributes, and
        // the parent is unknown. An index record has no such marker.
        let mut slack = entry(0x0002_0000_0000_0041, "a.txt", 0);
        slack[ENTRY_HEADER_SIZE..ENTRY_HEADER_SIZE + 8]
            .copy_from_slice(&0x0005_0000_FFFF_FFFFu64.to_le_bytes());
        let record = IndxRecord::from_buffer(record(&[], &slack), 0).unwrap();
        let entries = record.slack_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].file_name.parent,
            MftReference::new(0xFFFF_FFFF, 5)
        );
    }

    /// When NTFS splits a node with child nodes, it writes the end entry over the entry in the
    /// middle: the header over its header, and the VCN over the parent of its `$FILE_NAME`.
    #[test]
    fn finds_the_name_under_the_end_entry_of_a_node_with_children() {
        let middle = entry(0x0002_0000_0000_0041, "middle.txt", 1);
        let after = entry(0x0003_0000_0000_0042, "after.txt", 0);
        // A small VCN has sequence number 0 when it is read as a reference. A crafted one doesn't.
        for vcn in [0u64, 4, 0x0005_0000_0000_0005] {
            let end = end_entry_with_child(vcn);
            let rest = [&middle[end.len()..], &after].concat();
            // Under the node's end entry, and under one that an earlier split left in the slack.
            let under_current = record_with_end(&[], end.clone(), &rest);
            let under_stale = record(&[], &[&end[..], &rest].concat());
            for data in [under_current, under_stale] {
                let node = IndxRecord::from_buffer(data, 0).unwrap();
                assert!(node.entries().unwrap().is_empty());
                let found: Vec<_> = node
                    .slack_entries()
                    .iter()
                    .map(|e| {
                        let name = e.file_name.name.to_utf8_string();
                        (name, e.mft_reference, e.file_name.parent)
                    })
                    .collect();
                let no_parent = MftReference::new(0, 0);
                let after = Some(MftReference::new(0x42, 3));
                assert_eq!(
                    found,
                    [
                        ("middle.txt".to_string(), None, no_parent),
                        ("after.txt".to_string(), after, MftReference::new(5, 5)),
                    ]
                );
            }
        }
    }

    #[test]
    fn caps_stale_slack_entry_lengths() {
        // The first slack entry's length runs over the second one.
        let mut slack = entry(0x0002_0000_0000_0041, "a.txt", 0);
        slack[8..10].copy_from_slice(&0x200u16.to_le_bytes());
        slack.extend(entry(0x0003_0000_0000_0042, "b.txt", 0));
        let record = IndxRecord::from_buffer(record(&[], &slack), 0).unwrap();
        assert_eq!(
            slack_names(&record),
            [
                ("a.txt".to_string(), Some(MftReference::new(0x41, 2))),
                ("b.txt".to_string(), Some(MftReference::new(0x42, 3))),
            ]
        );
    }

    #[test]
    fn scans_from_a_damaged_live_entry() {
        let mut damaged = entry(0x0001_0000_0000_0040, "a.txt", 0);
        damaged[8..10].copy_from_slice(&8u16.to_le_bytes());
        let live = [damaged, entry(0x0001_0000_0000_0041, "b.txt", 0)];
        let record = IndxRecord::from_buffer(record(&live, &[]), 0).unwrap();
        let (entries, error) = record.entries_until_error();
        assert!(entries.is_empty());
        assert!(error.is_some());
        // `a.txt` lost its header's length, but its `$FILE_NAME` and `b.txt` are still there.
        assert_eq!(
            slack_names(&record),
            [
                ("a.txt".to_string(), None),
                ("b.txt".to_string(), Some(MftReference::new(0x41, 1))),
            ]
        );
    }

    #[test]
    fn ignores_a_bogus_end_entry_length() {
        let live = [entry(0x0001_0000_0000_0040, "a.txt", 0)];
        let slack = entry(0x0002_0000_0000_0041, "deleted.txt", 0);
        let mut r = record(&live, &slack);
        let end = 0x40 + live[0].len();
        r[end + 8..end + 10].copy_from_slice(&0xFFF0u16.to_le_bytes());
        let record = IndxRecord::from_buffer(r, 0).unwrap();
        assert_eq!(record.entries().unwrap().len(), 1);
        assert_eq!(
            slack_names(&record),
            [("deleted.txt".to_string(), Some(MftReference::new(0x41, 2)))]
        );
    }

    /// Records whose live entries are `a.txt`, `b.txt`, `c.txt` and `d.txt`, after `damage` to
    /// the second. The third names `$MFT`, as in a root directory.
    fn with_second_entry_damaged(damage: impl Fn(&mut Vec<u8>)) -> IndxRecord {
        let mut live = live_entries(&["a.txt", "b.txt", "c.txt", "d.txt"]);
        damage(&mut live[1]);
        live[2][..8].copy_from_slice(&0x0001_0000_0000_0000u64.to_le_bytes());
        IndxRecord::from_buffer(record(&live, &[]), 0).unwrap()
    }

    /// Entries for `names` in use, the first for MFT entry 0x40, the next for 0x41, and so on.
    fn live_entries(names: &[&str]) -> Vec<Vec<u8>> {
        (0x40..)
            .zip(names)
            .map(|(entry_id, name)| entry(0x0001_0000_0000_0000 | entry_id, name, 0))
            .collect()
    }

    fn names(entries: &[IndxEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|e| e.file_name.name.to_utf8_string())
            .collect()
    }

    #[test]
    fn a_damaged_entry_does_not_hide_the_entries_after_it() {
        // A length of zero: the damaged entry's own name is still found, without its header.
        let record = with_second_entry_damaged(|e| e[8..10].fill(0));
        assert!(record.entries().is_err());
        let (entries, error) = record.entries_until_error();
        assert_eq!(names(&entries), ["a.txt"]);
        assert!(error.is_some());
        // The entries after it are found by the slack scan. `c.txt`'s header names entry 0,
        // which the scan takes for an overwritten header.
        assert_eq!(
            slack_names(&record),
            [
                ("b.txt".to_string(), None),
                ("c.txt".to_string(), None),
                ("d.txt".to_string(), Some(MftReference::new(0x43, 1))),
            ]
        );

        // A name longer than the entry: the damaged entry is lost, the rest isn't.
        let record = with_second_entry_damaged(|e| e[ENTRY_HEADER_SIZE + 0x40] = 200);
        let (entries, error) = record.entries_until_error();
        assert_eq!(names(&entries), ["a.txt"]);
        assert!(error.is_some());
        assert_eq!(
            slack_names(&record),
            [
                ("c.txt".to_string(), None),
                ("d.txt".to_string(), Some(MftReference::new(0x43, 1))),
            ]
        );
    }

    #[test]
    fn the_end_flag_alone_does_not_end_the_entries() {
        let end = IndexEntryFlags::INDEX_ENTRY_END.bits() as u8;

        // An end entry has no key, so an entry with the flag and a name is still an entry.
        let flagged = with_second_entry_damaged(|e| e[12] |= end);
        let entries = flagged.entries().unwrap();
        assert_eq!(names(&entries), ["a.txt", "b.txt", "c.txt", "d.txt"]);
        let flags = entries[1].flags.as_ref().unwrap();
        assert!(flags.contains(IndexEntryFlags::INDEX_ENTRY_END));
        // The entries after it aren't taken for slack.
        assert!(flagged.slack_entries().is_empty());

        // With a damaged name too, it is a damaged entry, and the scan goes on after it.
        let damaged = with_second_entry_damaged(|e| {
            e[12] |= end;
            e[ENTRY_HEADER_SIZE + 0x40] = 200;
        });
        let (entries, error) = damaged.entries_until_error();
        assert_eq!(names(&entries), ["a.txt"]);
        assert!(error.is_some());
        assert_eq!(names(&damaged.slack_entries()), ["c.txt", "d.txt"]);
    }

    #[test]
    fn an_end_entry_with_a_stale_key_length_ends_the_entries() {
        // NTFS leaves an end entry's key length undefined. One too short for a key still ends
        // the entries, with or without a child node's VCN.
        for (length, flags) in [(0x10u16, 0x2u16), (0x18, 0x3)] {
            let mut end = vec![0u8; usize::from(length)];
            end[8..10].copy_from_slice(&length.to_le_bytes());
            end[10..12].copy_from_slice(&0x5Au16.to_le_bytes());
            end[12..14].copy_from_slice(&flags.to_le_bytes());
            let mut r = record(&live_entries(&["a.txt"]), &[]);
            // `record` writes its own end entry after the live ones; replace it.
            let at = 0x40 + 0x60;
            r[at..at + end.len()].copy_from_slice(&end);
            let end_of_entries = (at + end.len() - 0x18) as u32;
            r[0x1C..0x20].copy_from_slice(&end_of_entries.to_le_bytes());
            let record = IndxRecord::from_buffer(r, 0).unwrap();
            assert_eq!(names(&record.entries().unwrap()), ["a.txt"], "{flags:#x}");
            assert!(record.slack_entries().is_empty());
        }
    }

    #[test]
    fn the_scan_after_a_damaged_entry_keeps_only_plausible_entries() {
        // The third entry has the times of 1601, which the slack scan takes for garbage, so
        // only the entry after it is found.
        let mut live = live_entries(&["a.txt", "b.txt", "c.txt", "d.txt"]);
        live[1][ENTRY_HEADER_SIZE + 0x40] = 200;
        live[2][ENTRY_HEADER_SIZE + 8..ENTRY_HEADER_SIZE + 40].fill(0);
        let record = IndxRecord::from_buffer(record(&live, &[]), 0).unwrap();
        assert_eq!(names(&record.entries_until_error().0), ["a.txt"]);
        assert_eq!(names(&record.slack_entries()), ["d.txt"]);
    }

    #[test]
    fn a_length_that_is_not_a_multiple_of_8_is_rounded_up() {
        let mut live = live_entries(&["a.txt", "b.txt", "c.txt"]);
        // 0x60 became 0x5C, which still holds the name. The next entry is where it was.
        assert_eq!(live[1][8], 0x60);
        live[1][8] = 0x5C;
        let rounded = IndxRecord::from_buffer(record(&live, &[]), 0).unwrap();
        assert_eq!(rounded.entries().unwrap().len(), 3);
        assert!(rounded.slack_entries().is_empty());

        // A walk that is off the 8-byte boundaries, 4 bytes before the second entry: the scan
        // after the damage starts at the boundary right after, where that entry is.
        live[1][8] = 0x60;
        let mut unaligned = IndxRecord::from_buffer(record(&live, &[]), 0).unwrap();
        unaligned.entries_start = 0x40 + 0x60 - 4;
        let (entries, error) = unaligned.entries_until_error();
        assert!(entries.is_empty());
        assert!(error.is_some());
        let offsets: Vec<_> = unaligned.slack_entries().iter().map(|e| e.offset).collect();
        assert_eq!(offsets, [0x40 + 0x60, 0x40 + 0xC0]);
    }

    #[test]
    fn record_size_falls_back_on_a_damaged_header() {
        let size = |usa_count: u16| {
            let mut header = b"INDX".to_vec();
            header.extend(0x28u16.to_le_bytes());
            header.extend(usa_count.to_le_bytes());
            record_size_from_header(&header)
        };
        assert_eq!(size(9), 4096);
        assert_eq!(size(3), 1024);
        assert_eq!(size(129), 65536);
        for bogus in [0, 1, 4, 257, u16::MAX] {
            assert_eq!(size(bogus), DEFAULT_INDX_RECORD_SIZE, "{bogus}");
        }
    }

    #[test]
    fn file_skips_empty_records() {
        let mut input = vec![0u8; 4096];
        input.extend(record(&[entry(0x0001_0000_0000_0040, "a", 0)], &[]));
        let records: Vec<_> = IndxFile::new(Cursor::new(input))
            .collect::<Result<_>>()
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].offset, 4096);
        assert_eq!(records[0].entries().unwrap().len(), 1);
    }

    #[test]
    fn rejects_bad_records() {
        assert!(IndxRecord::from_buffer(vec![0; 4096], 0).is_err());
        let mut r = record(&[], &[]);
        r[0x1C..0x20].copy_from_slice(&5000u32.to_le_bytes());
        assert!(IndxRecord::from_buffer(r, 0).is_err());
    }
}
