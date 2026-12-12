//! Finding the NTFS volumes of an image: the image itself, and the partitions of an MBR (with
//! its extended partitions) or a GPT.

use std::collections::HashSet;
use std::fmt;

use forensic_image::ReadAt;
use log::debug;
use ntfs::ntfs::VolumeHeader;
use serde::Serialize;

/// The sector size that MBR partition entries count in. A disk with 4 KiB sectors is looked
/// for only through its GPT (see [`GPT_SECTOR_SIZES`]).
const MBR_SECTOR_SIZE: u64 = 512;
/// The sector sizes that a GPT header is looked for with, at LBA 1.
const GPT_SECTOR_SIZES: [u64; 2] = [512, 4096];
/// How many logical partitions of an extended partition are followed. Each takes one read; a
/// crafted chain could otherwise loop or go on without end.
const MAX_LOGICAL_PARTITIONS: usize = 128;
/// How many GPT entries are read: the specification's minimum array (16 KiB of 128-byte entries)
/// holds 128, and no tool writes more than a few thousand.
const MAX_GPT_ENTRIES: u32 = 4096;
/// The largest GPT entry size taken. The specification requires a multiple of 8, of at least 128
/// bytes; every tool writes 128.
const MAX_GPT_ENTRY_SIZE: u32 = 4096;
/// The OEM ID of an NTFS boot sector.
const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";
/// The OEM ID of a BitLocker-encrypted volume's boot sector.
const BITLOCKER_OEM_ID: &[u8; 8] = b"-FVE-FS-";

/// Where a candidate volume was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VolumeLocation {
    /// The image is the volume: its boot sector is at offset 0.
    WholeImage,
    /// An entry of the MBR's partition table (0 to 3).
    MbrPartition {
        /// The entry's number.
        index: usize,
        /// Its partition type byte.
        partition_type: u8,
    },
    /// A logical partition in an extended partition, the first being 1.
    LogicalPartition {
        /// Its number in the chain of extended boot records, from 1.
        number: usize,
        /// Its partition type byte.
        partition_type: u8,
    },
    /// An entry of the GPT's partition array.
    GptPartition {
        /// The entry's number, from 0.
        index: u32,
        /// The partition's name, as the entry stores it.
        name: String,
    },
}

/// A place in the image that could hold a volume, and what is there.
#[derive(Debug, Clone)]
pub(crate) struct Candidate {
    pub location: VolumeLocation,
    pub offset: u64,
    /// The partition's size in bytes, from the partition table. `None` for the whole image.
    pub size: Option<u64>,
    pub content: Content,
}

/// What the boot sector of a candidate says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Content {
    /// The size from the boot sector when it parses. Volume::open diagnoses invalid headers.
    Ntfs(Option<u64>),
    BitLocker,
    /// Not NTFS: another file system, or nothing.
    Other,
    /// The boot sector could not be read.
    Unreadable,
}

/// Something wrong with a partition table, which the report states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PartitionTableNote {
    /// Where in the image, in bytes.
    pub offset: u64,
    /// What is wrong.
    #[serde(flatten)]
    pub problem: PartitionTableProblem,
}

/// What can be wrong with the partition tables of an image. Each says what was done instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "problem", rename_all = "snake_case")]
pub enum PartitionTableProblem {
    /// The first sector of the image can't be read: only a GPT is looked for.
    FirstSectorUnreadable,
    /// The image starts with neither an NTFS boot sector nor an MBR, and holds no GPT: no
    /// volume is looked for, and the image is carved only.
    NoVolumeOrPartitionTable,
    /// A GPT signature survived but neither copy nor the MBR could locate partitions.
    GptUnreadable,
    /// An otherwise populated partition entry has an invalid boot indicator.
    InvalidBootIndicator,
    /// The MBR is the protective MBR of a GPT, but no GPT could be read: the MBR's own entries
    /// are used.
    ProtectiveMbrWithoutGpt,
    /// A GPT holds up, but the first sector holds no protective MBR for it (it is wiped, holds
    /// no `55 AA` signature, or is an MBR with partitions of its own): the GPT's partitions are
    /// used, and so are the MBR's, if it has any.
    GptWithoutProtectiveMbr,
    /// The chain of extended boot records comes back to one already read: it ends there.
    ExtendedChainLoops,
    /// An extended boot record can't be read: the chain ends there.
    ExtendedBootRecordUnreadable,
    /// An extended boot record lacks the `55 AA` signature: the chain ends there.
    ExtendedBootRecordUnsigned,
    /// The chain names more than 128 logical partitions: the rest are not read.
    TooManyLogicalPartitions,
    /// The primary GPT header is missing or does not hold up: the backup header is read
    /// instead.
    PrimaryGptHeader {
        /// What is wrong with it.
        #[serde(flatten)]
        fault: GptFault,
    },
    /// A backup GPT header does not hold up.
    BackupGptHeader {
        /// What is wrong with it.
        #[serde(flatten)]
        fault: GptFault,
    },
    /// A GPT partition array, at the offset given, does not hold up: the array of the other
    /// header is tried.
    GptPartitionArray {
        /// What is wrong with it.
        #[serde(flatten)]
        fault: GptFault,
    },
}

/// What is wrong with a GPT header or partition array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "fault", rename_all = "snake_case")]
pub enum GptFault {
    /// It lacks the `EFI PART` signature.
    NoSignature,
    /// The header states a size outside 92 to 512 bytes.
    HeaderSize {
        /// The size stated.
        bytes: u32,
    },
    /// Its CRC32 does not match its bytes.
    Crc32Mismatch,
    /// The header states an entry size that is not a multiple of 8 from 128 to 4096 bytes.
    EntrySize {
        /// The size stated.
        bytes: u32,
    },
    /// The header states more than the 4,096 entries that are read.
    TooManyEntries {
        /// The count stated.
        entries: u32,
    },
    /// The partition array would start past what a 64-bit offset holds.
    PastEndOfImage,
    /// The partition array can't be read.
    Unreadable {
        /// The error, as text.
        error: String,
    },
}

impl fmt::Display for PartitionTableProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirstSectorUnreadable => {
                f.write_str("the first sector of the image can't be read; only a GPT is looked for")
            }
            Self::NoVolumeOrPartitionTable => {
                f.write_str("no NTFS boot sector at the start of the image, and no partition table")
            }
            Self::GptUnreadable => {
                f.write_str("neither GPT copy could be read and the MBR cannot locate partitions")
            }
            Self::InvalidBootIndicator => {
                f.write_str("skipped a partition entry with an invalid boot indicator")
            }
            Self::ProtectiveMbrWithoutGpt => f.write_str(
                "the MBR is a GPT's protective MBR, but no GPT could be read; its entries are used",
            ),
            Self::GptWithoutProtectiveMbr => f.write_str(
                "a GPT holds up, but the first sector is not its protective MBR; the GPT's \
                 partitions are used, and the MBR's if it has any",
            ),
            Self::ExtendedChainLoops => {
                f.write_str("the chain of extended boot records loops; it ends here")
            }
            Self::ExtendedBootRecordUnreadable => {
                f.write_str("an extended boot record can't be read; the chain ends here")
            }
            Self::ExtendedBootRecordUnsigned => {
                f.write_str("an extended boot record has no 55 AA signature; the chain ends here")
            }
            Self::TooManyLogicalPartitions => write!(
                f,
                "more than {MAX_LOGICAL_PARTITIONS} logical partitions; the rest are not read"
            ),
            Self::PrimaryGptHeader { fault } => write!(f, "the primary GPT header {fault}"),
            Self::BackupGptHeader { fault } => write!(f, "the backup GPT header {fault}"),
            Self::GptPartitionArray { fault } => write!(f, "the GPT partition array {fault}"),
        }
    }
}

impl fmt::Display for GptFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSignature => f.write_str("has no EFI PART signature"),
            Self::HeaderSize { bytes } => write!(f, "has a header size of {bytes} bytes"),
            Self::Crc32Mismatch => f.write_str("has a CRC32 that does not match"),
            Self::EntrySize { bytes } => write!(f, "names entries of {bytes} bytes"),
            Self::TooManyEntries { entries } => {
                write!(
                    f,
                    "names {entries} entries, more than the {MAX_GPT_ENTRIES} read"
                )
            }
            Self::PastEndOfImage => f.write_str("is past the end of the image"),
            Self::Unreadable { error } => write!(f, "can't be read: {error}"),
        }
    }
}

/// The candidates of an image, and what was wrong with its partition tables.
#[derive(Debug, Default)]
pub(crate) struct Found {
    pub candidates: Vec<Candidate>,
    pub notes: Vec<PartitionTableNote>,
}

impl Found {
    fn note(&mut self, offset: u64, problem: PartitionTableProblem) {
        debug!("partition table at {offset}: {problem}");
        self.notes.push(PartitionTableNote { offset, problem });
    }

    fn add(
        &mut self,
        image: &dyn ReadAt,
        location: VolumeLocation,
        offset: u64,
        size: Option<u64>,
    ) {
        if self.candidates.iter().any(|c| c.offset == offset) {
            return;
        }
        let content = match read_sector(image, offset) {
            Some(sector) => content_of(&sector),
            None => Content::Unreadable,
        };
        self.candidates.push(Candidate {
            location,
            offset,
            size,
            content,
        });
    }
}

fn read_sector(image: &dyn ReadAt, offset: u64) -> Option<[u8; 512]> {
    let mut sector = [0u8; 512];
    image.read_exact_at(offset, &mut sector).ok()?;
    Some(sector)
}

fn content_of(sector: &[u8; 512]) -> Content {
    match &sector[3..11] {
        oem if oem == NTFS_OEM_ID => Content::Ntfs(
            VolumeHeader::from_boot_sector(sector, 0)
                .ok()
                .map(|header| header.volume_size_bytes()),
        ),
        oem if oem == BITLOCKER_OEM_ID => Content::BitLocker,
        _ => Content::Other,
    }
}

/// The places in `image` that could hold a volume: the image itself when it starts with a boot
/// sector, else the partitions of its GPT and of its MBR.
///
/// A GPT is looked for whatever the first sector holds, at LBA 1 and, as its backup, where the
/// primary header says and at the last LBA. The MBR's entries are used as well when it has
/// partitions of its own: after a disk was converted from GPT to MBR, a GPT copy may be left
/// behind, and its partitions are then looked at too, for what they hold.
pub(crate) fn find(image: &dyn ReadAt) -> Found {
    let mut found = Found::default();
    if image.len() < MBR_SECTOR_SIZE {
        found.note(0, PartitionTableProblem::NoVolumeOrPartitionTable);
        return found;
    }
    let Some(sector0) = read_sector(image, 0) else {
        found.note(0, PartitionTableProblem::FirstSectorUnreadable);
        gpt(image, &mut found);
        return found;
    };

    // A boot sector at offset 0 is a volume, not an MBR, though it ends in 55 AA too.
    let content = content_of(&sector0);
    if matches!(content, Content::Ntfs(_) | Content::BitLocker) {
        found.candidates.push(Candidate {
            location: VolumeLocation::WholeImage,
            offset: 0,
            size: None,
            content,
        });
        return found;
    }

    // Boot sectors for other file systems may also end in 55 AA.
    let entries = (sector0[510..512] == [0x55, 0xaa])
        .then(|| mbr_entries(&sector0))
        .filter(|entries| {
            entries
                .iter()
                .any(|e| !e.is_empty() || e.partition_type == 0xee)
        });
    let protective = entries.iter().flatten().any(|e| e.partition_type == 0xee);
    let valid_gpt = gpt(image, &mut found);
    if valid_gpt {
        if !protective {
            found.note(0, PartitionTableProblem::GptWithoutProtectiveMbr);
        }
    } else if protective {
        found.note(0, PartitionTableProblem::ProtectiveMbrWithoutGpt);
    }
    let Some(entries) = entries else {
        if !valid_gpt {
            // At this point only a GPT signature can have produced a note.
            let problem = if found.notes.is_empty() {
                PartitionTableProblem::NoVolumeOrPartitionTable
            } else {
                PartitionTableProblem::GptUnreadable
            };
            found.note(0, problem);
        }
        return found;
    };

    for (index, entry) in entries.iter().enumerate() {
        if entry.invalid_boot {
            found.note(
                446 + index as u64 * 16,
                PartitionTableProblem::InvalidBootIndicator,
            );
        }
        if entry.is_empty() || entry.partition_type == 0xee {
            continue;
        }
        let Some(offset) = entry.start_lba.checked_mul(MBR_SECTOR_SIZE) else {
            continue;
        };
        if is_extended(entry.partition_type) {
            logical_partitions(image, offset, &mut found);
            continue;
        }
        let location = VolumeLocation::MbrPartition {
            index,
            partition_type: entry.partition_type,
        };
        found.add(
            image,
            location,
            offset,
            Some(entry.sectors * MBR_SECTOR_SIZE),
        );
    }
    found
}

#[derive(Debug, Clone, Copy)]
struct MbrEntry {
    invalid_boot: bool,
    partition_type: u8,
    start_lba: u64,
    sectors: u64,
}

impl MbrEntry {
    fn is_empty(&self) -> bool {
        self.partition_type == 0 || self.sectors == 0
    }
}

fn mbr_entries(sector: &[u8; 512]) -> [MbrEntry; 4] {
    std::array::from_fn(|i| {
        let e = &sector[446 + i * 16..446 + (i + 1) * 16];
        let sectors = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
        let valid = matches!(e[0], 0 | 0x80);
        MbrEntry {
            invalid_boot: !valid && e[4] != 0 && sectors != 0,
            partition_type: if valid { e[4] } else { 0 },
            start_lba: u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]])),
            sectors: u64::from(sectors),
        }
    })
}

fn is_extended(partition_type: u8) -> bool {
    matches!(partition_type, 0x05 | 0x0f | 0x85)
}

/// Follows the chain of extended boot records from the extended partition at `base`.
///
/// Each EBR holds a logical partition (relative to its own EBR) and a link to the next EBR
/// (relative to the extended partition's start).
fn logical_partitions(image: &dyn ReadAt, base: u64, found: &mut Found) {
    let mut ebr = base;
    let mut seen = HashSet::new();
    for number in 1..=MAX_LOGICAL_PARTITIONS {
        if !seen.insert(ebr) {
            found.note(ebr, PartitionTableProblem::ExtendedChainLoops);
            return;
        }
        let Some(sector) = read_sector(image, ebr) else {
            found.note(ebr, PartitionTableProblem::ExtendedBootRecordUnreadable);
            return;
        };
        if sector[510..512] != [0x55, 0xaa] {
            found.note(ebr, PartitionTableProblem::ExtendedBootRecordUnsigned);
            return;
        }
        let [logical, next, ..] = mbr_entries(&sector);
        for (i, entry) in [logical, next].iter().enumerate() {
            if entry.invalid_boot {
                found.note(
                    ebr + 446 + i as u64 * 16,
                    PartitionTableProblem::InvalidBootIndicator,
                );
            }
        }
        if !logical.is_empty()
            && let Some(offset) = logical
                .start_lba
                .checked_mul(MBR_SECTOR_SIZE)
                .and_then(|o| o.checked_add(ebr))
        {
            let location = VolumeLocation::LogicalPartition {
                number,
                partition_type: logical.partition_type,
            };
            found.add(
                image,
                location,
                offset,
                Some(logical.sectors * MBR_SECTOR_SIZE),
            );
        }
        if next.is_empty() || !is_extended(next.partition_type) {
            return;
        }
        match next
            .start_lba
            .checked_mul(MBR_SECTOR_SIZE)
            .and_then(|o| o.checked_add(base))
        {
            Some(next) => ebr = next,
            None => return,
        }
    }
    found.note(ebr, PartitionTableProblem::TooManyLogicalPartitions);
}

/// Reads the GPT, the primary one or else its backup, and adds its partitions. Returns `false`
/// when no GPT header and partition array hold up together.
///
/// For each sector size, the primary header is read at LBA 1. When it lacks its signature or
/// does not hold up, or its partition array does not, the backup header is read where the
/// primary says it is (when the primary's own checks pass) and at the last LBA, each with its
/// own array.
fn gpt(image: &dyn ReadAt, found: &mut Found) -> bool {
    for sector_size in GPT_SECTOR_SIZES {
        let last_lba = (image.len() / sector_size).checked_sub(1);
        let mut backup_lbas = Vec::new();
        let primary_missing = match GptHeader::read_at(image, sector_size, 1) {
            Some(Ok(header)) => {
                if add_gpt_partitions(image, sector_size, &header, found) {
                    return true;
                }
                backup_lbas.push(header.alternate_lba);
                false
            }
            Some(Err(fault)) => {
                found.note(
                    sector_size,
                    PartitionTableProblem::PrimaryGptHeader { fault },
                );
                false
            }
            None => true,
        };
        backup_lbas.extend(last_lba);
        backup_lbas.dedup();
        for lba in backup_lbas {
            // LBA 0 is the MBR and LBA 1 the primary header.
            if lba <= 1 {
                continue;
            }
            let Some(backup) = GptHeader::read_at(image, sector_size, lba) else {
                continue;
            };
            if primary_missing {
                found.note(
                    sector_size,
                    PartitionTableProblem::PrimaryGptHeader {
                        fault: GptFault::NoSignature,
                    },
                );
            }
            match backup {
                Ok(header) => {
                    if add_gpt_partitions(image, sector_size, &header, found) {
                        return true;
                    }
                }
                Err(fault) => found.note(
                    lba.saturating_mul(sector_size),
                    PartitionTableProblem::BackupGptHeader { fault },
                ),
            }
        }
    }
    false
}

/// Adds the partitions of the array that `header` names, when the array holds up.
fn add_gpt_partitions(
    image: &dyn ReadAt,
    sector_size: u64,
    header: &GptHeader,
    found: &mut Found,
) -> bool {
    match header.entries(image, sector_size) {
        Ok(entries) => {
            for entry in entries {
                let location = VolumeLocation::GptPartition {
                    index: entry.index,
                    name: entry.name,
                };
                found.add(image, location, entry.offset, Some(entry.size));
            }
            true
        }
        Err(fault) => {
            found.note(
                header.entries_lba.saturating_mul(sector_size),
                PartitionTableProblem::GptPartitionArray { fault },
            );
            false
        }
    }
}

/// A partition of a GPT's array.
struct GptEntry {
    /// Its number in the array, from 0.
    index: u32,
    /// Where it starts in the image, and its size, in bytes.
    offset: u64,
    size: u64,
    name: String,
}

struct GptHeader {
    /// Where the other copy of the header is.
    alternate_lba: u64,
    entries_lba: u64,
    entry_count: u32,
    entry_size: u32,
    entries_crc: u32,
}

impl GptHeader {
    /// The header at `lba`, if the signature is there: `Err` says why it does not hold up.
    fn read_at(image: &dyn ReadAt, sector_size: u64, lba: u64) -> Option<Result<Self, GptFault>> {
        let sector = read_sector(image, lba.checked_mul(sector_size)?)?;
        if &sector[0..8] != b"EFI PART" {
            return None;
        }
        Some(Self::parse(&sector))
    }

    fn parse(sector: &[u8; 512]) -> Result<Self, GptFault> {
        let u32_at = |at: usize| u32::from_le_bytes(sector[at..at + 4].try_into().expect("4"));
        let u64_at = |at: usize| u64::from_le_bytes(sector[at..at + 8].try_into().expect("8"));
        let header_size = u32_at(12) as usize;
        if !(92..=512).contains(&header_size) {
            return Err(GptFault::HeaderSize {
                bytes: header_size as u32,
            });
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(&sector[..16]);
        crc.update(&[0; 4]);
        crc.update(&sector[20..header_size]);
        if crc.finalize() != u32_at(16) {
            return Err(GptFault::Crc32Mismatch);
        }
        let header = GptHeader {
            alternate_lba: u64_at(32),
            entries_lba: u64_at(72),
            entry_count: u32_at(80),
            entry_size: u32_at(84),
            entries_crc: u32_at(88),
        };
        if header.entry_size < 128
            || !header.entry_size.is_multiple_of(8)
            || header.entry_size > MAX_GPT_ENTRY_SIZE
        {
            return Err(GptFault::EntrySize {
                bytes: header.entry_size,
            });
        }
        if header.entry_count > MAX_GPT_ENTRIES {
            return Err(GptFault::TooManyEntries {
                entries: header.entry_count,
            });
        }
        Ok(header)
    }

    /// The partitions in the array.
    fn entries(&self, image: &dyn ReadAt, sector_size: u64) -> Result<Vec<GptEntry>, GptFault> {
        let len = self.entry_count as usize * self.entry_size as usize;
        let mut array = vec![0u8; len];
        let offset = self
            .entries_lba
            .checked_mul(sector_size)
            .ok_or(GptFault::PastEndOfImage)?;
        image
            .read_exact_at(offset, &mut array)
            .map_err(|err| GptFault::Unreadable {
                error: err.to_string(),
            })?;
        if crc32fast::hash(&array) != self.entries_crc {
            return Err(GptFault::Crc32Mismatch);
        }
        let mut out = Vec::new();
        for (index, entry) in array.chunks_exact(self.entry_size as usize).enumerate() {
            if entry[0..16].iter().all(|&b| b == 0) {
                continue;
            }
            let first = u64::from_le_bytes(entry[32..40].try_into().expect("8"));
            let last = u64::from_le_bytes(entry[40..48].try_into().expect("8"));
            let (Some(offset), Some(end)) = (
                first.checked_mul(sector_size),
                last.checked_add(1).and_then(|l| l.checked_mul(sector_size)),
            ) else {
                continue;
            };
            let (name, _) = entry[56..128].as_chunks::<2>();
            let name: Vec<u16> = name
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&c| c != 0)
                .collect();
            out.push(GptEntry {
                index: index as u32,
                offset,
                size: end.saturating_sub(offset),
                name: String::from_utf16_lossy(&name),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    use crate::synth::MemImage;

    fn boot_sector(oem: &[u8; 8]) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[3..11].copy_from_slice(oem);
        s[510] = 0x55;
        s[511] = 0xaa;
        s
    }

    fn mbr_entry(sector: &mut [u8], i: usize, ptype: u8, start: u32, sectors: u32) {
        let e = &mut sector[446 + i * 16..446 + (i + 1) * 16];
        e[4] = ptype;
        e[8..12].copy_from_slice(&start.to_le_bytes());
        e[12..16].copy_from_slice(&sectors.to_le_bytes());
    }

    #[test]
    fn a_boot_sector_at_offset_0_is_the_whole_image() {
        let mut disk = vec![0u8; 4096];
        disk[..512].copy_from_slice(&boot_sector(NTFS_OEM_ID));
        let found = find(&MemImage(disk));
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].location, VolumeLocation::WholeImage);
        assert_eq!(found.candidates[0].content, Content::Ntfs(None));
    }

    #[test]
    fn a_boot_message_is_not_a_partition_table() {
        let mut disk = vec![0; 32 * 512];
        disk[82..90].copy_from_slice(b"FAT32   ");
        disk[446..510].fill(b'X');
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        let found = find(&MemImage(disk.clone()));
        assert!(found.candidates.is_empty());
        assert!(!crate::volume_scan_incomplete(&[], &found.notes));

        // A damaged entry also need not hide an intact neighbouring one.
        disk[446] = 0x80;
        mbr_entry(&mut disk[..512], 0, 0x07, 4, 4);
        disk[4 * 512..5 * 512].copy_from_slice(&boot_sector(NTFS_OEM_ID));
        let found = find(&MemImage(disk));
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].offset, 4 * 512);
        assert!(crate::volume_scan_incomplete(&[], &found.notes));
    }

    #[test]
    fn a_damaged_ebr_link_does_not_silently_end_the_scan() {
        let mut disk = vec![0; 64 * 512];
        mbr_entry(&mut disk, 0, 0x05, 16, 40);
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        let ebr = &mut disk[16 * 512..17 * 512];
        mbr_entry(ebr, 0, 0x07, 2, 4);
        mbr_entry(ebr, 1, 0x05, 8, 8);
        ebr[446 + 16] = 1;
        ebr[510..512].copy_from_slice(&[0x55, 0xaa]);
        let found = find(&MemImage(disk));
        assert_eq!(found.candidates.len(), 1);
        assert!(crate::volume_scan_incomplete(&[], &found.notes));
    }

    #[test]
    fn gpt_note_json_states_the_fault_once() {
        let note = PartitionTableNote {
            offset: 512,
            problem: PartitionTableProblem::PrimaryGptHeader {
                fault: GptFault::Crc32Mismatch,
            },
        };
        assert_eq!(
            serde_json::to_value(note).unwrap(),
            serde_json::json!({"offset":512,"problem":"primary_gpt_header","fault":"crc32_mismatch"})
        );
    }

    #[test]
    fn mbr_and_logical_partitions_are_found_and_a_looping_chain_ends() {
        let mut disk = vec![0u8; 64 * 512];
        mbr_entry(&mut disk[..512], 0, 0x07, 4, 4);
        mbr_entry(&mut disk[..512], 1, 0x05, 16, 40);
        disk[510] = 0x55;
        disk[511] = 0xaa;
        disk[4 * 512..5 * 512].copy_from_slice(&boot_sector(NTFS_OEM_ID));
        // EBR 1 at sector 16: a logical partition 2 sectors on, and the next EBR at 16 + 8.
        let ebr1 = 16 * 512;
        mbr_entry(&mut disk[ebr1..ebr1 + 512], 0, 0x07, 2, 4);
        mbr_entry(&mut disk[ebr1..ebr1 + 512], 1, 0x05, 8, 8);
        disk[ebr1 + 510] = 0x55;
        disk[ebr1 + 511] = 0xaa;
        disk[18 * 512..19 * 512].copy_from_slice(&boot_sector(BITLOCKER_OEM_ID));
        // EBR 2 at sector 24 links back to EBR 2 itself.
        let ebr2 = 24 * 512;
        mbr_entry(&mut disk[ebr2..ebr2 + 512], 0, 0x0b, 2, 4);
        mbr_entry(&mut disk[ebr2..ebr2 + 512], 1, 0x05, 8, 8);
        disk[ebr2 + 510] = 0x55;
        disk[ebr2 + 511] = 0xaa;

        let found = find(&MemImage(disk));
        let got: Vec<_> = found
            .candidates
            .iter()
            .map(|c| (c.offset / 512, c.content))
            .collect();
        assert_eq!(
            got,
            vec![
                (4, Content::Ntfs(None)),
                (18, Content::BitLocker),
                (26, Content::Other)
            ]
        );
        assert!(
            found
                .notes
                .iter()
                .any(|n| n.problem == PartitionTableProblem::ExtendedChainLoops)
        );
    }

    fn gpt_disk(corrupt_primary: bool) -> Vec<u8> {
        let sectors = 128u64;
        let mut disk = vec![0u8; sectors as usize * 512];
        mbr_entry(&mut disk[..512], 0, 0xee, 1, (sectors - 1) as u32);
        disk[510] = 0x55;
        disk[511] = 0xaa;

        let mut array = vec![0u8; 128 * 128];
        array[0..16].copy_from_slice(&[1; 16]);
        array[32..40].copy_from_slice(&40u64.to_le_bytes());
        array[40..48].copy_from_slice(&47u64.to_le_bytes());
        for (i, c) in "data".encode_utf16().enumerate() {
            array[56 + 2 * i..58 + 2 * i].copy_from_slice(&c.to_le_bytes());
        }
        let header = |my_lba: u64, alternate_lba: u64, entries_lba: u64| {
            let mut h = [0u8; 512];
            h[0..8].copy_from_slice(b"EFI PART");
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&my_lba.to_le_bytes());
            h[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
            h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&crc32fast::hash(&array).to_le_bytes());
            let crc = crc32fast::hash(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            h
        };
        disk[512..1024].copy_from_slice(&header(1, sectors - 1, 2));
        disk[1024..1024 + array.len()].copy_from_slice(&array);
        let backup_array = (sectors - 33) as usize * 512;
        disk[backup_array..backup_array + array.len()].copy_from_slice(&array);
        let last = (sectors - 1) as usize * 512;
        disk[last..last + 512].copy_from_slice(&header(sectors - 1, 1, sectors - 33));
        disk[40 * 512..41 * 512].copy_from_slice(&boot_sector(NTFS_OEM_ID));
        if corrupt_primary {
            disk[512 + 72] ^= 1;
        }
        disk
    }

    #[test]
    fn gpt_partitions_are_found_and_a_damaged_primary_header_falls_back_to_the_backup() {
        for corrupt in [false, true] {
            let found = find(&MemImage(gpt_disk(corrupt)));
            assert_eq!(found.candidates.len(), 1, "corrupt={corrupt}");
            let c = &found.candidates[0];
            assert_eq!(
                (c.offset, c.size, c.content),
                (40 * 512, Some(8 * 512), Content::Ntfs(None))
            );
            assert_eq!(
                c.location,
                VolumeLocation::GptPartition {
                    index: 0,
                    name: "data".into()
                }
            );
            assert_eq!(
                found.notes.iter().any(|n| matches!(
                    n.problem,
                    PartitionTableProblem::PrimaryGptHeader {
                        fault: GptFault::Crc32Mismatch
                    }
                )),
                corrupt
            );
        }
    }

    /// The one partition of [`gpt_disk`], and whether a note with `problem` was made.
    fn assert_gpt_partition_found(found: &Found) {
        let got: Vec<_> = found
            .candidates
            .iter()
            .map(|c| (c.location.clone(), c.offset, c.content))
            .collect();
        assert_eq!(
            got,
            [(
                VolumeLocation::GptPartition {
                    index: 0,
                    name: "data".into()
                },
                40 * 512,
                Content::Ntfs(None)
            )]
        );
    }

    fn has_note(found: &Found, problem: &PartitionTableProblem) -> bool {
        found.notes.iter().any(|n| &n.problem == problem)
    }

    #[test]
    fn primary_gpt_header_without_signature_falls_back_to_the_backup() {
        let mut disk = gpt_disk(false);
        disk[512..520].fill(0);
        let found = find(&MemImage(disk));
        assert_gpt_partition_found(&found);
        assert!(has_note(
            &found,
            &PartitionTableProblem::PrimaryGptHeader {
                fault: GptFault::NoSignature
            }
        ));
    }

    #[test]
    fn damaged_primary_gpt_array_falls_back_to_the_backup_header_where_the_primary_says() {
        let mut disk = gpt_disk(false);
        disk[1024 + 60] ^= 1;
        // The disk grew after it was partitioned: its last sector is no GPT header, and the
        // backup is found where the primary header says it is.
        disk.extend(vec![0u8; 8 * 512]);
        let found = find(&MemImage(disk));
        assert_gpt_partition_found(&found);
        assert!(has_note(
            &found,
            &PartitionTableProblem::GptPartitionArray {
                fault: GptFault::Crc32Mismatch
            }
        ));
    }

    #[test]
    fn a_wiped_mbr_and_broken_gpt_leave_the_scan_incomplete() {
        let mut disk = gpt_disk(true);
        disk[..512].fill(0);
        let scan = |disk: Vec<u8>| {
            let found = find(&MemImage(disk));
            crate::volume_scan_incomplete(&[], &found.notes)
        };
        assert!(!scan(disk.clone()), "the backup is still readable");
        disk.truncate(disk.len() - 512);
        assert!(
            scan(disk.clone()),
            "the signature survived but neither GPT can be read"
        );
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        assert!(
            scan(disk),
            "the MBR signature alone cannot locate partitions"
        );
        assert!(
            !scan(vec![0; 128 * 512]),
            "no evidence of a partition table"
        );
    }

    #[test]
    fn gpt_is_found_when_the_first_sector_is_wiped() {
        let mut disk = gpt_disk(false);
        disk[..512].fill(0);
        let found = find(&MemImage(disk));
        assert_gpt_partition_found(&found);
        assert!(has_note(
            &found,
            &PartitionTableProblem::GptWithoutProtectiveMbr
        ));
    }

    /// Fails reads of the first sector.
    struct FirstSectorUnreadable(MemImage);

    impl ReadAt for FirstSectorUnreadable {
        fn len(&self) -> u64 {
            self.0.len()
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            if offset < 512 {
                return Err(io::Error::other("bad sector"));
            }
            self.0.read_exact_at(offset, buf)
        }
    }

    #[test]
    fn gpt_is_found_when_the_first_sector_is_unreadable() {
        let found = find(&FirstSectorUnreadable(MemImage(gpt_disk(false))));
        assert_gpt_partition_found(&found);
        assert!(has_note(
            &found,
            &PartitionTableProblem::FirstSectorUnreadable
        ));
    }

    #[test]
    fn gpt_with_4096_byte_sectors_is_found_from_its_backup_when_the_first_sectors_are_wiped() {
        // Build the 512-byte disk's structures again at 4096-byte sectors.
        let small = gpt_disk(false);
        let sectors = small.len() / 512;
        let mut disk = vec![0u8; sectors * 4096];
        for lba in 0..sectors {
            disk[lba * 4096..lba * 4096 + 512].copy_from_slice(&small[lba * 512..lba * 512 + 512]);
        }
        // The array is 32 sectors of 512 bytes: spread over 4096-byte sectors it would not be
        // one array, so lay it out again from LBA 2 and LBA sectors - 33.
        for (lba, at) in [(2usize, 1024usize), (sectors - 33, (sectors - 33) * 512)] {
            disk[lba * 4096..lba * 4096 + 128 * 128].copy_from_slice(&small[at..at + 128 * 128]);
        }
        disk[..2 * 4096].fill(0);
        let found = find(&MemImage(disk));
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].offset, 40 * 4096);
    }

    #[test]
    fn mbr_entries_and_a_gpt_that_holds_up_are_both_used() {
        let mut disk = gpt_disk(false);
        // An MBR with a real entry and no protective one, as after a disk converted back to MBR
        // whose GPT copies were left behind.
        disk[446..510].fill(0);
        mbr_entry(&mut disk[..512], 0, 0x07, 60, 8);
        disk[60 * 512..61 * 512].copy_from_slice(&boot_sector(NTFS_OEM_ID));
        let found = find(&MemImage(disk));
        let offsets: Vec<_> = found.candidates.iter().map(|c| c.offset / 512).collect();
        assert_eq!(offsets, [40, 60]);
        assert!(has_note(
            &found,
            &PartitionTableProblem::GptWithoutProtectiveMbr
        ));
    }

    #[test]
    fn an_image_without_volume_or_partition_table_has_no_candidates() {
        let found = find(&MemImage(vec![0xa5; 4096]));
        assert!(found.candidates.is_empty());
        assert_eq!(found.notes.len(), 1);
        assert!(find(&MemImage(vec![0; 100])).candidates.is_empty());
    }
}
