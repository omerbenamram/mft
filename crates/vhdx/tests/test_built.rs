//! VHDX and VHD files built in the test by the specifications: differencing disks, logs that need
//! replay, and damaged or crafted structures. Each is read exactly or refused with an error,
//! never with a panic, a hang or an unbounded allocation.

mod common;

use common::build::{self, Block, LogOp, MIB, VhdxSpec};
use common::{assert_reads_as, write};
use vhdx::{Error, VhdImage, VhdxImage};

/// Names a damage done to a good file.
type Damage = Box<dyn Fn(&mut Vec<u8>)>;

const SIZE: u64 = 4 * MIB as u64 + 3 * 512;

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i / 512) as u8 ^ seed ^ (i as u8).wrapping_mul(7))
        .collect()
}

fn spec(blocks: Vec<Block>) -> VhdxSpec {
    VhdxSpec {
        size: SIZE,
        block_size: MIB,
        sector: 512,
        data_write_guid: [0xA1; 16],
        parent_locator: Vec::new(),
        blocks,
    }
}

fn open_vhdx(bytes: &[u8]) -> (tempfile::TempDir, vhdx::Result<VhdxImage>) {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "disk.vhdx", bytes);
    let image = VhdxImage::open(path);
    (dir, image)
}

/// Blocks 0 and 2 hold data, 1 is not present, 3 is a zero block, 4 (partial) holds data.
fn base_blocks() -> (Vec<Block>, Vec<u8>) {
    let mut expected = vec![0u8; SIZE as usize];
    let blocks = vec![
        Block::Full(pattern(1, MIB)),
        Block::State(0),
        Block::Full(pattern(3, MIB)),
        Block::State(2),
        Block::Full(pattern(5, 1536)),
    ];
    expected[..MIB].copy_from_slice(&pattern(1, MIB));
    expected[2 * MIB..3 * MIB].copy_from_slice(&pattern(3, MIB));
    expected[4 * MIB..].copy_from_slice(&pattern(5, 1536));
    (blocks, expected)
}

#[test]
fn built_dynamic_vhdx_reads_back() {
    let (blocks, expected) = base_blocks();
    let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn every_state_without_data_reads_as_zeros() {
    for state in [0, 1, 2, 3] {
        let mut blocks = base_blocks().0;
        blocks[0] = Block::State(state);
        let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
        let mut buf = [0xffu8; 4096];
        image.unwrap().read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 4096], "state {state}");
    }
}

#[test]
fn reserved_and_partial_states_are_corrupt_in_a_disk_without_parent() {
    for state in [4, 5, 7] {
        let mut blocks = base_blocks().0;
        blocks[1] = Block::State(state);
        let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
        let image = image.unwrap();
        let mut buf = [0u8; 512];
        image.read_at(0, &mut buf).unwrap();
        let err = image.read_at(MIB as u64, &mut buf).unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)), "state {state}: {err}");
    }
}

#[test]
fn bat_entry_past_the_end_is_corrupt() {
    let mut blocks = base_blocks().0;
    blocks[1] = Block::State((1 << 40) << 20 | 6);
    let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
    let mut buf = [0u8; 512];
    assert!(matches!(
        image.unwrap().read_at(MIB as u64, &mut buf),
        Err(Error::Corrupt(_))
    ));
    // A fully present block at offset 0 (the file header) is corrupt too.
    let mut blocks = base_blocks().0;
    blocks[1] = Block::State(6);
    let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
    assert!(matches!(
        image.unwrap().read_at(MIB as u64, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn bat_entries_whose_offsets_wrap_past_2_pow_64_are_corrupt() {
    // The largest FileOffsetMB: the block starts 1 MiB before 2^64.
    let at_the_top = (u64::MAX >> 20) << 20;
    let mut blocks = base_blocks().0;
    blocks[1] = Block::State(at_the_top | 6);
    let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
    let image = image.unwrap();
    let mut buf = vec![0u8; MIB];
    let err = image.read_at(MIB as u64, &mut buf).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
    // Reads that run on from a good block into it.
    let err = image.read_at(0, &mut vec![0u8; 2 * MIB]).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");

    // A sector bitmap block there.
    let (dir, _) = differencing_pair(&build::guid_string(&[0xA1; 16]));
    let path = dir.path().join("child.avhdx");
    let mut bytes = std::fs::read(&path).unwrap();
    let at = build::BAT_OFFSET + 8 * 4096;
    bytes[at..at + 8].copy_from_slice(&(at_the_top | 6).to_le_bytes());
    std::fs::write(&path, bytes).unwrap();
    let image = VhdxImage::open(&path).unwrap();
    let err = image.read_at(2 * MIB as u64, &mut [0u8; 512]).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
}

#[test]
fn adjacent_fully_present_blocks_read_as_one_run() {
    // Blocks 0 to 2 fully present and stored in order, then one stored elsewhere.
    let blocks = vec![
        Block::Full(pattern(1, MIB)),
        Block::Full(pattern(2, MIB)),
        Block::Full(pattern(3, MIB)),
        Block::State(0),
        Block::Full(pattern(5, 1536)),
    ];
    let mut expected = vec![0u8; SIZE as usize];
    for (i, seed) in [1u8, 2, 3].into_iter().enumerate() {
        expected[i * MIB..(i + 1) * MIB].copy_from_slice(&pattern(seed, MIB));
    }
    expected[4 * MIB..].copy_from_slice(&pattern(5, 1536));
    let (_dir, image) = open_vhdx(&build::vhdx(&spec(blocks)));
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn header_with_the_higher_sequence_number_wins_and_a_bad_one_is_skipped() {
    let (blocks, expected) = base_blocks();
    let mut bytes = build::vhdx(&spec(blocks));
    // Damage the current header (sequence 10): the other (sequence 9) is used.
    bytes[build::HEADER_1 + 100] ^= 1;
    let (_dir, image) = open_vhdx(&bytes);
    assert_reads_as(&image.unwrap(), &expected);
    // Damage both: corrupt.
    bytes[2 * build::HEADER_1 + 100] ^= 1;
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))));
}

#[test]
fn damaged_structures_are_corrupt() {
    let good = build::vhdx(&spec(base_blocks().0));
    let cases: Vec<(&str, Damage)> = vec![
        ("truncated", Box::new(|b| b.truncate(512 * 1024))),
        (
            "both region tables",
            Box::new(|b| {
                b[192 * 1024 + 40] ^= 1;
                b[256 * 1024 + 40] ^= 1;
            }),
        ),
        (
            "metadata signature",
            Box::new(|b| b[build::METADATA_OFFSET] = b'x'),
        ),
        (
            "zero block size",
            Box::new(|b| {
                let at = build::METADATA_OFFSET + 64 * 1024;
                b[at..at + 4].fill(0);
            }),
        ),
        (
            "odd logical sector size",
            Box::new(|b| {
                // Items are 8 + 8 + 16 bytes before the logical sector size.
                let at = build::METADATA_OFFSET + 64 * 1024 + 32;
                b[at..at + 4].copy_from_slice(&520u32.to_le_bytes());
            }),
        ),
        (
            "huge virtual disk size",
            Box::new(|b| {
                let at = build::METADATA_OFFSET + 64 * 1024 + 8;
                b[at..at + 8].copy_from_slice(&(u64::MAX - 511).to_le_bytes());
            }),
        ),
        (
            "metadata item outside its region",
            Box::new(|b| {
                let at = build::METADATA_OFFSET + 32 + 16;
                b[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            }),
        ),
    ];
    for (what, damage) in cases {
        let mut bytes = good.clone();
        damage(&mut bytes);
        let (_dir, image) = open_vhdx(&bytes);
        assert!(matches!(image, Err(Error::Corrupt(_))), "{what}: {image:?}");
    }
    // Without its signature, the file is not recognised as a VHDX at all.
    let mut bytes = good.clone();
    bytes[0] = b'x';
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Unrecognized(_))), "{image:?}");
}

#[test]
fn virtual_disk_larger_than_its_bat_is_corrupt() {
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let at = build::METADATA_OFFSET + 64 * 1024 + 8;
    bytes[at..at + 8].copy_from_slice(&(60u64 << 40).to_le_bytes());
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn unknown_required_metadata_item_is_unsupported() {
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    // Turn the virtual disk ID item (entry 2) into an unknown GUID; it is marked required.
    let at = build::METADATA_OFFSET + 32 + 2 * 32;
    bytes[at] ^= 0xff;
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Unsupported(_))), "{image:?}");
}

#[test]
fn metadata_item_listed_twice_is_corrupt() {
    // A copy of the virtual disk size entry (entry 1) as a sixth entry: 2,047 such entries of
    // 1 MiB each were all read into memory.
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let table = build::METADATA_OFFSET;
    let count = u16::from_le_bytes([bytes[table + 10], bytes[table + 11]]) as usize;
    let entry = bytes[table + 64..table + 96].to_vec();
    let at = table + 32 + 32 * count;
    bytes[at..at + 32].copy_from_slice(&entry);
    bytes[table + 10..table + 12].copy_from_slice(&(count as u16 + 1).to_le_bytes());
    let (_dir, image) = open_vhdx(&bytes);
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Corrupt(why) if why.contains("more than once")),
        "{err}"
    );
}

#[test]
fn user_metadata_item_with_a_system_item_id_is_not_read_as_it() {
    // The virtual disk size entry (entry 1) marked as a user item: the disk has no size item.
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let flags = build::METADATA_OFFSET + 64 + 24;
    bytes[flags] = 1;
    let (_dir, image) = open_vhdx(&bytes);
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Corrupt(why) if why.contains("no virtual disk size")),
        "{err}"
    );
}

// ---- Log replay ----

const LOG_GUID: [u8; 16] = [0x42; 16];

/// A dynamic VHDX whose log holds one entry that has not been applied: it makes payload block 1
/// fully present at a new offset (whose data is already in the file, as payload is never
/// logged), and zeroes a range past the end of the file, which is dropped.
fn dirty_vhdx() -> (Vec<u8>, Vec<u8>) {
    let (blocks, mut expected) = base_blocks();
    let mut bytes = build::vhdx(&spec(blocks));
    let new_block = bytes.len();
    bytes.extend_from_slice(&pattern(9, MIB));
    expected[MIB..2 * MIB].copy_from_slice(&pattern(9, MIB));

    let mut bat_sector = bytes[build::BAT_OFFSET..build::BAT_OFFSET + 4096].to_vec();
    bat_sector[8..16].copy_from_slice(&((((new_block / MIB) as u64) << 20) | 6).to_le_bytes());
    let file_len = bytes.len() as u64;
    let entry = build::log_entry(
        7,
        0,
        LOG_GUID,
        file_len,
        file_len + MIB as u64,
        &[
            LogOp::Data {
                offset: build::BAT_OFFSET as u64,
                sector: bat_sector,
            },
            LogOp::Zero {
                offset: file_len,
                length: MIB as u64,
            },
        ],
    );
    bytes[build::LOG_OFFSET..build::LOG_OFFSET + entry.len()].copy_from_slice(&entry);
    build::set_log_guid(&mut bytes, LOG_GUID);
    (bytes, expected)
}

#[test]
fn dirty_log_is_replayed_in_memory() {
    let (bytes, expected) = dirty_vhdx();
    let (dir, image) = open_vhdx(&bytes);
    let image = image.unwrap();
    assert!(image.log_replayed());
    assert_reads_as(&image, &expected);
    // The file is not changed.
    assert_eq!(std::fs::read(dir.path().join("disk.vhdx")).unwrap(), bytes);
}

#[test]
fn log_with_a_newer_sequence_after_an_older_one_replays_the_newer() {
    let (mut bytes, mut expected) = dirty_vhdx();
    // A second, older sequence (number 3) later in the log, writing the BAT sector back: only
    // the newest sequence (number 7) is replayed.
    let old = build::log_entry(
        3,
        8192,
        LOG_GUID,
        bytes.len() as u64,
        bytes.len() as u64,
        &[LogOp::Data {
            offset: build::BAT_OFFSET as u64,
            sector: vec![0u8; 4096],
        }],
    );
    let at = build::LOG_OFFSET + 8192;
    bytes[at..at + old.len()].copy_from_slice(&old);
    let (_dir, image) = open_vhdx(&bytes);
    assert_reads_as(&image.unwrap(), &expected);

    // Make it the newest instead (number 8): its zeroed BAT sector wins, so every block reads as
    // not present.
    let newer = build::log_entry(
        8,
        8192,
        LOG_GUID,
        bytes.len() as u64,
        bytes.len() as u64,
        &[LogOp::Data {
            offset: build::BAT_OFFSET as u64,
            sector: vec![0u8; 4096],
        }],
    );
    bytes[at..at + newer.len()].copy_from_slice(&newer);
    expected.iter_mut().for_each(|b| *b = 0);
    let (_dir, image) = open_vhdx(&bytes);
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn log_entries_of_one_sequence_are_replayed_from_the_tail() {
    let (mut bytes, mut expected) = dirty_vhdx();
    let first_len = 2 * 4096;
    // A second entry right after the first, continuing its sequence (number 8, tail at 0): it
    // zeroes payload block 0 in place.
    let next = build::log_entry(
        8,
        0,
        LOG_GUID,
        bytes.len() as u64,
        bytes.len() as u64 + MIB as u64,
        &[LogOp::Zero {
            offset: build::PAYLOAD_OFFSET as u64,
            length: MIB as u64,
        }],
    );
    let at = build::LOG_OFFSET + first_len;
    bytes[at..at + next.len()].copy_from_slice(&next);
    expected[..MIB].fill(0);
    let (_dir, image) = open_vhdx(&bytes);
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn log_without_a_valid_entry_is_corrupt() {
    let (mut bytes, _) = dirty_vhdx();
    // Damage one byte of the entry's data sector: its checksum fails.
    bytes[build::LOG_OFFSET + 4096 + 100] ^= 1;
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");

    // A log GUID that no entry carries.
    let (mut bytes, _) = dirty_vhdx();
    build::set_log_guid(&mut bytes, [0x43; 16]);
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn log_entry_whose_tail_is_outside_its_sequence_is_not_replayed() {
    let (mut bytes, _) = dirty_vhdx();
    let len = bytes.len() as u64;
    let entry = build::log_entry(
        7,
        4096 * 100,
        LOG_GUID,
        len,
        len,
        &[LogOp::Zero {
            offset: 0,
            length: 4096,
        }],
    );
    bytes[build::LOG_OFFSET..build::LOG_OFFSET + entry.len()].copy_from_slice(&entry);
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn truncated_file_with_a_dirty_log_is_corrupt() {
    let (mut bytes, _) = dirty_vhdx();
    bytes.truncate(bytes.len() - MIB);
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn log_full_of_chained_entries_with_a_bad_tail_finishes() {
    // 128 two-sector entries filling the log, each continuing the last, all with a tail in the
    // middle of an entry: no sequence is valid, and the scan tries every start and stops.
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let len = bytes.len() as u64;
    for i in 0..128u64 {
        let op = LogOp::Data {
            offset: 0,
            sector: vec![0u8; 4096],
        };
        let entry = build::log_entry(i + 1, 4096, LOG_GUID, len, len, &[op]);
        let at = build::LOG_OFFSET + 8192 * i as usize;
        bytes[at..at + 8192].copy_from_slice(&entry);
    }
    build::set_log_guid(&mut bytes, LOG_GUID);
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn log_that_says_the_file_was_larger_does_not_extend_it() {
    // The log moves block 1 to just past the end of the file, and records a file size of 2^62:
    // the block was never saved, so reading it is an error, not zeros.
    let (blocks, _) = base_blocks();
    let mut bytes = build::vhdx(&spec(blocks));
    let len = bytes.len() as u64;
    let mut bat_sector = bytes[build::BAT_OFFSET..build::BAT_OFFSET + 4096].to_vec();
    bat_sector[8..16].copy_from_slice(&(((len / MIB as u64) << 20) | 6).to_le_bytes());
    let entry = build::log_entry(
        7,
        0,
        LOG_GUID,
        len,
        1 << 62,
        &[
            LogOp::Data {
                offset: build::BAT_OFFSET as u64,
                sector: bat_sector,
            },
            LogOp::Zero {
                offset: len,
                length: 1 << 61,
            },
        ],
    );
    bytes[build::LOG_OFFSET..build::LOG_OFFSET + entry.len()].copy_from_slice(&entry);
    build::set_log_guid(&mut bytes, LOG_GUID);
    let (_dir, image) = open_vhdx(&bytes);
    let image = image.unwrap();
    assert!(image.log_replayed());
    let mut buf = [0u8; 512];
    image.read_at(0, &mut buf).unwrap();
    let err = image.read_at(MIB as u64, &mut buf).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
}

#[test]
fn largest_log_of_chained_entries_with_a_bad_tail_is_scanned_quickly() {
    // A 32 MiB log (the most this reader replays) of 4096 two-sector entries, each continuing
    // the last, all with a tail that no sequence holds. Walking the chain again from each of its
    // entries copied 4 KiB per entry per walk: about 2^23 copies.
    const LOG_BYTES: usize = 32 * MIB;
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let log_offset = bytes.len();
    bytes.resize(log_offset + LOG_BYTES, 0);
    let len = bytes.len() as u64;
    for i in 0..(LOG_BYTES / 8192) as u64 {
        let op = LogOp::Data {
            offset: 0,
            sector: vec![0u8; 4096],
        };
        let entry = build::log_entry(i + 1, 4096, LOG_GUID, len, len, &[op]);
        let at = log_offset + 8192 * i as usize;
        bytes[at..at + 8192].copy_from_slice(&entry);
    }
    let h = build::HEADER_1;
    bytes[h + 68..h + 72].copy_from_slice(&(LOG_BYTES as u32).to_le_bytes());
    bytes[h + 72..h + 80].copy_from_slice(&(log_offset as u64).to_le_bytes());
    build::set_log_guid(&mut bytes, LOG_GUID);
    let started = std::time::Instant::now();
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

#[test]
fn largest_log_of_entry_headers_that_each_claim_the_whole_log_is_refused_quickly() {
    // A 32 MiB log with an entry header at each of its 8,192 sectors, each with a length of the
    // whole log and a wrong checksum. Checksumming each one in full is 256 GiB of work.
    const LOG_BYTES: usize = 32 * MIB;
    let mut bytes = build::vhdx(&spec(base_blocks().0));
    let log_offset = bytes.len();
    bytes.resize(log_offset + LOG_BYTES, 0);
    for i in 0..LOG_BYTES / 4096 {
        let at = log_offset + 4096 * i;
        let head = &mut bytes[at..at + 64];
        head[0..4].copy_from_slice(b"loge");
        head[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        head[8..12].copy_from_slice(&(LOG_BYTES as u32).to_le_bytes());
        head[16..24].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        head[32..48].copy_from_slice(&LOG_GUID);
    }
    let h = build::HEADER_1;
    bytes[h + 68..h + 72].copy_from_slice(&(LOG_BYTES as u32).to_le_bytes());
    bytes[h + 72..h + 80].copy_from_slice(&(log_offset as u64).to_le_bytes());
    build::set_log_guid(&mut bytes, LOG_GUID);
    let started = std::time::Instant::now();
    let (_dir, image) = open_vhdx(&bytes);
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Corrupt(why) if why.contains("times its")),
        "{err}"
    );
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn log_outside_the_file_is_corrupt() {
    let (mut bytes, _) = dirty_vhdx();
    let h = build::HEADER_1;
    bytes[h + 72..h + 80].copy_from_slice(&(1u64 << 50).to_le_bytes());
    build::seal(&mut bytes[h..h + 4096], 4);
    let (_dir, image) = open_vhdx(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

// ---- Differencing VHDX ----

fn differencing_pair(linkage: &str) -> (tempfile::TempDir, Vec<u8>) {
    let (blocks, parent_data) = base_blocks();
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("base")).unwrap();
    write(
        &dir.path().join("base"),
        "parent.vhdx",
        &build::vhdx(&spec(blocks)),
    );

    let child_blocks = vec![
        Block::Full(pattern(0x80, MIB)),
        Block::State(0),
        // Even sectors here, odd ones from the parent.
        Block::Partial(pattern(0x90, MIB), |s| s % 2 == 0),
        Block::State(2),
        Block::State(0),
    ];
    let mut expected = parent_data;
    expected[..MIB].copy_from_slice(&pattern(0x80, MIB));
    let child2 = pattern(0x90, MIB);
    for s in (0..MIB / 512).step_by(2) {
        let at = 2 * MIB + s * 512;
        expected[at..at + 512].copy_from_slice(&child2[s * 512..s * 512 + 512]);
    }
    expected[3 * MIB..4 * MIB].fill(0);

    let mut child = spec(child_blocks);
    child.data_write_guid = [0xC1; 16];
    child.parent_locator = vec![
        ("parent_linkage".into(), linkage.into()),
        ("relative_path".into(), r".\base\parent.vhdx".into()),
        (
            "absolute_win32_path".into(),
            r"\\?\D:\VMs\base\parent.vhdx".into(),
        ),
    ];
    write(dir.path(), "child.avhdx", &build::vhdx(&child));
    (dir, expected)
}

#[test]
fn differencing_vhdx_reads_through_its_parent() {
    let (dir, expected) = differencing_pair(&build::guid_string(&[0xA1; 16]));
    let image = VhdxImage::open(dir.path().join("child.avhdx")).unwrap();
    assert!(image.parent().is_some());
    assert_reads_as(&image, &expected);
}

#[test]
fn differencing_vhdx_finds_its_parent_by_file_name() {
    let (dir, expected) = differencing_pair(&build::guid_string(&[0xA1; 16]));
    std::fs::rename(
        dir.path().join("base/parent.vhdx"),
        dir.path().join("parent.vhdx"),
    )
    .unwrap();
    let image = VhdxImage::open(dir.path().join("child.avhdx")).unwrap();
    assert_reads_as(&image, &expected);
}

#[test]
fn differencing_vhdx_with_a_parent_of_another_identity_is_refused() {
    let (dir, _) = differencing_pair("{00000000-0000-0000-0000-000000000001}");
    let err = VhdxImage::open(dir.path().join("child.avhdx")).unwrap_err();
    let Error::MissingParent { reason, .. } = &err else {
        panic!("{err}");
    };
    assert!(reason.contains("DataWriteGuid"), "{reason}");
}

#[test]
fn differencing_vhdx_without_its_parent_is_refused() {
    let (dir, _) = differencing_pair(&build::guid_string(&[0xA1; 16]));
    std::fs::remove_file(dir.path().join("base/parent.vhdx")).unwrap();
    let err = VhdxImage::open(dir.path().join("child.avhdx")).unwrap_err();
    assert!(matches!(err, Error::MissingParent { .. }), "{err}");
}

#[test]
fn partially_present_block_without_its_sector_bitmap_is_corrupt() {
    let (dir, _) = differencing_pair(&build::guid_string(&[0xA1; 16]));
    let path = dir.path().join("child.avhdx");
    let mut bytes = std::fs::read(&path).unwrap();
    // The sector bitmap entry of chunk 0 is entry 4096 (chunk ratio 4096).
    let at = build::BAT_OFFSET + 8 * 4096;
    bytes[at..at + 8].fill(0);
    std::fs::write(&path, bytes).unwrap();
    let image = VhdxImage::open(&path).unwrap();
    let mut buf = [0u8; 512];
    assert!(matches!(
        image.read_at(2 * MIB as u64, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn differencing_vhdx_that_is_its_own_parent_stops_at_the_chain_limit() {
    let mut child = spec(vec![Block::State(0)]);
    child.parent_locator = vec![
        ("parent_linkage".into(), build::guid_string(&[0xA1; 16])),
        ("relative_path".into(), "loop.vhdx".into()),
    ];
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "loop.vhdx", &build::vhdx(&child));
    assert!(matches!(VhdxImage::open(path), Err(Error::Unsupported(_))));
}

// ---- VHD ----

const VHD_BLOCK: usize = 64 * 1024;
const VHD_SIZE: u64 = 4 * VHD_BLOCK as u64 + 1024;

fn vhd_parent() -> (Vec<u8>, Vec<u8>) {
    let blocks: Vec<build::VhdBlock> = vec![
        Some((pattern(1, VHD_BLOCK), |_| true)),
        None,
        // Sectors with a clear bit read as zeros even though the file holds data there.
        Some((pattern(3, VHD_BLOCK), |s| s < 10)),
        None,
        Some((pattern(5, 1024), |_| true)),
    ];
    let mut expected = vec![0u8; VHD_SIZE as usize];
    expected[..VHD_BLOCK].copy_from_slice(&pattern(1, VHD_BLOCK));
    expected[2 * VHD_BLOCK..2 * VHD_BLOCK + 5120].copy_from_slice(&pattern(3, VHD_BLOCK)[..5120]);
    expected[4 * VHD_BLOCK..].copy_from_slice(&pattern(5, 1024));
    (
        build::vhd_dynamic(VHD_SIZE, VHD_BLOCK, [0xAA; 16], None, &blocks),
        expected,
    )
}

fn open_vhd(bytes: &[u8]) -> (tempfile::TempDir, vhdx::Result<VhdImage>) {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "disk.vhd", bytes);
    let image = VhdImage::open(path);
    (dir, image)
}

#[test]
fn built_dynamic_vhd_honours_its_sector_bitmaps() {
    let (bytes, expected) = vhd_parent();
    let (_dir, image) = open_vhd(&bytes);
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn vhd_with_a_damaged_footer_uses_the_copy_at_the_start() {
    let (mut bytes, expected) = vhd_parent();
    let len = bytes.len();
    bytes[len - 512 + 30] ^= 1;
    let (_dir, image) = open_vhd(&bytes);
    assert_reads_as(&image.unwrap(), &expected);
}

#[test]
fn differencing_vhd_reads_through_its_parent() {
    let (parent, mut expected) = vhd_parent();
    let blocks: Vec<build::VhdBlock> = vec![
        // Odd sectors from the child, even ones from the parent.
        Some((pattern(0x70, VHD_BLOCK), |s| s % 2 == 1)),
        Some((pattern(0x71, VHD_BLOCK), |_| true)),
        None,
    ];
    for s in (1..VHD_BLOCK / 512).step_by(2) {
        expected[s * 512..s * 512 + 512]
            .copy_from_slice(&pattern(0x70, VHD_BLOCK)[s * 512..][..512]);
    }
    expected[VHD_BLOCK..2 * VHD_BLOCK].copy_from_slice(&pattern(0x71, VHD_BLOCK));

    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "parent.vhd", &parent);
    let child = build::vhd_dynamic(
        VHD_SIZE,
        VHD_BLOCK,
        [0xBB; 16],
        Some(([0xAA; 16], r".\parent.vhd")),
        &blocks,
    );
    let path = write(dir.path(), "child.avhd", &child);
    let image = VhdImage::open(&path).unwrap();
    assert!(image.parent().is_some());
    assert_reads_as(&image, &expected);

    // The wrong parent identity is refused.
    let child = build::vhd_dynamic(
        VHD_SIZE,
        VHD_BLOCK,
        [0xBB; 16],
        Some(([0xAB; 16], r".\parent.vhd")),
        &blocks,
    );
    let path = write(dir.path(), "child.avhd", &child);
    assert!(matches!(
        VhdImage::open(&path),
        Err(Error::MissingParent { .. })
    ));
}

#[test]
fn damaged_vhds_are_corrupt() {
    let (good, _) = vhd_parent();
    let mut bytes = good.clone();
    bytes[512 + 100] ^= 1;
    let (_dir, image) = open_vhd(&bytes);
    assert!(
        matches!(image, Err(Error::Corrupt(_))),
        "dynamic header checksum: {image:?}"
    );

    // Without a footer, the file is not recognised as a VHD at all.
    let cases: Vec<(&str, Damage)> = vec![
        (
            "no footer",
            Box::new(|b| {
                let len = b.len();
                b[len - 512] = b'x';
                b[0] = b'x';
            }),
        ),
        ("tiny", Box::new(|b| b.truncate(100))),
    ];
    for (what, damage) in cases {
        let mut bytes = good.clone();
        damage(&mut bytes);
        let (_dir, image) = open_vhd(&bytes);
        assert!(
            matches!(image, Err(Error::Unrecognized(_))),
            "{what}: {image:?}"
        );
    }
}

/// Rewrites the dynamic header field at `at` (big-endian u32) and fixes its checksum.
fn patch_vhd_header(bytes: &mut [u8], at: usize, value: u32) {
    let h = &mut bytes[512..1536];
    h[at..at + 4].copy_from_slice(&value.to_be_bytes());
    h[36..40].fill(0);
    let sum = !h.iter().fold(0u32, |a, &x| a.wrapping_add(u32::from(x)));
    h[36..40].copy_from_slice(&sum.to_be_bytes());
}

#[test]
fn crafted_vhd_tables_are_refused() {
    let (good, _) = vhd_parent();
    // Block size 0, not a power of two, and too large; a table with too few entries.
    for (at, value) in [(32, 0u32), (32, 3000), (32, 1 << 31), (28, 1)] {
        let mut bytes = good.clone();
        patch_vhd_header(&mut bytes, at, value);
        let (_dir, image) = open_vhd(&bytes);
        assert!(
            matches!(image, Err(Error::Corrupt(_) | Error::Unsupported(_))),
            "field {at} = {value}: {image:?}"
        );
    }
}

#[test]
fn vhd_block_past_the_end_is_corrupt() {
    let (mut bytes, _) = vhd_parent();
    // BAT entry 0 points far past the end of the file.
    bytes[1536..1540].copy_from_slice(&0x0fff_ffffu32.to_be_bytes());
    let (_dir, image) = open_vhd(&bytes);
    let mut buf = [0u8; 512];
    assert!(matches!(
        image.unwrap().read_at(0, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn fixed_vhd_larger_than_its_file_is_corrupt() {
    let mut bytes = vec![0u8; 4096];
    bytes.extend_from_slice(&build::vhd_footer(1 << 40, 2, u64::MAX, [1; 16]));
    let (_dir, image) = open_vhd(&bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}
