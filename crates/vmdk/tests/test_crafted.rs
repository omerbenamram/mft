//! Damaged, crafted and hand-built VMDKs: each is read exactly or refused with an error, never
//! with a panic, a hang or an unbounded allocation.

#[path = "../../../testdata/vm/fixtures.rs"]
mod common;

use std::io::Write;

use common::{assert_reads_as, fixture_bytes, raw_disk, write};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use forensic_image::ReadAt;
use vmdk::{Error, VmdkImage};

const SECTOR: usize = 512;

type ErrorCheck = fn(&Error) -> bool;

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn open_bytes(name: &str, bytes: &[u8]) -> (tempfile::TempDir, vmdk::Result<VmdkImage>) {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), name, bytes);
    let image = VmdkImage::open(path);
    (dir, image)
}

/// Opens a mutated copy of the qemu `monolithicSparse` fixture.
fn mutated_sparse(
    mutate: impl FnOnce(&mut Vec<u8>),
) -> (tempfile::TempDir, vmdk::Result<VmdkImage>) {
    let mut bytes = fixture_bytes("disk-monolithic-sparse.vmdk");
    mutate(&mut bytes);
    open_bytes("disk.vmdk", &bytes)
}

fn read_all(image: &VmdkImage) -> vmdk::Result<Vec<u8>> {
    let mut buf = vec![0u8; image.len() as usize];
    image.read_at(0, &mut buf)?;
    Ok(buf)
}

#[test]
fn truncated_sparse_file_reads_to_an_error() {
    for keep in [0usize, 3, 100, 600, 64 * 1024, 200 * 1024] {
        let (_dir, image) = mutated_sparse(|b| b.truncate(keep));
        match image {
            Err(Error::Corrupt(_)) => {}
            // Without its signature, the file is neither a sparse extent nor a descriptor.
            Err(Error::Unrecognized(_)) if keep < 4 => {}
            Ok(image) => {
                let err = read_all(&image).unwrap_err();
                assert!(matches!(err, Error::Corrupt(_)), "keep {keep}: {err}");
            }
            Err(e) => panic!("keep {keep}: {e}"),
        }
    }
}

#[test]
fn grain_table_entry_past_the_end_is_corrupt() {
    let (_dir, image) = mutated_sparse(|b| {
        let gd = le32(b, 56) as usize * SECTOR;
        let gt = le32(b, gd) as usize * SECTOR;
        b[gt..gt + 4].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
    });
    let image = image.unwrap();
    let mut buf = [0u8; 16];
    let err = image.read_at(0, &mut buf).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
    // The rest of the disk still reads.
    image.read_at(4 * 1024 * 1024, &mut buf).unwrap();
}

#[test]
fn grain_table_past_the_end_falls_back_to_the_redundant_copy() {
    let (_dir, image) = mutated_sparse(|b| {
        let gd = le32(b, 56) as usize * SECTOR;
        b[gd..gd + 4].copy_from_slice(&0x7fff_fff0u32.to_le_bytes());
    });
    assert_reads_as(&image.unwrap(), &raw_disk());
}

#[test]
fn grain_directory_past_the_end_falls_back_to_the_redundant_copy() {
    let (_dir, image) = mutated_sparse(|b| {
        b[56..64].copy_from_slice(&(1u64 << 40).to_le_bytes());
    });
    assert_reads_as(&image.unwrap(), &raw_disk());
}

#[test]
fn both_grain_directories_past_the_end_are_corrupt() {
    let (_dir, image) = mutated_sparse(|b| {
        b[48..56].copy_from_slice(&(1u64 << 40).to_le_bytes());
        b[56..64].copy_from_slice(&(1u64 << 40).to_le_bytes());
    });
    assert!(matches!(image, Err(Error::Corrupt(_))));
}

#[test]
fn huge_capacity_is_refused_before_allocating() {
    let (_dir, image) = mutated_sparse(|b| {
        b[12..20].copy_from_slice(&(1u64 << 62).to_le_bytes());
    });
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
    let (_dir, image) = mutated_sparse(|b| {
        b[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
    });
    assert!(matches!(image, Err(Error::Corrupt(_))), "{image:?}");
}

#[test]
fn bad_grain_sizes_are_refused() {
    for (grain, unsupported) in [
        (0u64, false),
        (3, false),
        (1 << 20, true),
        (u64::MAX, false),
    ] {
        let (_dir, image) = mutated_sparse(|b| b[20..28].copy_from_slice(&grain.to_le_bytes()));
        match image {
            Err(Error::Unsupported(_)) if unsupported => {}
            Err(Error::Corrupt(_)) if !unsupported => {}
            other => panic!("grain {grain}: {other:?}"),
        }
    }
}

#[test]
fn bad_grain_table_sizes_are_refused() {
    let (_dir, image) = mutated_sparse(|b| b[44..48].copy_from_slice(&0u32.to_le_bytes()));
    assert!(matches!(image, Err(Error::Corrupt(_))));
    let (_dir, image) = mutated_sparse(|b| b[44..48].copy_from_slice(&u32::MAX.to_le_bytes()));
    assert!(matches!(image, Err(Error::Unsupported(_))));
}

#[test]
fn text_mode_transfer_is_detected() {
    let (_dir, image) = mutated_sparse(|b| b[75] = b'\n');
    let err = image.unwrap_err();
    assert!(err.to_string().contains("text-mode"), "{err}");
}

#[test]
fn unknown_version_is_unsupported() {
    let (_dir, image) = mutated_sparse(|b| b[4..8].copy_from_slice(&9u32.to_le_bytes()));
    assert!(matches!(image, Err(Error::Unsupported(_))));
}

#[test]
fn huge_embedded_descriptor_is_refused() {
    let (_dir, image) = mutated_sparse(|b| b[36..44].copy_from_slice(&u64::MAX.to_le_bytes()));
    assert!(matches!(image, Err(Error::Corrupt(_))));
}

#[test]
fn absurd_descriptor_extents_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, ErrorCheck); 5] = [
        ("RW 18446744073709551615 ZERO\n", |e| {
            matches!(e, Error::Corrupt(_))
        }),
        (
            "RW 9223372036854775807 ZERO\nRW 9223372036854775807 ZERO\n",
            |e| matches!(e, Error::Corrupt(_)),
        ),
        (
            "RW 10 FLAT \"missing.vmdk\" 0\n",
            |e| matches!(e, Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound),
        ),
        ("RW 10 SESPARSE \"x-sesparse.vmdk\"\n", |e| {
            matches!(e, Error::Unsupported(_))
        }),
        ("RW 10 VMFSSPARSE \"x-delta.vmdk\"\n", |e| {
            matches!(e, Error::Unsupported(_))
        }),
    ];
    for (text, expected) in cases {
        let path = write(dir.path(), "d.vmdk", text.as_bytes());
        let err = VmdkImage::open(&path).unwrap_err();
        assert!(expected(&err), "{text}: {err}");
    }
}

#[test]
fn huge_zero_extent_opens_without_allocating() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(dir.path(), "d.vmdk", b"RW 36028797018963967 ZERO\n");
    let image = VmdkImage::open(&path).unwrap();
    let mut buf = [1u8; 4096];
    image.read_at(image.len() - 4096, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 4096]);
}

#[test]
fn flat_extent_shorter_than_its_descriptor_says_is_corrupt_where_read() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "d-flat.vmdk", &[7u8; 1024]);
    let path = write(dir.path(), "d.vmdk", b"RW 4 FLAT \"d-flat.vmdk\" 0\n");
    let image = VmdkImage::open(&path).unwrap();
    let mut buf = [0u8; 1024];
    image.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [7u8; 1024]);
    assert!(matches!(
        image.read_at(1024, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn several_extents_with_offsets_and_zeros_read_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..8 * SECTOR).map(|i| (i / SECTOR) as u8 + 1).collect();
    write(dir.path(), "data.bin", &data);
    let text = "# Disk DescriptorFile\nCID=00000001\nparentCID=ffffffff\ncreateType=\"custom\"\n\
                RW 2 FLAT \"data.bin\" 6\nRW 3 ZERO\nRDONLY 4 FLAT \"data.bin\" 1\n";
    let path = write(dir.path(), "d.vmdk", text.as_bytes());
    let image = VmdkImage::open(&path).unwrap();

    let mut expected = Vec::new();
    expected.extend_from_slice(&data[6 * SECTOR..8 * SECTOR]);
    expected.extend_from_slice(&[0u8; 3 * SECTOR]);
    expected.extend_from_slice(&data[SECTOR..5 * SECTOR]);
    let mut got = vec![0u8; expected.len()];
    image.read_at(0, &mut got).unwrap();
    assert_eq!(got, expected);
    let mut piece = vec![0u8; 3 * SECTOR];
    image.read_at(SECTOR as u64 + 100, &mut piece).unwrap();
    assert_eq!(piece, expected[SECTOR + 100..4 * SECTOR + 100]);
}

#[test]
fn noaccess_extent_is_refused_when_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        dir.path(),
        "d.vmdk",
        b"RW 1 ZERO\nNOACCESS 1 FLAT \"secret.bin\" 0\n",
    );
    let image = VmdkImage::open(&path).unwrap();
    let mut buf = [0u8; 512];
    image.read_at(0, &mut buf).unwrap();
    assert!(matches!(
        image.read_at(512, &mut buf),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn noaccess_extent_of_no_sectors_does_not_stop_a_read_across_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        dir.path(),
        "d.vmdk",
        b"RW 1 ZERO\nNOACCESS 0 FLAT \"secret.bin\" 0\nRW 1 ZERO\n",
    );
    let image = VmdkImage::open(&path).unwrap();
    let mut buf = [0xffu8; 1024];
    image.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 1024]);
    let mut buf = [0xffu8; 512];
    image.read_at(512, &mut buf).unwrap();
}

#[test]
fn sesparse_and_change_tracking_files_are_unsupported() {
    let mut bytes = vec![0u8; 4096];
    bytes[..8].copy_from_slice(&0xcafe_babe_u64.to_le_bytes());
    let (_dir, image) = open_bytes("x-sesparse.vmdk", &bytes);
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("SESPARSE")),
        "{err}"
    );
    let (_dir, image) = open_bytes("x-ctk.vmdk", &[0x5au8; 4096]);
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("change-tracking")),
        "{err}"
    );
    // A file that is not a change-tracking file is still unrecognized.
    let (_dir, image) = open_bytes("x-other.vmdk", &[0x5au8; 4096]);
    assert!(matches!(image, Err(Error::Unrecognized(_))), "{image:?}");
}

#[test]
fn cowd_extent_is_unsupported() {
    let mut bytes = vec![0u8; 2048];
    bytes[..4].copy_from_slice(b"COWD");
    let (_dir, image) = open_bytes("x-delta.vmdk", &bytes);
    assert!(matches!(image, Err(Error::Unsupported(_))));
}

#[test]
fn snapshot_that_is_its_own_parent_stops_at_the_chain_limit() {
    let dir = tempfile::tempdir().unwrap();
    let text = "CID=00000005\nparentCID=00000005\nparentFileNameHint=\"loop.vmdk\"\nRW 1 ZERO\n";
    let path = write(dir.path(), "loop.vmdk", text.as_bytes());
    assert!(matches!(VmdkImage::open(&path), Err(Error::Unsupported(_))));
}

#[test]
fn large_file_without_signature_is_not_a_descriptor() {
    let (_dir, image) = open_bytes("big.vmdk", &vec![b'x'; 5 * 1024 * 1024]);
    assert!(matches!(image, Err(Error::Unrecognized(_))));
    let (_dir, image) = open_bytes("small.vmdk", &[0xffu8; 4096]);
    assert!(matches!(image, Err(Error::Unrecognized(_))));
    // With its header line, a file that does not parse is a damaged descriptor.
    let (_dir, image) = open_bytes(
        "d.vmdk",
        b"# Disk DescriptorFile
RW x FLAT \"a\"\n",
    );
    assert!(matches!(image, Err(Error::Corrupt(_))));
}

// ---- A stream-optimized extent with its grain directory at the end, built by hand. ----

const GRAIN_SECTORS: u64 = 128;

fn sparse_header(capacity: u64, gd_offset: u64) -> [u8; SECTOR] {
    let mut h = [0u8; SECTOR];
    h[0..4].copy_from_slice(b"KDMV");
    h[4..8].copy_from_slice(&3u32.to_le_bytes());
    h[8..12].copy_from_slice(&(0x1u32 | 0x1_0000 | 0x2_0000).to_le_bytes());
    h[12..20].copy_from_slice(&capacity.to_le_bytes());
    h[20..28].copy_from_slice(&GRAIN_SECTORS.to_le_bytes());
    h[28..36].copy_from_slice(&1u64.to_le_bytes());
    h[36..44].copy_from_slice(&1u64.to_le_bytes());
    h[44..48].copy_from_slice(&512u32.to_le_bytes());
    h[56..64].copy_from_slice(&gd_offset.to_le_bytes());
    h[73..77].copy_from_slice(b"\n \r\n");
    h[77..79].copy_from_slice(&1u16.to_le_bytes());
    h
}

fn marker(value: u64, kind: u32) -> [u8; SECTOR] {
    let mut m = [0u8; SECTOR];
    m[0..8].copy_from_slice(&value.to_le_bytes());
    m[12..16].copy_from_slice(&kind.to_le_bytes());
    m
}

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().div_ceil(SECTOR) * SECTOR, 0);
}

/// Builds a stream-optimized VMDK of `data` (whole sectors) the way VMware's streaming writer
/// lays it out: header with `GD_AT_END`, descriptor, compressed grains, grain table marker and
/// table, grain directory marker and directory, footer marker and footer, end-of-stream marker.
fn stream_optimized(data: &[u8], lba_bias: u64) -> Vec<u8> {
    let capacity = (data.len() / SECTOR) as u64;
    let grain_bytes = GRAIN_SECTORS as usize * SECTOR;
    let grains = data.len().div_ceil(grain_bytes);
    assert!(grains <= 512, "one grain table");

    let mut out = sparse_header(capacity, u64::MAX).to_vec();
    let mut descriptor = format!(
        "# Disk DescriptorFile\nversion=1\nCID=11111111\nparentCID=ffffffff\n\
         createType=\"streamOptimized\"\nRW {capacity} SPARSE \"s.vmdk\"\n"
    )
    .into_bytes();
    descriptor.resize(SECTOR, 0);
    out.extend_from_slice(&descriptor);

    let mut table = vec![0u32; 512];
    for (g, chunk) in data.chunks(grain_bytes).enumerate() {
        if chunk.iter().all(|&b| b == 0) {
            continue;
        }
        table[g] = (out.len() / SECTOR) as u32;
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(chunk).unwrap();
        let compressed = z.finish().unwrap();
        out.extend_from_slice(&(g as u64 * GRAIN_SECTORS + lba_bias).to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        pad(&mut out);
    }
    out.extend_from_slice(&marker(4, 1));
    let gt_sector = (out.len() / SECTOR) as u32;
    for e in &table {
        out.extend_from_slice(&e.to_le_bytes());
    }
    out.extend_from_slice(&marker(1, 2));
    let gd_sector = (out.len() / SECTOR) as u64;
    out.extend_from_slice(&gt_sector.to_le_bytes());
    pad(&mut out);
    out.extend_from_slice(&marker(1, 3));
    out.extend_from_slice(&sparse_header(capacity, gd_sector));
    out.extend_from_slice(&[0u8; SECTOR]);
    out
}

fn stream_data() -> Vec<u8> {
    // Five grains and a half: a grain of zeros (never stored), and a partial last grain.
    let mut data = vec![0u8; 5 * 64 * 1024 + 32 * 1024];
    for (i, b) in data.iter_mut().enumerate() {
        if !(64 * 1024..128 * 1024).contains(&i) {
            *b = (i % 251) as u8;
        }
    }
    data
}

#[test]
fn stream_optimized_with_footer_reads_back() {
    let data = stream_data();
    let (_dir, image) = open_bytes("s.vmdk", &stream_optimized(&data, 0));
    let image = image.unwrap();
    assert_eq!(image.len(), data.len() as u64);
    let mut got = vec![0u8; data.len()];
    image.read_exact_at(0, &mut got).unwrap();
    assert!(got == data);
    let mut piece = vec![0u8; 70_000];
    image.read_exact_at(60_000, &mut piece).unwrap();
    assert!(piece == data[60_000..130_000]);
}

#[test]
fn compressed_grain_for_another_sector_is_corrupt() {
    let (_dir, image) = open_bytes("s.vmdk", &stream_optimized(&stream_data(), 8));
    let mut buf = [0u8; 16];
    assert!(matches!(
        image.unwrap().read_at(0, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn compressed_grain_that_does_not_inflate_is_corrupt() {
    let mut bytes = stream_optimized(&stream_data(), 0);
    // The first grain's zlib stream starts at sector 2, after the 12-byte grain marker.
    for b in &mut bytes[2 * SECTOR + 14..2 * SECTOR + 40] {
        *b ^= 0x5a;
    }
    let (_dir, image) = open_bytes("s.vmdk", &bytes);
    let mut buf = [0u8; 16];
    assert!(matches!(
        image.unwrap().read_at(0, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn compressed_grain_with_huge_size_is_corrupt() {
    let mut bytes = stream_optimized(&stream_data(), 0);
    bytes[2 * SECTOR + 8..2 * SECTOR + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    let (_dir, image) = open_bytes("s.vmdk", &bytes);
    let mut buf = [0u8; 16];
    assert!(matches!(
        image.unwrap().read_at(0, &mut buf),
        Err(Error::Corrupt(_))
    ));
}

#[test]
fn stream_optimized_without_footer_is_corrupt() {
    let mut bytes = stream_optimized(&stream_data(), 0);
    let len = bytes.len();
    bytes[len - 3 * SECTOR..len - 2 * SECTOR].fill(0);
    let (_dir, image) = open_bytes("s.vmdk", &bytes);
    assert!(matches!(image, Err(Error::Corrupt(_))));
    let (_dir, image) = open_bytes("s.vmdk", &bytes[..2 * SECTOR]);
    assert!(matches!(image, Err(Error::Corrupt(_))));
}

#[test]
fn esxi_vmfs_extent_reads_as_its_flat_file() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..4 * SECTOR).map(|i| (i % 253) as u8).collect();
    write(dir.path(), "vm-flat.vmdk", &data);
    let text = "# Disk DescriptorFile\nversion=1\nencoding=\"UTF-8\"\nCID=fffffffe\n\
                parentCID=ffffffff\ncreateType=\"vmfs\"\n\n# Extent description\n\
                RW 4 VMFS \"vm-flat.vmdk\"\n\n# The Disk Data Base\n#DDB\n\n\
                ddb.adapterType = \"lsilogic\"\nddb.thinProvisioned = \"1\"\n";
    let path = write(dir.path(), "vm.vmdk", text.as_bytes());
    let image = VmdkImage::open(&path).unwrap();
    assert_eq!(image.descriptor().create_type, "vmfs");
    let mut got = vec![0u8; data.len()];
    image.read_at(0, &mut got).unwrap();
    assert_eq!(got, data);
}

#[test]
fn flat_extent_offset_near_2_pow_64_is_corrupt_when_read() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "x.vmdk", &[0u8; 512]);
    let path = write(
        dir.path(),
        "d.vmdk",
        b"RW 4096 FLAT \"x.vmdk\" 36028797018963967\n",
    );
    let image = VmdkImage::open(&path).unwrap();
    let mut buf = [0u8; 1024];
    let err = image.read_at(1024, &mut buf).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
}

#[test]
fn zeroed_grain_flag_does_not_give_a_directory_entry_of_1_a_meaning() {
    let (_dir, image) = mutated_sparse(|b| {
        let flags = le32(b, 8) | 0x4;
        b[8..12].copy_from_slice(&flags.to_le_bytes());
        let gd = le32(b, 56) as usize * SECTOR;
        b[gd..gd + 4].copy_from_slice(&1u32.to_le_bytes());
    });
    let mut buf = [0u8; 512];
    let err = image.unwrap().read_at(0, &mut buf).unwrap_err();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
}

/// A snapshot of nothing but zero extents, whose parent has content ID `parent_cid`.
fn snapshot(cid: u32, parent_cid: u32, hint: &str) -> String {
    format!(
        "# Disk DescriptorFile\nCID={cid:08x}\nparentCID={parent_cid:08x}\n\
         parentFileNameHint=\"{hint}\"\nRW 8 ZERO\n"
    )
}

#[test]
fn files_that_name_each_other_as_parents_are_not_opened_one_inside_another() {
    // Each file names itself twice (through two paths) as its parent, with a CID that is not
    // its own. Opening every candidate with its own parents first took 2^31 opens.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let path = write(
        dir.path(),
        "d.vmdk",
        snapshot(1, 2, "sub/../d.vmdk").as_bytes(),
    );
    let started = std::time::Instant::now();
    let err = VmdkImage::open(&path).unwrap_err();
    assert!(matches!(err, Error::MissingParent { .. }), "{err}");
    assert!(
        err.to_string().contains("has CID 00000001, not 00000002"),
        "{err}"
    );
    assert!(started.elapsed().as_secs() < 5);
}

#[test]
fn parent_search_goes_on_past_a_candidate_that_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("vm")).unwrap();
    // The hinted path holds a file that is not a VMDK; the parent is beside the snapshot.
    write(&dir.path().join("vm"), "base.vmdk", &[0xffu8; 4096]);
    write(
        dir.path(),
        "base.vmdk",
        b"# Disk DescriptorFile\nCID=00000007\nparentCID=ffffffff\nRW 8 ZERO\n",
    );
    let path = write(
        dir.path(),
        "d.vmdk",
        snapshot(9, 7, "vm/base.vmdk").as_bytes(),
    );
    let image = VmdkImage::open(&path).unwrap();
    assert_eq!(image.parent().unwrap().descriptor().cid, Some(7));
}

#[test]
fn extent_names_outside_the_descriptor_directory_are_looked_for_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let case = dir.path().join("case");
    std::fs::create_dir(&case).unwrap();
    // A file that the names point at, which must not be read.
    write(dir.path(), "x-flat.vmdk", &[0xeeu8; 1024]);
    write(&case, "x-flat.vmdk", &[0x11u8; 1024]);
    let outside = dir.path().join("x-flat.vmdk");
    let mut names = vec![
        outside.to_str().unwrap(),
        "../x-flat.vmdk",
        r"C:\VMs\x-flat.vmdk",
    ];
    if cfg!(windows) {
        // On Windows, joining the part `D:` would replace the descriptor's directory.
        names.extend(["sub/D:/cases/x-flat.vmdk", r"sub\D:\cases\x-flat.vmdk"]);
    }
    for name in names {
        let text = format!("RW 2 FLAT \"{name}\" 0\n");
        let path = write(&case, "x.vmdk", text.as_bytes());
        let image = VmdkImage::open(&path).unwrap();
        let mut buf = [0u8; 1024];
        image.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0x11u8; 1024], "{name}");
    }
    // A relative name that stays inside the directory is followed.
    std::fs::create_dir(case.join("disks")).unwrap();
    write(&case.join("disks"), "y-flat.vmdk", &[0x22u8; 1024]);
    let path = write(&case, "y.vmdk", b"RW 2 FLAT \"disks/y-flat.vmdk\" 0\n");
    let mut buf = [0u8; 1024];
    VmdkImage::open(&path)
        .unwrap()
        .read_at(0, &mut buf)
        .unwrap();
    assert_eq!(buf, [0x22u8; 1024]);
}

#[cfg(not(windows))]
#[test]
fn extent_name_with_colons_is_a_file_name_outside_windows() {
    let dir = tempfile::tempdir().unwrap();
    let name = "backup-2024-01-01T12:30:00-flat.vmdk";
    write(dir.path(), name, &[0x33u8; 1024]);
    // The text after the last colon names another file, which must not be read.
    write(dir.path(), "00-flat.vmdk", &[0x44u8; 1024]);
    let text = format!("RW 2 FLAT \"{name}\" 0\n");
    let path = write(dir.path(), "x.vmdk", text.as_bytes());
    let mut buf = [0u8; 1024];
    VmdkImage::open(&path)
        .unwrap()
        .read_at(0, &mut buf)
        .unwrap();
    assert_eq!(buf, [0x33u8; 1024]);
}

#[test]
fn disk_opened_by_a_relative_path_reads_its_files_after_the_directory_changes() {
    // The child process runs only this test, so changing its current directory disturbs no
    // other test.
    if let Ok(case) = std::env::var("VMDK_TEST_RELATIVE_OPEN") {
        let case = std::path::Path::new(&case);
        std::env::set_current_dir(case).unwrap();
        let image = VmdkImage::open("x.vmdk").unwrap();
        // Another directory with a file of the same name, which must not be read.
        std::env::set_current_dir(case.join("elsewhere")).unwrap();
        let mut buf = [0u8; 1024];
        image.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0x11u8; 1024]);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "x-flat.vmdk", &[0x11u8; 1024]);
    write(dir.path(), "x.vmdk", b"RW 2 FLAT \"x-flat.vmdk\" 0\n");
    std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
    write(
        &dir.path().join("elsewhere"),
        "x-flat.vmdk",
        &[0xeeu8; 1024],
    );
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "disk_opened_by_a_relative_path_reads_its_files_after_the_directory_changes",
            "--test-threads=1",
        ])
        .env("VMDK_TEST_RELATIVE_OPEN", dir.path())
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn descriptor_named_like_a_change_tracking_file_opens() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "web-ctk-flat.vmdk", &[0x55u8; 1024]);
    let path = write(
        dir.path(),
        "web-ctk.vmdk",
        b"# Disk DescriptorFile\nRW 2 FLAT \"web-ctk-flat.vmdk\" 0\n",
    );
    let mut buf = [0u8; 1024];
    VmdkImage::open(&path)
        .unwrap()
        .read_at(0, &mut buf)
        .unwrap();
    assert_eq!(buf, [0x55u8; 1024]);
}

#[test]
fn grain_directory_larger_than_any_real_disk_needs_is_unsupported() {
    // A grain of 1 sector and tables of 1 entry: a 4-byte directory entry for every 512 bytes.
    // 2^26 sectors (32 GiB) need 2^26 entries.
    let (_dir, image) = mutated_sparse(|b| {
        b[12..20].copy_from_slice(&(1u64 << 26).to_le_bytes());
        b[20..28].copy_from_slice(&1u64.to_le_bytes());
        b[44..48].copy_from_slice(&1u32.to_le_bytes());
    });
    let err = image.unwrap_err();
    assert!(
        matches!(&err, Error::Unsupported(m) if m.contains("grain directory of")),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn extent_that_is_not_a_regular_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("x-flat.vmdk");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let path = write(dir.path(), "x.vmdk", b"RW 2 FLAT \"x-flat.vmdk\" 0\n");
    let err = VmdkImage::open(&path).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    // A directory is not one either.
    let path = write(dir.path(), "y.vmdk", b"RW 2 FLAT \".\" 0\n");
    assert!(VmdkImage::open(&path).is_err());
}

#[cfg(unix)]
#[test]
fn parent_search_stops_after_a_bounded_number_of_files() {
    // Every snapshot of a 30-deep chain is found at two paths (`x/x` links back to `x`), and the
    // base disk is missing. Each copy has the right CID, so each is opened with its own parents:
    // without a limit on the files opened, that is 2^30 opens.
    let dir = tempfile::tempdir().unwrap();
    let x = dir.path().join("x");
    std::fs::create_dir(&x).unwrap();
    std::os::unix::fs::symlink(".", x.join("x")).unwrap();
    for level in 0..30u32 {
        let text = snapshot(level + 1, level + 2, &format!("x/l{}.vmdk", level + 1));
        write(&x, &format!("l{level}.vmdk"), text.as_bytes());
    }
    let started = std::time::Instant::now();
    let err = VmdkImage::open(x.join("l0.vmdk")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
    assert!(err.to_string().contains("files opened"), "{err}");
    assert!(started.elapsed().as_secs() < 5);
}
