//! `Image::open` tells disk image formats apart by their content, and uses the extension only
//! when no signature matches.

#[path = "../../../testdata/vm/fixtures.rs"]
mod fixtures;

use std::path::{Path, PathBuf};

use disk_image::{Image, ReadAt};
use fixtures::{fixture_bytes, write};

/// Unpacks fixture `name` into `dir` as `as_name`.
fn unpack(dir: &Path, name: &str, as_name: &str) -> PathBuf {
    write(dir, as_name, &fixture_bytes(name))
}

#[test]
fn misnamed_images_are_opened_by_their_content() {
    let dir = tempfile::tempdir().unwrap();
    let raw = fixture_bytes("disk.raw");
    for (fixture, expected) in [
        ("disk-monolithic-sparse.vmdk", "Vmdk"),
        ("disk-dynamic.vhdx", "Vhdx"),
        ("disk-dynamic.vhd", "Vhd("),
        ("disk-fixed.vhd", "Vhd("),
        ("disk-monolithic-flat.vmdk", "Vmdk"),
        ("disk.raw", "Raw"),
    ] {
        if fixture == "disk-monolithic-flat.vmdk" {
            unpack(
                dir.path(),
                "disk-monolithic-flat-flat.vmdk",
                "disk-monolithic-flat-flat.vmdk",
            );
        }
        let path = unpack(dir.path(), fixture, &format!("{fixture}.bin"));
        let image = Image::open(&path).unwrap();
        assert!(
            format!("{image:?}").starts_with(expected),
            "{fixture}: {image:?}"
        );
        let mut buf = vec![0u8; raw.len()];
        image.read_exact_at(0, &mut buf).unwrap();
        assert!(buf == raw, "{fixture}");
    }
}

#[test]
fn flat_vmdk_without_its_descriptor_is_read_as_raw() {
    let dir = tempfile::tempdir().unwrap();
    let path = unpack(
        dir.path(),
        "disk-monolithic-flat-flat.vmdk",
        "disk-monolithic-flat-flat.vmdk",
    );
    let image = Image::open(&path).unwrap();
    assert!(matches!(image, Image::Raw(_)), "{image:?}");
    let raw = fixture_bytes("disk.raw");
    let mut buf = vec![0u8; raw.len()];
    image.read_exact_at(0, &mut buf).unwrap();
    assert!(buf == raw);
}

#[test]
fn vmdk_descriptor_without_its_header_line_is_a_vmdk() {
    let dir = tempfile::tempdir().unwrap();
    unpack(
        dir.path(),
        "disk-monolithic-flat-flat.vmdk",
        "disk-monolithic-flat-flat.vmdk",
    );
    let path = dir.path().join("hand-written.vmdk");
    std::fs::write(
        &path,
        "RW 12291 FLAT \"disk-monolithic-flat-flat.vmdk\" 0\n",
    )
    .unwrap();
    let image = Image::open(&path).unwrap();
    assert!(matches!(image, Image::Vmdk(_)), "{image:?}");
}

#[test]
fn signature_wins_over_the_extension() {
    let dir = tempfile::tempdir().unwrap();
    // A VHDX named .vhd, and a sparse VMDK named .vhdx.
    let path = unpack(dir.path(), "disk-dynamic.vhdx", "disk.vhd");
    assert!(matches!(Image::open(&path).unwrap(), Image::Vhdx(_)));
    let path = unpack(dir.path(), "disk-monolithic-sparse.vmdk", "disk.vhdx");
    assert!(matches!(Image::open(&path).unwrap(), Image::Vmdk(_)));
}

#[test]
fn extension_without_its_signature_gives_that_format_error() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["disk.vhdx", "disk.vhd", "disk.E01", "disk.aff"] {
        let path = write(dir.path(), name, &vec![0u8; 2 * 1024 * 1024]);
        let err = Image::open(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}: {err}");
    }
    // Without a known extension, the same bytes are a raw image.
    let path = write(dir.path(), "disk.img", &vec![0u8; 2 * 1024 * 1024]);
    assert!(matches!(Image::open(&path).unwrap(), Image::Raw(_)));
}

#[test]
fn damaged_vmdk_descriptor_is_an_error_not_a_raw_image() {
    let dir = tempfile::tempdir().unwrap();
    let path = write(
        dir.path(),
        "disk.vmdk",
        b"# Disk DescriptorFile\nRW 10 FLAT \"missing-flat.vmdk\" 0\n",
    );
    let err = Image::open(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
}

#[test]
fn sesparse_and_change_tracking_vmdk_files_are_unsupported_not_raw() {
    let dir = tempfile::tempdir().unwrap();
    // An ESXi SESPARSE extent starts with the little-endian u64 0xcafebabe, under any name.
    let mut sesparse = vec![0u8; 64 * 1024];
    sesparse[..8].copy_from_slice(&0xcafe_babe_u64.to_le_bytes());
    for name in ["disk-sesparse.vmdk", "disk.img"] {
        let path = write(dir.path(), name, &sesparse);
        let err = Image::open(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{name}: {err}");
    }
    // A change-tracking file is told by its name.
    let path = write(dir.path(), "disk-ctk.vmdk", &[0x5au8; 4096]);
    let err = Image::open(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
}
