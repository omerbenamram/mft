//! `Image::open` opens virtual machine disks (VMDK, VHDX, VHD) by extension and by content, and
//! the NTFS reader reads a volume through them.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use assert_cmd::Command;
use flate2::read::GzDecoder;
use ntfs::image::{Image, ReadAt};
use ntfs::ntfs::{FileSystem, Volume};

fn vm_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/vm")
        .join(format!("{name}.gz"));
    let mut out = Vec::new();
    GzDecoder::new(File::open(&path).unwrap())
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn unpack(dir: &Path, name: &str, as_name: &str) -> PathBuf {
    let path = dir.join(as_name);
    std::fs::write(&path, vm_fixture(name)).unwrap();
    path
}

fn root_names(image: Image) -> HashSet<String> {
    let volume = Volume::open(Arc::new(image), 0).unwrap();
    let fs = FileSystem::new(volume);
    fs.read_dir(5)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

#[test]
fn ntfs_volume_reads_through_vmdk_and_vhdx() {
    let dir = tempfile::tempdir().unwrap();
    for (fixture, expected) in [("ntfs.vmdk", "Vmdk"), ("ntfs.vhdx", "Vhdx")] {
        let path = unpack(dir.path(), fixture, fixture);
        let image = Image::open(&path).unwrap();
        assert!(format!("{image:?}").starts_with(expected), "{fixture}");
        assert_eq!(image.len(), 4 * 1024 * 1024);
        let names = root_names(image);
        for name in ["$MFT", "$LogFile", "$Volume", "$Boot"] {
            assert!(
                names.contains(name),
                "{fixture}: {name} missing from {names:?}"
            );
        }
    }
}

#[test]
fn ntfs_info_reads_a_vmdk() {
    let dir = tempfile::tempdir().unwrap();
    let path = unpack(dir.path(), "ntfs.vmdk", "ntfs.vmdk");
    let out = Command::cargo_bin("ntfs-info")
        .unwrap()
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("volume_size_bytes: 4193792"));
}

#[test]
fn misnamed_images_are_opened_by_their_content() {
    let dir = tempfile::tempdir().unwrap();
    let raw = vm_fixture("disk.raw");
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
    let raw = vm_fixture("disk.raw");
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
