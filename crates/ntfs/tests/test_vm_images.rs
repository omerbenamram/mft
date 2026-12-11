//! The NTFS reader reads a volume through the virtual machine disks that `Image::open` opens.

#[path = "../../../testdata/vm/fixtures.rs"]
mod fixtures;

use std::collections::HashSet;
use std::sync::Arc;

use assert_cmd::Command;
use fixtures::unpack;
use ntfs::image::Image;
use ntfs::ntfs::{FileSystem, Volume};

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
    for (fixture, expected) in [("ntfs.vmdk", "Vmdk"), ("ntfs.vhdx", "Vhdx")] {
        let dir = unpack(&[fixture]);
        let path = dir.path().join(fixture);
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
    let dir = unpack(&["ntfs.vmdk"]);
    let path = dir.path().join("ntfs.vmdk");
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
