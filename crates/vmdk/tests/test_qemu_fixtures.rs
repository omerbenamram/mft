//! VMDKs that qemu-img made from `disk.raw` read back as `disk.raw`.

#[path = "../../../testdata/vm/fixtures.rs"]
mod common;

use common::{assert_reads_as, raw_disk, unpack};
use vmdk::{Error, VmdkImage};

fn check(names: &[&str], create_type: &str) {
    let dir = unpack(names);
    let image = VmdkImage::open(dir.path().join(names[0])).unwrap();
    assert_eq!(image.descriptor().create_type, create_type);
    assert!(image.parent().is_none());
    assert_reads_as(&image, &raw_disk());
}

#[test]
fn monolithic_sparse_reads_as_raw() {
    check(&["disk-monolithic-sparse.vmdk"], "monolithicSparse");
}

#[test]
fn zeroed_grain_sparse_reads_as_raw() {
    check(&["disk-zeroed-grain.vmdk"], "monolithicSparse");
}

#[test]
fn stream_optimized_reads_as_raw() {
    check(&["disk-stream-optimized.vmdk"], "streamOptimized");
}

#[test]
fn two_gb_split_sparse_reads_as_raw() {
    check(
        &["disk-2gb-sparse.vmdk", "disk-2gb-sparse-s001.vmdk"],
        "twoGbMaxExtentSparse",
    );
}

#[test]
fn monolithic_flat_reads_as_raw() {
    check(
        &[
            "disk-monolithic-flat.vmdk",
            "disk-monolithic-flat-flat.vmdk",
        ],
        "monolithicFlat",
    );
}

#[test]
fn split_extent_opened_alone_is_refused() {
    let dir = unpack(&["disk-2gb-sparse-s001.vmdk"]);
    let err = VmdkImage::open(dir.path().join("disk-2gb-sparse-s001.vmdk")).unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)), "{err}");
}

#[test]
fn snapshot_reads_its_grains_and_the_rest_from_its_parent() {
    let dir = unpack(&["disk-child.vmdk", "disk-monolithic-sparse.vmdk"]);
    let image = VmdkImage::open(dir.path().join("disk-child.vmdk")).unwrap();
    let parent = image.parent().expect("parent opened");
    assert_eq!(parent.descriptor().cid, image.descriptor().parent_cid);

    let mut expected = raw_disk();
    expected[512..512 + 4096].fill(0x43);
    assert_reads_as(&image, &expected);
}

#[test]
fn snapshot_without_its_parent_is_an_error() {
    let dir = unpack(&["disk-child.vmdk"]);
    let err = VmdkImage::open(dir.path().join("disk-child.vmdk")).unwrap_err();
    assert!(matches!(err, Error::MissingParent { .. }), "{err}");
}

#[test]
fn snapshot_with_a_parent_of_another_cid_is_an_error() {
    let dir = unpack(&["disk-child.vmdk", "disk-monolithic-sparse.vmdk"]);
    let parent = dir.path().join("disk-monolithic-sparse.vmdk");
    let mut bytes = std::fs::read(&parent).unwrap();
    let at = bytes.windows(4).position(|w| w == b"CID=").unwrap() + 4;
    bytes[at..at + 8].copy_from_slice(b"00000001");
    std::fs::write(&parent, bytes).unwrap();

    let err = VmdkImage::open(dir.path().join("disk-child.vmdk")).unwrap_err();
    let Error::MissingParent { reason, .. } = &err else {
        panic!("{err}");
    };
    assert!(reason.contains("has CID"), "{reason}");
}

#[test]
fn snapshot_finds_its_parent_by_file_name_when_the_hint_is_a_foreign_path() {
    let dir = unpack(&["disk-child.vmdk", "disk-monolithic-sparse.vmdk"]);
    let child = dir.path().join("disk-child.vmdk");
    let mut bytes = std::fs::read(&child).unwrap();
    let hint = &b"parentFileNameHint=\"disk-monolithic-sparse.vmdk\""[..];
    let foreign = &b"parentFileNameHint=\"C:\\VMs\\disk-monolithic-sparse.vmdk\""[..];
    // The embedded descriptor is sectors 1..21, padded with NULs: the longer hint only takes
    // some of the padding.
    let descriptor = &mut bytes[512..21 * 512];
    let at = descriptor
        .windows(hint.len())
        .position(|w| w == hint)
        .unwrap();
    let mut patched = descriptor[..at].to_vec();
    patched.extend_from_slice(foreign);
    patched.extend_from_slice(&descriptor[at + hint.len()..]);
    patched.truncate(descriptor.len());
    descriptor.copy_from_slice(&patched);
    std::fs::write(&child, bytes).unwrap();

    let image = VmdkImage::open(&child).unwrap();
    assert!(image.parent().is_some());
}
