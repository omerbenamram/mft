//! VHDX and VHD files that qemu-img made from `disk.raw` read back as `disk.raw`.

mod common;

use common::{assert_reads_as, raw_disk, unpack};
use vhdx::{VhdImage, VhdxImage};

#[test]
fn dynamic_vhdx_reads_as_raw() {
    let dir = unpack(&["disk-dynamic.vhdx"]);
    let image = VhdxImage::open(dir.path().join("disk-dynamic.vhdx")).unwrap();
    assert!(!image.log_replayed());
    assert!(image.parent().is_none());
    assert_reads_as(&image, &raw_disk());
}

#[test]
fn fixed_vhdx_reads_as_raw() {
    let dir = unpack(&["disk-fixed.vhdx"]);
    let image = VhdxImage::open(dir.path().join("disk-fixed.vhdx")).unwrap();
    assert_reads_as(&image, &raw_disk());
}

#[test]
fn dynamic_vhd_reads_as_raw() {
    let dir = unpack(&["disk-dynamic.vhd"]);
    let image = VhdImage::open(dir.path().join("disk-dynamic.vhd")).unwrap();
    assert!(image.parent().is_none());
    assert_reads_as(&image, &raw_disk());
}

#[test]
fn fixed_vhd_reads_as_raw() {
    let dir = unpack(&["disk-fixed.vhd"]);
    let image = VhdImage::open(dir.path().join("disk-fixed.vhd")).unwrap();
    assert_reads_as(&image, &raw_disk());
}
