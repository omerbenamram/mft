use std::fs::File;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use forensic_image::ReadAt;

/// Where the volume starts on the fixture disks, and its size.
pub const VOLUME_OFFSET: u64 = 1 << 20;
pub const VOLUME_SIZE: usize = 8 << 20;
/// Where the two halves of a chunk of `sysmon.evtx` are in the volume, outside any file
/// (`make_fixtures.sh`).
const SYSMON_HALVES: [usize; 2] = [7 * 1024 * 1024 - 512 * 1024, 7 * 1024 * 1024 - 128 * 1024];

/// Unpack a disk image into a test's own directory.
pub fn unpack(name: &str, dir: &Path) -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/evtx-recover")
        .join(format!("{name}.gz"));
    let mut disk =
        GzDecoder::new(File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())));
    let out = dir.join(name);
    std::io::copy(&mut disk, &mut File::create(&out).unwrap()).unwrap();
    out
}

/// The NTFS volume of the fixture disks, as its own image.
pub fn volume() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let disk = disk_image::Image::open(unpack("disk.vmdk", dir.path())).unwrap();
    let mut volume = vec![0u8; VOLUME_SIZE];
    disk.read_exact_at(VOLUME_OFFSET, &mut volume).unwrap();
    volume
}

/// A whole chunk of `sysmon.evtx`, with records up to its end.
pub fn sysmon_chunk() -> Vec<u8> {
    let volume = volume();
    SYSMON_HALVES
        .iter()
        .flat_map(|&at| &volume[at..at + 32 * 1024])
        .copied()
        .collect()
}
