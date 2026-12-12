use std::fs::File;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;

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
