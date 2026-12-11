//! Helpers for the tests that read the virtual disk fixtures of this directory. The tests of the
//! `vmdk`, `vhdx` and `ntfs` crates include this file with `#[path]`.
#![allow(dead_code)]

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use forensic_image::ReadAt;

/// The directory of the gzipped virtual disk fixtures (`testdata/vm/make_fixtures.sh`).
pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/vm")
}

/// Reads a gzipped fixture into memory.
pub fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(format!("{name}.gz"));
    let mut out = Vec::new();
    GzDecoder::new(File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// Unpacks the named fixtures into a new temporary directory, under their own names.
pub fn unpack(names: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in names {
        std::fs::write(dir.path().join(name), fixture_bytes(name)).unwrap();
    }
    dir
}

/// The logical content every `disk-*` fixture must read back as.
pub fn raw_disk() -> Vec<u8> {
    fixture_bytes("disk.raw")
}

/// Checks that `image` reads back as `expected`: whole, in odd-sized pieces, and at offsets that
/// straddle sector, grain and block boundaries.
pub fn assert_reads_as(image: &dyn ReadAt, expected: &[u8]) {
    assert_eq!(image.len(), expected.len() as u64);

    let mut whole = vec![0u8; expected.len()];
    image.read_exact_at(0, &mut whole).unwrap();
    assert!(whole == expected, "whole-disk read differs");

    let mut pos = 0usize;
    while pos < expected.len() {
        let n = 7919.min(expected.len() - pos);
        let mut buf = vec![0u8; n];
        image.read_exact_at(pos as u64, &mut buf).unwrap();
        assert!(
            buf == expected[pos..pos + n],
            "read of {n} bytes at {pos} differs"
        );
        pos += n;
    }

    let len = expected.len() as u64;
    for (offset, n) in [
        (0u64, 1usize),
        (511, 2),
        (64 * 1024 - 3, 9),
        (1024 * 1024 - 2049, 4100),
        (3 * 1024 * 1024 + 500, 9000),
        (2 * 1024 * 1024 - 1, 2),
        (len - 1, 1),
        (len - 5000, 5000),
    ] {
        if offset + n as u64 > len {
            continue;
        }
        let mut buf = vec![0u8; n];
        image.read_exact_at(offset, &mut buf).unwrap();
        assert!(
            buf == expected[offset as usize..offset as usize + n],
            "read of {n} bytes at {offset} differs"
        );
    }

    let mut one = [0u8; 1];
    let err = image.read_exact_at(len, &mut one).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// Writes `bytes` to `name` in `dir` and returns its path.
pub fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}
