#![allow(dead_code)]

use std::env;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn ntfs_fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ntfs")
}

pub fn ntfs_fixture_path(name: &str) -> PathBuf {
    ntfs_fixture_root().join(name)
}

/// AFFLIBv3 test fixtures, from the clone pinned in `external/refs/repos/sshock__AFFLIBv3.commit`.
pub fn afflib_fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(
            "../../external/refs/repos/sshock__AFFLIBv3@f6e51a8367cff73ea24c0adf09e533483c80ecd4/tests",
        )
        .join(name)
}

/// Reads a file of `testdata/aff`, which has a `make_fixtures.sh` that says what each one is.
pub fn aff_fixture(name: &str) -> Vec<u8> {
    let path = aff_fixture_path(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn aff_fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/aff")
        .join(name)
}

/// Writes `content` to a temporary file.
pub fn temp_file(content: &[u8]) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), content).unwrap();
    file
}

/// Writes an AFF1 file with segments of `(name, data, arg)`, and a page size of 4096 bytes.
pub fn aff1(segments: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = b"AFF10\r\n\0".to_vec();
    for &(name, data, arg) in [("pagesize", &[][..], 4096)].iter().chain(segments) {
        out.extend_from_slice(b"AFF\0");
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&arg.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"ATT\0");
        let seg_len = (16 + name.len() + data.len() + 8) as u32;
        out.extend_from_slice(&seg_len.to_be_bytes());
    }
    out
}

/// An AFF1 file whose segment `hello` (`world`, with an arg of 123) has this signature in mode 0.
pub fn signed_hello(certificate: &[u8], signature: &[u8]) -> Vec<u8> {
    aff1(&[
        (aff::format::SIGN256_CERT, certificate, 0),
        ("hello", b"world", 123),
        ("hello/sha256", signature, aff::format::AF_SIGNATURE_MODE0),
    ])
}

/// [`signed_hello`] with the certificate and the signature of `recipient-<bits>`.
pub fn aff1_with_signed_hello(bits: u32) -> Vec<u8> {
    signed_hello(
        &aff_fixture(&format!("recipient-{bits}.crt")),
        &aff_fixture(&format!("hello-{bits}.sig")),
    )
}

/// Flips a bit in the only occurrence of `part`.
pub fn damage(bytes: &mut [u8], part: &[u8]) {
    let mut places = (0..bytes.len()).filter(|&i| bytes[i..].starts_with(part));
    let at = places.next().expect("the part is in the file");
    assert_eq!(places.next(), None, "the part is in the file once");
    bytes[at] ^= 0x01;
}

fn is_git_lfs_pointer(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };

    let mut buf = [0u8; 200];
    let Ok(n) = f.read(&mut buf) else {
        return false;
    };

    let Ok(s) = std::str::from_utf8(&buf[..n]) else {
        return false;
    };

    s.starts_with("version https://git-lfs.github.com/spec/v1")
}

fn fixture_missing_behavior(msg: &str) -> bool {
    // Mirror `ntfs` crate behavior, but allow an AFF-specific env var too.
    if env::var_os("AFF_TESTDATA_REQUIRED").is_some()
        || env::var_os("NTFS_TESTDATA_REQUIRED").is_some()
    {
        panic!("{msg}");
    }

    eprintln!("{msg}");
    false
}

/// Returns `true` iff `path` exists and is not a Git LFS pointer file.
///
/// If `AFF_TESTDATA_REQUIRED=1` (or `NTFS_TESTDATA_REQUIRED=1`) is set, missing/placeholder
/// fixtures will **panic** (useful for CI). Otherwise, the caller should `return` early from the
/// test to skip it.
pub fn ensure_fixture(path: &Path) -> bool {
    if !path.exists() {
        return fixture_missing_behavior(&format!(
            "skipping: missing test fixture `{}` (did you forget to fetch testdata?)",
            path.display()
        ));
    }

    if is_git_lfs_pointer(path) {
        return fixture_missing_behavior(&format!(
            "skipping: `{}` looks like a Git LFS pointer file; run `git lfs install && git lfs pull`",
            path.display()
        ));
    }

    true
}
