#![allow(dead_code)]

use forensic_image::ReadAt as _;
use std::env;
use std::fs::File;
use std::io::{Read, Write as _};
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

/// A segment of an AFF1 file: its name, data and arg.
pub type Segment<'a> = (&'a str, &'a [u8], u32);

/// Writes an AFF1 file with these segments, after one that gives a page size of 4096 bytes.
pub fn aff1(segments: &[Segment]) -> Vec<u8> {
    aff1_file(&[&[("pagesize", &[][..], 4096)], segments].concat())
}

/// Writes an AFF1 file with these segments only.
pub fn aff1_file(segments: &[Segment]) -> Vec<u8> {
    let mut out = b"AFF10\r\n\0".to_vec();
    for &(name, data, arg) in segments {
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

/// Reads the segments of an AFF1 file, as they are stored.
pub fn aff1_segments(file: &[u8]) -> Vec<Segment<'_>> {
    let mut segments = Vec::new();
    let mut rest = &file[8..];
    while !rest.is_empty() {
        let field = |i: usize| u32::from_be_bytes(rest[4 * i..][..4].try_into().unwrap());
        let (name_len, data_len, arg) = (field(1) as usize, field(2) as usize, field(3));
        let (name, data) = rest[16..][..name_len + data_len].split_at(name_len);
        segments.push((std::str::from_utf8(name).unwrap(), data, arg));
        rest = &rest[16 + name_len + data_len + 8..];
    }
    segments
}

/// `signed.bin`, an image that AFFLIB signed, without the segments `removed` and with `added` at its
/// end.
pub fn signed_with(removed: &[&str], added: &[Segment]) -> Vec<u8> {
    let signed = aff_fixture("signed.bin");
    let mut segments = aff1_segments(&signed);
    segments.retain(|(name, ..)| !removed.contains(name));
    aff1_file(&[&segments, added].concat())
}

/// Writes the files of an AFD directory.
pub fn afd(files: &[Vec<u8>]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (i, file) in files.iter().enumerate() {
        std::fs::write(dir.path().join(format!("file_{i:03}.aff")), file).unwrap();
    }
    dir
}

/// Writes an AFM container: its metadata as `image.afm`, and one raw file.
pub fn afm(metadata: &[u8], raw: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("image.afm"), metadata).unwrap();
    std::fs::write(dir.path().join("image.000"), raw).unwrap();
    dir
}

/// Opens an image from the content of its file, which is read as a whole.
pub fn open(file: &[u8]) -> aff::Result<aff::AffImage> {
    aff::AffImage::open(temp_file(file).path())
}

/// Writes a number as AFFLIB does in a segment such as `imagesize`.
pub fn aff_quad(v: u64) -> [u8; 8] {
    v.rotate_left(32).to_be_bytes()
}

pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Reads the whole content of an image.
pub fn read_all(img: &aff::AffImage) -> std::io::Result<Vec<u8>> {
    let mut content = vec![0xFF; img.len() as usize];
    img.read_exact_at(0, &mut content)?;
    Ok(content)
}

/// The message of an error and of each of its causes, as the tools print them.
pub fn message(error: &dyn std::error::Error) -> String {
    let causes = std::iter::successors(Some(error), |e| e.source());
    causes.map(|e| e.to_string()).collect::<Vec<_>>().join(": ")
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
