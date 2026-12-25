//! Opening an encrypted image with its passphrase.

#![cfg(feature = "crypto")]

use aff::{AffImage, AffOpenOptions};
use forensic_image::ReadAt;
use std::path::Path;

mod common;

fn open(path: &Path, auto_decrypt: bool) -> AffImage {
    let mut opts = AffOpenOptions::new();
    opts.passphrase = Some("password".to_string());
    opts.auto_decrypt = auto_decrypt;
    opts.open(path).unwrap()
}

#[test]
fn test_decrypt_afflib_encrypted_fixture_matches_raw() {
    // AFFLIBv3 fixture: encrypted.aff is encrypted with passphrase "password".
    let aff_path = common::afflib_fixture_path("encrypted.aff");
    let raw_path = common::afflib_fixture_path("encrypted.raw");
    if !common::ensure_fixture(&aff_path) || !common::ensure_fixture(&raw_path) {
        return;
    }

    let mut opts = AffOpenOptions::new();
    opts.passphrase = Some("password".to_string());
    opts.auto_decrypt = true;

    let img = opts.open(&aff_path).expect("open encrypted.aff");

    let raw = std::fs::read(&raw_path).expect("read encrypted.raw");
    assert_eq!(img.len(), raw.len() as u64);

    let mut out = vec![0u8; raw.len()];
    img.read_exact_at(0, &mut out)
        .expect("read decrypted bytes");
    assert_eq!(out, raw, "decrypted content mismatch");
}

#[test]
fn test_wrong_passphrase_is_an_error() {
    let open = |passphrase: &str| {
        let mut opts = AffOpenOptions::new();
        opts.passphrase = Some(passphrase.to_string());
        opts.open(common::aff_fixture_path("sealed.bin"))
    };

    let img = open("password").unwrap();
    let mut out = vec![0u8; img.len() as usize];
    img.read_exact_at(0, &mut out).unwrap();
    assert_eq!(out, common::aff_fixture("content.raw"));

    let error = open("Password").unwrap_err();
    assert!(error.to_string().contains("wrong passphrase"), "{error}");
}

/// AFFLIB starts the decryption of a segment from the first 15 bytes of its name, not 16. With
/// 16, the last byte of the first block is wrong when the name is longer than 15 bytes.
#[test]
fn segments_with_long_names_are_decrypted_exactly() {
    let mut opts = AffOpenOptions::new();
    opts.passphrase = Some("password".to_string());
    let img = opts.open(common::aff_fixture_path("sealed.bin")).unwrap();
    let text = |name| {
        let segment = img.read_segment(name).unwrap().unwrap();
        String::from_utf8_lossy(&segment.data).into_owned()
    };

    assert_eq!(
        text("acquisition_commandline"),
        "affconvert -q -x -s4k -o sealed.aff content.raw"
    );
    assert_eq!(text("acquisition_date"), "2026-12-24 19:42:16\n");
}

/// AFFLIB compresses pages by default, before it encrypts them.
#[test]
fn an_image_that_is_compressed_and_encrypted_opens_with_its_passphrase() {
    let img = open(&common::aff_fixture_path("encrypted-signed.bin"), true);
    assert_eq!(img.len(), 8200);
    assert_eq!(
        common::read_all(&img).unwrap(),
        common::aff_fixture("content.raw")
    );

    assert!(img.has_segment("imagesize").unwrap());
    let size = img.read_segment("imagesize").unwrap().unwrap();
    assert_eq!(size.name, "imagesize");
    assert_eq!(size.data, common::aff_quad(8200));
}

/// The size of the image is known with the key, also when the segments stay as they are.
#[test]
fn an_image_that_is_not_decrypted_still_has_its_size() {
    let img = open(&common::aff_fixture_path("encrypted-signed.bin"), false);
    assert_eq!(img.len(), 8200);
    assert!(!img.has_segment("imagesize").unwrap());

    let error = common::read_all(&img).unwrap_err().to_string();
    assert_eq!(error, "page 0 is encrypted, and `auto_decrypt` is off");
}

/// Without `imagesize`, the length of the last page gives the size. That needs the key too.
#[test]
fn the_size_of_an_encrypted_image_can_come_from_its_last_page() {
    let fixture = common::aff_fixture("encrypted-signed.bin");
    let mut segments = common::aff1_segments(&fixture);
    segments.retain(|&(name, ..)| name != "imagesize/aes256");
    let file = common::temp_file(&common::aff1_file(&segments));

    let img = open(file.path(), true);
    assert_eq!(img.len(), 8200);
    assert_eq!(
        common::read_all(&img).unwrap(),
        common::aff_fixture("content.raw")
    );
    assert_eq!(open(file.path(), false).len(), 8200);
}

/// Only the first file of a directory that AFFLIB wrote has the key, and only one has the size.
#[test]
fn the_files_of_a_directory_share_the_key_of_the_first() {
    let fixture = common::aff_fixture("encrypted-signed.bin");
    let segments = common::aff1_segments(&fixture);
    let file = |names: &[&str]| {
        let mut segments = segments.clone();
        segments.retain(|(name, ..)| names.contains(name));
        common::aff1(&segments)
    };

    for last in [&["page1/aes256"][..], &["page1/aes256", "imagesize/aes256"]] {
        let dir = common::afd(&[
            file(&["affkey_aes256", "page0/aes256"]),
            file(&["page2/aes256"]),
            file(last),
        ]);
        let img = open(dir.path(), true);
        assert_eq!(img.len(), 8200);
        assert_eq!(
            common::read_all(&img).unwrap(),
            common::aff_fixture("content.raw")
        );
    }
}

/// An image can store a segment twice, plain and encrypted, in one file or in two. With the key the
/// encrypted one counts, but a page comes before one with the deprecated name.
#[test]
fn an_encrypted_segment_has_precedence_when_the_image_decrypts() {
    let fixture = common::aff_fixture("encrypted-signed.bin");
    let mut encrypted = common::aff1_segments(&fixture);
    encrypted
        .retain(|(name, ..)| ["affkey_aes256", "page0/aes256", "imagesize/aes256"].contains(name));
    let small = common::aff_quad(16);
    let plain: [common::Segment; 4] = [
        ("imagesize", &small, 2),
        ("page0", &[b'p'; 4096], 0),
        ("page1", &[b'q'; 4096], 0),
        ("seg1/aes256", &[0xAB; 16], 0),
    ];
    let page0 = &common::aff_fixture("content.raw")[..4096];

    let one_file = common::afd(&[common::aff1(&[&plain[..], &encrypted].concat())]);
    let two_files = common::afd(&[common::aff1(&plain), common::aff1(&encrypted)]);
    // An image that does not decrypt reads the plain ones. That goes for the size too, in a file
    // that has both forms of it. The size of a directory is the largest of its files' sizes.
    for (dir, plain_len) in [(one_file, 16), (two_files, 8200)] {
        let img = open(dir.path(), true);
        assert_eq!(img.len(), 8200);
        let content = common::read_all(&img).unwrap();
        assert_eq!(&content[..4096], page0);
        assert_eq!(content[4096..8192], [b'q'; 4096]);
        assert_eq!(content[8192..], [0; 8]);

        let content = common::read_all(&open(dir.path(), false)).unwrap();
        assert_eq!(content.len(), plain_len);
        assert_eq!(content[..16], [b'p'; 16]);
    }
}

/// The page size is in a field that AFFLIB does not encrypt, so both forms of the segment can be
/// read. The one that counts is the one that `read_segment` gives, whose signature is checked.
#[test]
fn the_page_size_is_the_one_that_the_image_reads() {
    let fixture = common::aff_fixture("encrypted-signed.bin");
    let mut segments = common::aff1_segments(&fixture);
    segments.insert(0, ("pagesize", &[], 8192));
    let file = common::temp_file(&common::aff1_file(&segments));

    for (auto_decrypt, page_size) in [(true, 4096), (false, 8192)] {
        let img = open(file.path(), auto_decrypt);
        assert_eq!(img.page_size(), page_size);
        assert_eq!(
            img.read_segment("pagesize").unwrap().unwrap().arg,
            page_size as u32
        );
    }
}
