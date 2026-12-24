//! Opening an encrypted image with its passphrase.

#![cfg(feature = "crypto")]

use aff::AffOpenOptions;
use forensic_image::ReadAt;

mod common;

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
