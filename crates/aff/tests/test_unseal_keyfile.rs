//! Opening an encrypted image with the private key of one of its recipients.
//!
//! `sealed.bin` was made by AFFLIB. It is sealed for three recipients.

#![cfg(feature = "crypto")]

use aff::{AffImage, AffOpenOptions};
use forensic_image::ReadAt;
use std::path::Path;

mod common;

fn open(image: &Path, pem: &[u8]) -> Result<AffImage, String> {
    let key = common::temp_file(pem);
    let mut options = AffOpenOptions::new();
    options.unseal_keyfile = Some(key.path().to_path_buf());
    options.open(image).map_err(|e| e.to_string())
}

fn open_sealed(pem: &[u8]) -> Result<Vec<u8>, String> {
    let image = open(&common::aff_fixture_path("sealed.bin"), pem)?;
    let mut content = vec![0u8; image.len() as usize];
    image.read_exact_at(0, &mut content).unwrap();
    Ok(content)
}

fn assert_opens_sealed(pem: &[u8]) {
    assert_eq!(open_sealed(pem), Ok(common::aff_fixture("content.raw")));
}

/// The data of the segment that holds the AFF key for recipient `i`.
fn sealed_key(i: u32) -> Vec<u8> {
    AffOpenOptions::new()
        .open(common::aff_fixture_path("sealed.bin"))
        .unwrap()
        .read_segment(&format!("affkey_evp{i}"))
        .unwrap()
        .unwrap()
        .data
}

const NO_SEGMENT_FITS: &str = "Invalid AFF data: failed to unseal affkey using private key";

#[test]
fn each_recipient_can_open_the_image() {
    for bits in [1024, 2048, 4096] {
        assert_opens_sealed(&common::aff_fixture(&format!("recipient-{bits}.key")));
    }
}

#[test]
fn reads_a_pkcs1_key() {
    assert_opens_sealed(&common::aff_fixture("recipient-2048-pkcs1.key"));
}

/// People keep the key and the certificate in one file, as `openssl pkcs12 -nodes` writes them.
#[test]
fn reads_a_key_with_other_text_around_it() {
    for key in ["recipient-2048.key", "recipient-2048-pkcs1.key"] {
        let pem = [
            b"Bag Attributes\n    friendlyName: J\xfcrgen\n",
            &common::aff_fixture("recipient-2048.crt")[..],
            b"Bag Attributes: <No Attributes>\r\n",
            &common::aff_fixture(key),
            &common::aff_fixture("recipient-1024.crt"),
        ]
        .concat();
        assert_opens_sealed(&pem);

        let windows = String::from_utf8_lossy(&pem).replace('\n', "\r\n");
        assert_opens_sealed(windows.as_bytes());
    }
}

#[test]
fn says_that_an_encrypted_key_must_be_decrypted_first() {
    for name in [
        "recipient-2048-encrypted.key",
        "recipient-2048-encrypted-pkcs1.key",
    ] {
        let error = open_sealed(&common::aff_fixture(name)).unwrap_err();
        assert!(
            error.starts_with("Unsupported: the private key is encrypted. Decrypt it first"),
            "{name}: {error}"
        );
    }
}

#[test]
fn refuses_a_file_without_an_rsa_key() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    for pem in [&certificate[..], b"", b"-----BEGIN PRIVATE KEY-----\nMII"] {
        assert_eq!(
            open_sealed(pem).unwrap_err(),
            "Invalid AFF data: the key file has no PEM private key"
        );
    }

    let ec = b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
    assert_eq!(
        open_sealed(ec).unwrap_err(),
        "Unsupported: the private key is not an RSA key, but \"EC PRIVATE KEY\""
    );

    let damaged = b"-----BEGIN PRIVATE KEY-----\nMII!\n-----END PRIVATE KEY-----\n";
    let error = open_sealed(damaged).unwrap_err();
    assert!(error.contains("\"PRIVATE KEY\" is malformed"), "{error}");
}

/// RSA fails outright when the first segment is for a larger key than this one.
#[test]
fn a_segment_for_a_larger_key_does_not_hide_the_next_one() {
    let image = common::temp_file(&common::aff1(&[
        ("affkey_evp0", &sealed_key(2), 0),
        ("affkey_evp1", &sealed_key(0), 0),
    ]));
    assert!(open(image.path(), &common::aff_fixture("recipient-1024.key")).is_ok());
}

#[test]
fn a_key_of_nobody_does_not_open_the_image() {
    let image = common::aff1(&[
        ("affkey_evp0", &sealed_key(0), 0),
        ("affkey_evp1", &sealed_key(2), 0),
    ]);
    let image = common::temp_file(&image);
    assert_eq!(
        open(image.path(), &common::aff_fixture("recipient-2048.key")).unwrap_err(),
        NO_SEGMENT_FITS
    );
}

/// The sizes in a segment come from the file, and a damaged segment does not hide the next one.
#[test]
fn skips_damaged_segments() {
    let good = sealed_key(1);
    let key = common::aff_fixture("recipient-2048.key");
    let with = |range: std::ops::Range<usize>, bytes: &[u8]| {
        let mut data = good.clone();
        data[range].copy_from_slice(bytes);
        data
    };
    let damaged = [
        Vec::new(),
        good[..27].to_vec(),
        good[..good.len() - 1].to_vec(),
        with(0..4, &[0, 0, 0, 2]), // version
        with(4..8, &[0xff; 4]),    // size of the session key
        with(8..12, &[0xff; 4]),   // size of the AFF key
        with(4..12, &[0xff; 8]),   // both, which overflows 32 bits
        with(40..44, &[0; 4]),     // session key
    ];
    for (i, data) in damaged.iter().enumerate() {
        let alone = common::temp_file(&common::aff1(&[("affkey_evp0", data, 0)]));
        assert_eq!(
            open(alone.path(), &key).unwrap_err(),
            NO_SEGMENT_FITS,
            "damage {i}"
        );
        let both = common::temp_file(&common::aff1(&[
            ("affkey_evp0", data, 0),
            ("affkey_evp1", &good, 0),
        ]));
        assert!(open(both.path(), &key).is_ok(), "damage {i}");
    }
}
