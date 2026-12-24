//! Verifying the signatures of segments.
//!
//! `signed.bin` was signed by AFFLIB. The signatures in the other tests were made with `openssl`,
//! and the tests put the segments together.

#![cfg(feature = "crypto")]

use aff::format::{AF_SIGNATURE_MODE0, AF_SIGNATURE_MODE1, SIGN256_CERT};
use aff::{AffOpenOptions, SignatureStatus, Verifier};

mod common;

fn verify(image: &[u8], segment: &str) -> Result<SignatureStatus, String> {
    let file = common::temp_file(image);
    let image = AffOpenOptions::new().open(file.path()).unwrap();
    Verifier::new(&image)
        .verify_segment(segment)
        .map_err(|e| e.to_string())
}

/// An image whose only page has 8 bytes, with a mode 1 signature.
fn signed_page(segment: &str) -> Vec<u8> {
    let image_size = [0, 0, 0, 8, 0, 0, 0, 0];
    common::aff1(&[
        ("imagesize", &image_size, 2),
        (SIGN256_CERT, &common::aff_fixture("recipient-2048.crt"), 0),
        (segment, b"ABCDEFGH", 0),
        (
            &format!("{segment}/sha256"),
            &common::aff_fixture(&format!("{segment}-2048.sig")),
            AF_SIGNATURE_MODE1,
        ),
    ])
}

#[test]
fn verifies_an_image_signed_by_afflib() {
    let image = AffOpenOptions::new()
        .open(common::aff_fixture_path("signed.bin"))
        .unwrap();
    let all = Verifier::new(&image).verify_all().unwrap();
    for name in ["page0", "page1", "page2", "imagesize", "cert-sha256"] {
        assert!(all.iter().any(|(segment, _)| segment == name), "{name}");
    }
    for (segment, status) in all {
        assert_eq!(status, SignatureStatus::Good, "{segment}");
    }
}

#[test]
fn a_signature_covers_the_data_and_the_arg() {
    for bits in [1024, 2048, 4096] {
        let good = common::aff1_with_signed_hello(bits);
        assert_eq!(verify(&good, "hello"), Ok(SignatureStatus::Good), "{bits}");

        let mut other_data = good.clone();
        common::damage(&mut other_data, b"world");
        assert_eq!(verify(&other_data, "hello"), Ok(SignatureStatus::Bad));

        let mut other_arg = good;
        common::damage(&mut other_arg, b"\x7bhelloworld");
        assert_eq!(verify(&other_arg, "hello"), Ok(SignatureStatus::Bad));
    }
}

/// MODE1 hashes only the bytes returned by `af_get_page()`. For the final page, that can be less
/// than `pagesize` (no implicit zero-padding).
#[test]
fn a_mode1_signature_covers_a_partial_page() {
    for segment in ["page0", "seg0"] {
        let mut image = signed_page(segment);
        assert_eq!(verify(&image, segment), Ok(SignatureStatus::Good));
        common::damage(&mut image, b"ABCDEFGH");
        assert_eq!(verify(&image, segment), Ok(SignatureStatus::Bad));
    }
}

/// Without the key there is nothing to check a signature against when the image stores the page,
/// the segment or the certificate encrypted. That is a status of its own, and the other
/// signatures are still checked.
#[test]
fn what_is_stored_encrypted_and_not_decrypted_has_a_status_of_its_own() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    let hello = common::aff_fixture("hello-2048.sig");
    let page0 = common::aff_fixture("page0-2048.sig");
    let statuses = |segments: &[(&str, &[u8], u32)]| {
        let file = common::temp_file(&common::aff1(segments));
        let image = AffOpenOptions::new().open(file.path()).unwrap();
        Verifier::new(&image).verify_all().unwrap()
    };

    assert_eq!(
        statuses(&[
            (SIGN256_CERT, &certificate, 0),
            ("hello", b"world", 123),
            ("hello/sha256", &hello, AF_SIGNATURE_MODE0),
            ("page0/aes256", &[0xAB; 16], 0),
            ("page0/sha256", &page0, AF_SIGNATURE_MODE1),
            ("secret/aes256", &[0xAB; 16], 0),
            ("secret/sha256", &hello, AF_SIGNATURE_MODE0),
        ]),
        [
            ("hello".to_string(), SignatureStatus::Good),
            ("page0".to_string(), SignatureStatus::NotDecrypted),
            ("secret".to_string(), SignatureStatus::NotDecrypted),
        ]
    );

    // AFFLIB encrypts the certificate of an encrypted image too.
    assert_eq!(
        statuses(&[
            ("cert-sha256/aes256", &[0xAB; 16], 0),
            ("hello", b"world", 123),
            ("hello/sha256", &hello, AF_SIGNATURE_MODE0),
        ]),
        [("hello".to_string(), SignatureStatus::NotDecrypted)]
    );
}

#[test]
fn a_signature_of_any_other_length_or_key_is_bad() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    let good = common::aff_fixture("hello-2048.sig");
    for signature in [
        &[][..],
        &[0],
        &good[..255],
        &good[1..],
        &[&good[..], &[0]].concat(),
        &[&[0], &good[..]].concat(),
        &[0; 256],
        &[0xff; 256],
        &common::aff_fixture("hello-1024.sig"),
        &common::aff_fixture("hello-4096.sig"),
        &common::aff_fixture("page0-2048.sig"),
    ] {
        assert_eq!(
            verify(&common::signed_hello(&certificate, signature), "hello"),
            Ok(SignatureStatus::Bad),
            "{} bytes",
            signature.len()
        );
    }
}

#[test]
fn reads_a_certificate_with_text_around_it() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    let signature = common::aff_fixture("hello-2048.sig");
    for certificate in [
        [
            b"subject=CN = aff-test\n",
            &certificate[..],
            &common::aff_fixture("recipient-1024.crt"),
        ]
        .concat(),
        [certificate.trim_ascii_end(), b"\0"].concat(),
    ] {
        let image = common::signed_hello(&certificate, &signature);
        assert_eq!(verify(&image, "hello"), Ok(SignatureStatus::Good));
    }
}

#[test]
fn a_certificate_that_cannot_verify_is_an_error() {
    let signature = common::aff_fixture("hello-2048.sig");
    let ec = common::signed_hello(&common::aff_fixture("ec.crt"), &signature);
    assert_eq!(
        verify(&ec, "hello").unwrap_err(),
        "Unsupported: the certificate in cert-sha256 cannot be used: \
         not an RSA key (its algorithm is 1.2.840.10045.2.1)"
    );

    let none = common::signed_hello(b"not a certificate", &signature);
    assert_eq!(
        verify(&none, "hello").unwrap_err(),
        "Invalid AFF data: cert-sha256 has no PEM certificate"
    );
}
