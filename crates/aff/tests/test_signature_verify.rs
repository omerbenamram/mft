//! Verifying the signatures of segments.
//!
//! `signed.bin` was signed by AFFLIB. The signatures in the other tests were made with `openssl`,
//! and the tests put the segments together.

#![cfg(feature = "crypto")]

use aff::format::{self, AF_SIGNATURE_MODE0, AF_SIGNATURE_MODE1, SIGN256_CERT};
use aff::{AffImage, AffOpenOptions, SignatureStatus, Verifier};
use forensic_image::ReadAt as _;
use std::path::Path;

mod common;

fn verify(image: &[u8], segment: &str) -> Result<SignatureStatus, String> {
    let image = common::open(image).unwrap();
    Verifier::new(&image)
        .verify_segment(segment)
        .map_err(|e| e.to_string())
}

/// The status of every segment of an image that is not `Good`.
fn not_good(image: &AffImage) -> Vec<(String, SignatureStatus)> {
    let mut all = verify_all(image);
    all.retain(|(_, status)| *status != SignatureStatus::Good);
    all
}

fn verify_all(image: &AffImage) -> Vec<(String, SignatureStatus)> {
    Verifier::new(image)
        .verify_all()
        .collect::<Result<_, _>>()
        .unwrap()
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

/// `affverify` accepts both images. Its bill of materials has no signature segment.
///
/// In the encrypted image AFFLIB also signed the encrypted form of some segments, over memory that
/// it had already freed. Those signatures do not fit, and `affverify` does not look at them.
#[test]
fn verifies_an_image_signed_by_afflib() {
    let bill = ("affbom0".to_string(), SignatureStatus::BillOfMaterials);
    let mut opts = AffOpenOptions::new();
    for (name, passphrase) in [
        ("signed.bin", None),
        ("encrypted-signed.bin", Some("password")),
    ] {
        opts.passphrase = passphrase.map(str::to_string);
        let image = opts.open(common::aff_fixture_path(name)).unwrap();
        assert_eq!(not_good(&image), std::slice::from_ref(&bill), "{name}");

        let all = verify_all(&image);
        for segment in [
            "page0",
            "page1",
            "page2",
            "imagesize",
            "cert-sha256",
            "parity0",
        ] {
            let good = (segment.to_string(), SignatureStatus::Good);
            assert_eq!(all.iter().filter(|&s| *s == good).count(), 1, "{segment}");
        }
    }
}

/// The files of an AFD directory that AFFLIB signed, with the segments of `signed.bin`. AFFLIB starts
/// each file with segments of its own, and in the first one it changes the type to `AFD`.
///
/// `added` goes to the end of the second file.
fn signed_afd(added: &[common::Segment]) -> tempfile::TempDir {
    let signed = common::aff_fixture("signed.bin");
    let segments = common::aff1_segments(&signed);
    let of_each_file = [
        "badflag",
        "badsectors",
        "afflib_version",
        "aff_file_type",
        "pagesize",
        "sectorsize",
        "imagesize",
    ];
    let (own, others): (Vec<_>, Vec<_>) = segments
        .into_iter()
        .partition(|(name, ..)| of_each_file.contains(name));
    let (first, second) = others.split_at(others.len() / 2);

    let mut own_of_first = own.clone();
    for segment in &mut own_of_first {
        if segment.0 == "aff_file_type" {
            segment.1 = b"AFD";
        }
    }
    common::afd(&[
        common::aff1_file(&[&own_of_first, first].concat()),
        common::aff1_file(&[&own, second, added].concat()),
    ])
}

fn not_good_in_afd(added: &[common::Segment]) -> Vec<(String, SignatureStatus)> {
    not_good_in_dir(signed_afd(added).path())
}

/// The results of an AFD directory that are not `Good`, and not the one of its bill of materials.
fn not_good_in_dir(dir: &Path) -> Vec<(String, SignatureStatus)> {
    let mut all = not_good(&AffImage::open(dir).unwrap());
    all.retain(|(_, status)| *status != SignatureStatus::BillOfMaterials);
    all
}

/// `affverify` accepts such an image. The signature of `aff_file_type` is the one of `AFF`, because
/// AFFLIB signs the file that the system lists first, and that need not be `file_000.aff`.
#[test]
fn verifies_a_signed_afd() {
    assert_eq!(not_good_in_afd(&[]), []);

    // An imaging program counts the bad sectors in one of the files only.
    let bad_sectors = common::aff_quad(3);
    assert_eq!(not_good_in_afd(&[("badsectors", &bad_sectors, 2)]), []);
}

/// The size of an AFD is the largest `imagesize` of its files, so a changed copy changes the image
/// also when another file still has the signed one.
#[test]
fn a_changed_copy_in_another_file_of_an_afd_is_reported() {
    let larger = common::aff_quad(1 << 20);
    let dir = signed_afd(&[("imagesize", &larger, 2)]);
    assert_eq!(AffImage::open(dir.path()).unwrap().len(), 1 << 20);

    for changed in [
        ("imagesize", &larger[..], 2),
        ("page0", b"tampered", 0),
        ("md5", b"tampered", 0),
        ("cert-sha256", b"tampered", 0),
        // Neither copy is the signed one then.
        ("aff_file_type", b"AFM", 0),
    ] {
        let bad = (changed.0.to_string(), SignatureStatus::Bad);
        assert_eq!(not_good_in_afd(&[changed]), [bad]);
    }
}

/// A file without `imagesize` gives the end of its last page as the size, also when the image cannot
/// decrypt that page. The image reads the signed copy of the page, and it is longer all the same.
#[test]
fn a_copy_that_is_not_decrypted_in_another_file_of_an_afd_is_reported() {
    let with_third_file = |segment: common::Segment| {
        let dir = signed_afd(&[]);
        let third = dir.path().join("file_002.aff");
        std::fs::write(third, common::aff1(&[segment])).unwrap();
        dir
    };

    let dir = with_third_file(("page2/aes256", &[0xAB; 4096], 0));
    assert_eq!(AffImage::open(dir.path()).unwrap().len(), 3 * 4096);
    let not_decrypted = ("page2".to_string(), SignatureStatus::NotDecrypted);
    assert_eq!(not_good_in_dir(dir.path()), [not_decrypted]);

    // One good copy is enough of a segment that AFFLIB does not keep alike in the files.
    let dir = with_third_file(("badsectors/aes256", &[0xAB; 16], 0));
    assert_eq!(not_good_in_dir(dir.path()), []);
}

/// Without its signature a page can hold anything. The other signatures do not show that.
#[test]
fn a_page_without_a_signature_is_reported() {
    let signed = common::aff_fixture("signed.bin");
    let mut segments = common::aff1_segments(&signed);
    segments.retain(|(name, ..)| *name != "page1/sha256");
    for segment in &mut segments {
        if segment.0 == "page1" {
            segment.1 = b"tampered";
            segment.2 = 0;
        }
    }

    let image = common::open(&common::aff1_file(&segments)).unwrap();
    assert_eq!(
        not_good(&image),
        [
            ("affbom0".to_string(), SignatureStatus::BillOfMaterials),
            ("page1".to_string(), SignatureStatus::MissingSignature),
        ]
    );

    // Nor does it help to remove all signatures: the certificate tells that the image was signed.
    segments.retain(|(name, ..)| !name.ends_with("/sha256"));
    let image = common::open(&common::aff1_file(&segments)).unwrap();
    for page in ["page0", "page1", "page2"] {
        let unsigned = (page.to_string(), SignatureStatus::MissingSignature);
        assert!(not_good(&image).contains(&unsigned), "{page}");
    }
}

/// The pages of an AFM image are in its raw files, and only their signatures are in the `.afm` file.
#[test]
fn a_raw_page_without_a_signature_is_reported() {
    let afm = common::aff1(&[
        (format::AF_RAW_IMAGE_FILE_EXTENSION, b"000", 0),
        (SIGN256_CERT, &common::aff_fixture("recipient-2048.crt"), 0),
        (
            "page0/sha256",
            &common::aff_fixture("page0-2048.sig"),
            AF_SIGNATURE_MODE1,
        ),
    ]);
    let pages = |raw: &[u8]| {
        let dir = common::afm(&afm, raw);
        let image = AffImage::open(dir.path().join("image.afm")).unwrap();
        let mut all = verify_all(&image);
        all.retain(|(name, _)| format::page_number(name).is_some());
        all
    };

    let page = |name: &str, status| (name.to_string(), status);
    assert_eq!(pages(b"ABCDEFGH"), [page("page0", SignatureStatus::Good)]);
    assert_eq!(
        pages(&[b'A'; 2 * 4096 + 1]),
        [
            page("page0", SignatureStatus::Bad),
            page("page1", SignatureStatus::MissingSignature),
            page("page2", SignatureStatus::MissingSignature),
        ]
    );
}

/// `affverify` rejects an image for a page without a signature. The sizes decide the content too.
#[test]
fn a_missing_signature_fails_the_image_for_what_decides_its_content() {
    let missing = SignatureStatus::MissingSignature;
    for name in ["page0", "seg7", "pagesize", "segsize", "imagesize"] {
        assert!(missing.fails(name), "{name}");
    }
    for name in ["md5", "page007", SIGN256_CERT] {
        assert!(!missing.fails(name), "{name}");
    }
    assert!(!SignatureStatus::Good.fails("page0"));
    assert!(!SignatureStatus::BillOfMaterials.fails("affbom0"));
    assert!(SignatureStatus::Bad.fails("md5"));
    assert!(SignatureStatus::NotDecrypted.fails("md5"));
}

#[test]
fn an_image_that_is_not_signed_has_no_results() {
    let image = common::open(&common::aff1(&[("page0", b"ABCDEFGH", 0)])).unwrap();
    assert_eq!(verify_all(&image), []);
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
        let image = common::open(&common::aff1(segments)).unwrap();
        let mut all = verify_all(&image);
        // Neither of these has a signature here.
        all.retain(|(name, _)| name != "pagesize" && name != SIGN256_CERT);
        all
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

/// A mode 1 signature covers the page that AFFLIB's `af_get_page` returns: the bytes that the
/// segment holds, also when they are fewer than a page in the middle of the image, and the zeros
/// that a ZERO page stands for. AFFLIB 3.7.20's `affverify` accepts both signatures of this image.
#[test]
fn a_mode1_signature_covers_the_page_that_its_segment_holds() {
    let zero_page = format::AF_PAGE_COMPRESSED | format::AF_PAGE_COMP_ALG_ZERO;
    let image_size = common::aff_quad(3 * 4096);
    let certificate = common::aff_fixture("recipient-2048.crt");
    let page0 = common::aff_fixture("page0-2048.sig");
    let page1 = common::aff_fixture("page1-2048.sig");
    let image = |zeros: u32| {
        common::aff1(&[
            ("imagesize", &image_size, 2),
            (SIGN256_CERT, &certificate, 0),
            ("page0", b"ABCDEFGH", 0),
            ("page0/sha256", &page0, AF_SIGNATURE_MODE1),
            ("page1", &zeros.to_be_bytes(), zero_page),
            ("page1/sha256", &page1, AF_SIGNATURE_MODE1),
            ("page2", &[b'q'; 4096], 0),
        ])
    };
    assert_eq!(verify(&image(4096), "page0"), Ok(SignatureStatus::Good));
    assert_eq!(verify(&image(4096), "page1"), Ok(SignatureStatus::Good));
    assert_eq!(verify(&image(4095), "page1"), Ok(SignatureStatus::Bad));
}

/// The size of a page is a field of the file. A signature must not make the parser hold a page of
/// that size, or go over the zeros that the image reads where a page stores little or nothing.
#[test]
fn a_mode1_signature_costs_no_more_than_the_page_that_is_stored() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    let names: Vec<_> = (0..1000).map(|n| format!("page{n}")).collect();
    let signatures: Vec<_> = names.iter().map(|n| format!("{n}/sha256")).collect();
    let image_size = common::aff_quad(u64::MAX);

    let stored = Some(&b"ABCDEFGH"[..]);
    for (page, expected) in [
        (None, SignatureStatus::MissingSegment),
        (stored, SignatureStatus::Bad),
    ] {
        let mut segments: Vec<common::Segment> = vec![
            ("pagesize", b"", u32::MAX),
            ("imagesize", &image_size, 2),
            (SIGN256_CERT, &certificate, 0),
        ];
        for (name, signature) in names.iter().zip(&signatures) {
            segments.extend(page.map(|page| (name.as_str(), page, 0)));
            segments.push((signature.as_str(), &[0; 256], AF_SIGNATURE_MODE1));
        }

        let image = common::open(&common::aff1_file(&segments)).unwrap();
        let mut pages = verify_all(&image);
        pages.retain(|(name, _)| format::page_number(name).is_some());
        assert_eq!(pages.len(), 1000);
        for (name, status) in pages {
            assert_eq!(status, expected, "{name}");
        }
    }
}

/// AFFLIB reads mode 1 as mode 0 when the segment is not a page.
#[test]
fn a_mode1_signature_of_another_segment_covers_the_data_and_the_arg() {
    let image = common::aff1(&[
        (SIGN256_CERT, &common::aff_fixture("recipient-2048.crt"), 0),
        ("hello", b"world", 123),
        (
            "hello/sha256",
            &common::aff_fixture("hello-2048.sig"),
            AF_SIGNATURE_MODE1,
        ),
    ]);
    assert_eq!(verify(&image, "hello"), Ok(SignatureStatus::Good));
}
