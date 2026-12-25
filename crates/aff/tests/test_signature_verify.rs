//! Verifying the signatures of segments.
//!
//! `signed.bin`, `encrypted-signed.bin` and `copied.bin` were signed by AFFLIB. The signatures in the
//! other tests were made with `openssl`, and the tests put the segments together. The tests also sign
//! bills of materials, the lists of segments that AFFLIB adds.

#![cfg(feature = "crypto")]

use aff::format::{self, AF_SIGNATURE_MODE0, AF_SIGNATURE_MODE1, SIGN256_CERT};
use aff::{AffImage, AffOpenOptions, SignatureStatus, Verifier};
use base64ct::{Base64, Encoding as _};
use forensic_image::ReadAt as _;
use rsa::pkcs8::DecodePrivateKey as _;
use sha2::{Digest as _, Sha256};
use std::path::Path;

mod common;

fn verify(image: &[u8], segment: &str) -> Result<SignatureStatus, String> {
    let image = common::open(image).unwrap();
    Verifier::new(&image)
        .verify_segment(segment)
        .map_err(|e| e.to_string())
}

/// The results of an image that are not `Good`.
fn not_good(image: &AffImage) -> Vec<(String, SignatureStatus)> {
    let mut all = verify_all(image);
    all.retain(|(_, status)| *status != SignatureStatus::Good);
    all
}

/// The status of every segment of an image. A check of `page1` against the bill of materials
/// `affbom0` has the name `page1 in affbom0`.
fn verify_all(image: &AffImage) -> Vec<(String, SignatureStatus)> {
    let checked = checks(image).into_iter();
    checked
        .map(|(name, status)| (name, status.unwrap()))
        .collect()
}

/// [`verify_all`] for an image with segments that cannot be checked: each of those has its error.
fn checks(image: &AffImage) -> Vec<(String, Result<SignatureStatus, String>)> {
    let named = Verifier::new(image).verify_all().unwrap().map(|check| {
        let name = match check.bill {
            Some(bill) => format!("{} in {bill}", check.segment),
            None => check.segment,
        };
        (name, check.status.map_err(|e| common::message(&e)))
    });
    named.collect()
}

/// The results of an image that are errors, and those that are other statuses than `Good`.
type ErrorsAndNotGood = (Vec<(String, String)>, Vec<(String, SignatureStatus)>);

fn errors_and_not_good(image: &AffImage) -> ErrorsAndNotGood {
    let (mut errors, mut not_good) = (Vec::new(), Vec::new());
    for (name, status) in checks(image) {
        match status {
            Err(error) => errors.push((name, error)),
            Ok(SignatureStatus::Good) => {}
            Ok(status) => not_good.push((name, status)),
        }
    }
    (errors, not_good)
}

/// Tells whether the check went on to the last segment of `signed.bin`.
fn reaches_the_last_segment(image: &AffImage) -> bool {
    checks(image).last() == Some(&("sha1".to_string(), Ok(SignatureStatus::Good)))
}

/// Expected results.
fn results(expected: &[(&str, SignatureStatus)]) -> Vec<(String, SignatureStatus)> {
    let owned = expected
        .iter()
        .map(|(name, status)| (name.to_string(), *status));
    owned.collect()
}

/// The hash of a segment in a bill of materials.
fn sha256(name: &str, arg: u32, data: &[u8]) -> [u8; 32] {
    let hash = Sha256::new()
        .chain_update(name)
        .chain_update([0])
        .chain_update(arg.to_be_bytes());
    hash.chain_update(data).finalize().into()
}

/// A bill of materials as AFFLIB writes it, with these lines for its list, signed by
/// `recipient-<bits>`.
fn bill_with_list(bits: u32, list: &str) -> Vec<u8> {
    let certificate = common::aff_fixture(&format!("recipient-{bits}.crt"));
    bill_with_certificate(bits, &certificate, list)
}

/// [`bill_with_list`] with any certificate.
fn bill_with_certificate(bits: u32, certificate: &[u8], list: &str) -> Vec<u8> {
    let certificate = std::str::from_utf8(certificate).unwrap();
    let text = format!(
        "<affbom version=\"1\">\n  <date type='ISO 8601'>2026-12-25T05:42:53</date>\n  \
         <program>afcopy</program>\n  <signingcertificate>\n{certificate}  </signingcertificate>\n  \
         <affsegments>\n{list}</affsegments>\n</affbom>\n"
    );
    let key = common::aff_fixture(&format!("recipient-{bits}.key"));
    let key = rsa::PrivateKey::from_pkcs8_pem(std::str::from_utf8(&key).unwrap()).unwrap();
    let signature = key.pkcs1v15_sign::<Sha256>(text.as_bytes()).unwrap();

    let mut bill = text.into_bytes();
    for line in Base64::encode_string(&signature).as_bytes().chunks(64) {
        bill.extend_from_slice(line);
        bill.push(b'\n');
    }
    bill
}

/// A bill of materials that lists segments: the name, the mode, and the hash of each.
fn bill(bits: u32, entries: &[(&str, u32, [u8; 32])]) -> Vec<u8> {
    let line = |(name, mode, hash): &(&str, u32, [u8; 32])| {
        let hash = Base64::encode_string(hash);
        format!(
            "<segmenthash segname='{name}' sigmode='{mode}' alg='sha256'>\n{hash}\n</segmenthash>\n"
        )
    };
    bill_with_list(bits, &entries.iter().map(line).collect::<String>())
}

/// The results that are not `Good` of `signed.bin` without some segments and with others.
fn not_good_in_signed(
    removed: &[&str],
    added: &[common::Segment],
) -> Vec<(String, SignatureStatus)> {
    not_good(&common::open(&common::signed_with(removed, added)).unwrap())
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

/// `affverify` accepts both images.
///
/// In the encrypted image AFFLIB also signed the encrypted form of some segments, over memory that
/// it had already freed. Those signatures do not fit, and `affverify` does not look at them.
#[test]
fn verifies_an_image_signed_by_afflib() {
    let mut opts = AffOpenOptions::new();
    for (name, passphrase) in [
        ("signed.bin", None),
        ("encrypted-signed.bin", Some("password")),
    ] {
        opts.passphrase = passphrase.map(str::to_string);
        let image = opts.open(common::aff_fixture_path(name)).unwrap();
        assert_eq!(not_good(&image), [], "{name}");

        let all = verify_all(&image);
        for segment in [
            "page0",
            "page1",
            "page2",
            "imagesize",
            "cert-sha256",
            "parity0",
            "affbom0",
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

/// [`signed_afd`] with a third file, which has only this segment.
fn signed_afd_with_file(segment: common::Segment) -> tempfile::TempDir {
    let dir = signed_afd(&[]);
    let third = dir.path().join("file_002.aff");
    std::fs::write(third, common::aff1(&[segment])).unwrap();
    dir
}

fn not_good_in_afd(added: &[common::Segment]) -> Vec<(String, SignatureStatus)> {
    not_good_in_dir(signed_afd(added).path())
}

/// The results of an AFD directory that are not `Good`.
fn not_good_in_dir(dir: &Path) -> Vec<(String, SignatureStatus)> {
    not_good(&AffImage::open(dir).unwrap())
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
        let mut bad = vec![(changed.0, SignatureStatus::Bad)];
        let listed = format!("{} in affbom0", changed.0);
        // AFFLIB does not list the certificate in the first bill of materials.
        if changed.0 != SIGN256_CERT {
            bad.push((&listed, SignatureStatus::Bad));
        }
        assert_eq!(not_good_in_afd(&[changed]), results(&bad));
    }
}

/// `affverify` accepts an image that lost a page and its signature: no signature that is left says
/// anything about the page. The signed list of segments does.
#[test]
fn a_segment_deleted_with_its_signature_is_reported() {
    for deleted in ["page1", "page2", "imagesize", "md5"] {
        assert_eq!(
            not_good_in_signed(&[deleted, &format!("{deleted}/sha256")], &[]),
            results(&[(
                &format!("{deleted} in affbom0"),
                SignatureStatus::MissingSegment
            )])
        );
    }

    let dir = signed_afd(&[]);
    for file in ["file_000.aff", "file_001.aff"] {
        let path = dir.path().join(file);
        let file = std::fs::read(&path).unwrap();
        let mut segments = common::aff1_segments(&file);
        segments.retain(|(name, ..)| !name.starts_with("page1"));
        std::fs::write(&path, common::aff1_file(&segments)).unwrap();
    }
    assert_eq!(
        not_good_in_dir(dir.path()),
        results(&[("page1 in affbom0", SignatureStatus::MissingSegment)])
    );
}

/// The list must not go unnoticed itself, and another person's list does not replace it: whoever
/// deletes a page can make one.
#[test]
fn an_image_without_a_bill_of_materials_by_its_own_signer_is_reported() {
    let no_bill = (SIGN256_CERT, SignatureStatus::NoBillOfMaterials);
    assert_eq!(not_good_in_signed(&["affbom0"], &[]), results(&[no_bill]));

    let other = bill(4096, &[]);
    assert_eq!(
        not_good_in_signed(&["affbom0"], &[("affbom0", &other, 0)]),
        results(&[no_bill, ("affbom0", SignatureStatus::OtherSigner)])
    );

    // Each file of an AFD directory can have its own `affbom0`.
    let dir = signed_afd_with_file(("affbom0", &other, 0));
    assert_eq!(
        not_good_in_dir(dir.path()),
        results(&[("affbom0", SignatureStatus::OtherSigner)])
    );
}

/// `affcopy -k` adds a second bill of materials, by the person who copies. It gives the hash of a
/// compressed page with the arg of its segment, where `affsign` and the signature have 0.
#[test]
fn verifies_a_copy_that_another_person_signed() {
    let copied = common::aff_fixture("copied.bin");
    let other = ("affbom1", SignatureStatus::OtherSigner);
    assert_eq!(not_good(&common::open(&copied).unwrap()), results(&[other]));

    let mut segments = common::aff1_segments(&copied);
    segments.retain(|(name, ..)| !name.starts_with("page1"));
    assert_eq!(
        not_good(&common::open(&common::aff1_file(&segments)).unwrap()),
        results(&[
            other,
            ("page1 in affbom0", SignatureStatus::MissingSegment),
            ("page1 in affbom1", SignatureStatus::MissingSegment),
            ("page1/sha256 in affbom1", SignatureStatus::MissingSegment),
        ])
    );
}

/// The copy can be compressed in another way than the image it was made from.
#[test]
fn a_listed_page_can_have_the_arg_of_any_compression() {
    let certificate = common::aff_fixture("recipient-2048.crt");
    let signature = common::aff_fixture("page0-2048.sig");
    let page = common::zlib(b"ABCDEFGH");
    let check_stored = |stored_arg, mode, hash| {
        let bill = bill(2048, &[("page0", mode, hash)]);
        let image = common::aff1(&[
            (SIGN256_CERT, &certificate, 0),
            ("affbom0", &bill, 0),
            ("page0", &page, stored_arg),
            ("page0/sha256", &signature, AF_SIGNATURE_MODE1),
        ]);
        let mut all = not_good(&common::open(&image).unwrap());
        all.retain(|(name, _)| name.starts_with("page0"));
        all
    };
    let check = |mode, hash| check_stored(format::AF_PAGE_COMPRESSED, mode, hash);
    for arg in [0, 0x01, 0x03, 0x21, 0x23, 0x31, 0x33] {
        let hash = sha256("page0", arg, b"ABCDEFGH");
        assert_eq!(check(AF_SIGNATURE_MODE1, hash), [], "{arg:#x}");
    }

    let bad = results(&[("page0 in affbom0", SignatureStatus::Bad)]);
    for hash in [
        sha256("page0", 0x01, b"ABCDEFGX"),
        sha256("page0", 0x41, b"ABCDEFGH"),
        sha256("page1", 0x01, b"ABCDEFGH"),
    ] {
        assert_eq!(check(AF_SIGNATURE_MODE1, hash), bad);
    }

    // An arg that AFFLIB does not write fits when the page of the image has it.
    let unusual = format::AF_PAGE_COMPRESSED | 0x04;
    let hash = sha256("page0", unusual, b"ABCDEFGH");
    assert_eq!(check_stored(unusual, AF_SIGNATURE_MODE1, hash), []);
    assert_eq!(check(AF_SIGNATURE_MODE1, hash), bad);

    // In mode 0 the hash covers the segment as it is stored, and its own arg.
    assert_eq!(check(AF_SIGNATURE_MODE0, sha256("page0", 1, &page)), []);
    assert_eq!(check(AF_SIGNATURE_MODE0, sha256("page0", 3, &page)), bad);
    assert_eq!(
        check(2, sha256("page0", 0, b"ABCDEFGH")),
        results(&[("page0 in affbom0", SignatureStatus::UnsupportedMode(2))])
    );
}

/// The list of a bill of materials counts only when its signature is good.
#[test]
fn a_changed_bill_of_materials_is_bad() {
    let signed = common::aff_fixture("signed.bin");
    let segments = common::aff1_segments(&signed);
    let good = segments.iter().find(|s| s.0 == "affbom0").unwrap().1;
    let signed_text = |bill: &[u8]| {
        let end = b"</affbom>\n";
        bill.windows(end.len()).position(|w| w == end).unwrap() + end.len()
    };
    let text = signed_text(good);

    let changed = |part: &[u8]| {
        let mut bill = good.to_vec();
        common::damage(&mut bill, part);
        bill
    };
    let other_certificate = bill(4096, &[]);
    let other_text = signed_text(&other_certificate);
    for bad in [
        changed(b"affbom version"),
        changed(b"BEGIN CERTIFICATE"),
        changed(b"<signingcertificate>"),
        changed(b"page1' sigmode"),
        changed(b"</affbom>"),
        good[..text].to_vec(),
        good[..good.len() - 10].to_vec(),
        [good, b"AAAA"].concat(),
        // The signature of another text.
        [&other_certificate[..other_text], &good[text..]].concat(),
        Vec::new(),
    ] {
        assert_eq!(
            not_good_in_signed(&["affbom0", "page1"], &[("affbom0", &bad, 0)]),
            results(&[
                ("affbom0", SignatureStatus::Bad),
                ("page1", SignatureStatus::MissingSegment)
            ])
        );
    }

    // After `affsign -Z`, which removes the signatures only, `affsign` also signs the old bill.
    let signature = ("affbom0/sha256", &[0; 256][..], AF_SIGNATURE_MODE0);
    assert_eq!(
        not_good_in_signed(&[], &[signature]),
        results(&[("affbom0", SignatureStatus::Bad)])
    );
}

/// Whatever is in the list then was signed, so it may not be skipped. It is the result of that
/// bill, and the other results still come.
#[test]
fn a_signed_list_in_another_form_is_an_error_of_its_bill() {
    let entry = |line: &str, hash: &str, end: &str| format!("{line}\n{hash}\n{end}\n");
    let line = "<segmenthash segname='md5' sigmode='0' alg='sha256'>";
    let hash = Base64::encode_string(&[7; 32]);
    let end = "</segmenthash>";
    let check = |list: &str| {
        let bill = bill_with_list(4096, list);
        let image = common::signed_with(&[], &[("affbom1", &bill, 0)]);
        let image = common::open(&image).unwrap();
        assert!(reaches_the_last_segment(&image));
        errors_and_not_good(&image)
    };

    let other_signer = ("affbom1", SignatureStatus::OtherSigner);
    let bad = ("md5 in affbom1", SignatureStatus::Bad);
    assert_eq!(
        check(&entry(line, &hash, end)),
        (vec![], results(&[other_signer, bad]))
    );
    assert_eq!(check(""), (vec![], results(&[other_signer])));

    let message = "Invalid AFF data: affbom1 does not list its segments in the form that AFFLIB \
                   writes";
    let error = vec![("affbom1".to_string(), message.to_string())];
    for list in [
        entry(&line.replace("sha256", "sha1"), &hash, end),
        entry(&line.replace("'0'", "'x'"), &hash, end),
        entry(&line.replace(" sigmode='0'", ""), &hash, end),
        entry(&line.replace('>', ">\r"), &hash, end),
        entry(line, &hash[1..], end),
        entry(line, &Base64::encode_string(&[7; 31]), end),
        entry(line, &hash, "</segment>"),
        entry(line, &hash, "</segmenthash>\n"),
        format!("{line}\n{hash}\n"),
        "</affsegments>\n".to_string(),
    ] {
        let (errors, statuses) = check(&list);
        assert_eq!(errors, error, "{list}");
        assert_eq!(statuses, [], "{list}");
    }
}

/// This crate verifies with RSA keys only. A bill of materials with another certificate is not
/// `Bad`: its signature was not checked.
#[test]
fn a_bill_of_materials_with_a_certificate_that_cannot_verify_is_an_error_of_its_own() {
    let bill = bill_with_certificate(2048, &common::aff_fixture("ec.crt"), "");
    let image = common::signed_with(&[], &[("affbom1", &bill, 0)]);
    let image = common::open(&image).unwrap();
    let message = "Unsupported: the certificate in affbom1 cannot be used: \
                   not an RSA key (its algorithm is 1.2.840.10045.2.1)";
    let error = ("affbom1".to_string(), message.to_string());
    assert_eq!(errors_and_not_good(&image), (vec![error], vec![]));

    let verifier = Verifier::new(&image);
    let error = verifier.verify_segment("affbom1").unwrap_err();
    assert_eq!(error.to_string(), message);
}

/// A file without `imagesize` gives the end of its last page as the size, also when the image cannot
/// decrypt that page. The image reads the signed copy of the page, and it is longer all the same.
#[test]
fn a_copy_that_is_not_decrypted_in_another_file_of_an_afd_is_reported() {
    let dir = signed_afd_with_file(("page2/aes256", &[0xAB; 4096], 0));
    assert_eq!(AffImage::open(dir.path()).unwrap().len(), 3 * 4096);
    assert_eq!(
        not_good_in_dir(dir.path()),
        results(&[
            ("page2", SignatureStatus::NotDecrypted),
            ("page2 in affbom0", SignatureStatus::NotDecrypted),
        ])
    );

    // One good copy is enough of a segment that AFFLIB does not keep alike in the files.
    let dir = signed_afd_with_file(("badsectors/aes256", &[0xAB; 16], 0));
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
        results(&[
            ("page1", SignatureStatus::MissingSignature),
            ("page1 in affbom0", SignatureStatus::Bad),
        ])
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
fn a_raw_page_without_a_signature_or_past_the_end_is_reported() {
    let full = [b'A'; 4096];
    let list = bill(
        2048,
        &[
            ("page0", AF_SIGNATURE_MODE1, sha256("page0", 0, b"ABCDEFGH")),
            ("page1", AF_SIGNATURE_MODE1, sha256("page1", 0, &full)),
        ],
    );
    let afm = common::aff1(&[
        (format::AF_RAW_IMAGE_FILE_EXTENSION, b"000", 0),
        (SIGN256_CERT, &common::aff_fixture("recipient-2048.crt"), 0),
        ("affbom0", &list, 0),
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
        all.retain(|(name, _)| name.starts_with("page") && name != "pagesize");
        all
    };

    assert_eq!(
        pages(b"ABCDEFGH"),
        results(&[
            ("page0", SignatureStatus::Good),
            ("page1 in affbom0", SignatureStatus::MissingSegment),
        ])
    );
    assert_eq!(
        pages(&[b'A'; 2 * 4096 + 1]),
        results(&[
            ("page0", SignatureStatus::Bad),
            ("page0 in affbom0", SignatureStatus::Bad),
            ("page1", SignatureStatus::MissingSignature),
            ("page2", SignatureStatus::MissingSignature),
        ])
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
    assert!(!SignatureStatus::OtherSigner.fails("affbom1"));
    assert!(SignatureStatus::NoBillOfMaterials.fails(SIGN256_CERT));
    assert!(SignatureStatus::Bad.fails("md5"));
    assert!(SignatureStatus::NotDecrypted.fails("md5"));
}

#[test]
fn an_image_that_is_not_signed_has_no_results() {
    let image = common::open(&common::aff1(&[("page0", b"ABCDEFGH", 0)])).unwrap();
    assert_eq!(verify_all(&image), []);
}

/// A damaged page has the error as its result, and the check of the other segments goes on.
#[test]
fn a_page_that_does_not_decode_is_an_error_of_its_own() {
    let signature = common::aff_fixture("page0-2048.sig");
    let zlib = format::AF_PAGE_COMPRESSED;
    for (page, arg, message) in [
        (&b"not a zlib stream"[..], zlib, "corrupt deflate stream"),
        (
            b"\0\0",
            zlib | format::AF_PAGE_COMP_ALG_ZERO,
            "ZERO-compressed",
        ),
        (
            b"ABCDEFGH",
            zlib | format::AF_PAGE_COMP_ALG_MASK,
            "unsupported",
        ),
    ] {
        let signature = ("page0/sha256", &signature[..], AF_SIGNATURE_MODE1);
        let image = common::signed_with(
            &["page0", "page0/sha256"],
            &[("page0", page, arg), signature],
        );
        let image = common::open(&image).unwrap();

        let (errors, not_good) = errors_and_not_good(&image);
        let names: Vec<_> = errors.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["page0", "page0 in affbom0"]);
        for (_, error) in errors {
            assert!(error.contains(message), "{error}");
        }
        assert_eq!(not_good, []);
        assert!(reaches_the_last_segment(&image));
    }
}

/// So does a segment that does not decrypt.
#[test]
fn a_segment_that_does_not_decrypt_is_an_error_of_its_own() {
    let signed = common::aff_fixture("encrypted-signed.bin");
    let mut opts = AffOpenOptions::new();
    opts.passphrase = Some("password".to_string());
    for damaged in ["affbom0", "page1", "md5"] {
        let stored = format!("{damaged}/aes256");
        let mut segments = common::aff1_segments(&signed);
        let segment = segments.iter_mut().find(|s| s.0 == stored).unwrap();
        segment.1 = &segment.1[..8];
        let file = common::temp_file(&common::aff1_file(&segments));
        let image = opts.open(file.path()).unwrap();

        let (errors, not_good) = errors_and_not_good(&image);
        assert_eq!(errors[0].0, damaged);
        for (name, error) in &errors {
            assert!(name.starts_with(damaged), "{name}");
            assert!(error.contains("encrypted segment"), "{error}");
        }
        assert_eq!(not_good, [], "{damaged}");
        assert!(reaches_the_last_segment(&image));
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
            ("affbom0/aes256", &[0xAB; 16], 0),
            ("hello", b"world", 123),
            ("hello/sha256", &hello, AF_SIGNATURE_MODE0),
        ]),
        results(&[
            ("affbom0", SignatureStatus::NotDecrypted),
            ("hello", SignatureStatus::NotDecrypted),
        ])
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

/// Each segment is checked against the bills that list it, and not against every bill of the
/// image: a file can have any number of segments with the name of a bill.
#[test]
fn many_bills_of_materials_cost_no_more_than_their_number() {
    let names: Vec<_> = (0..60_000).map(|n| format!("affbom{}", n + 1)).collect();
    let bills: Vec<common::Segment> = names.iter().map(|n| (n.as_str(), &b""[..], 0)).collect();
    let image = common::open(&common::signed_with(&[], &bills)).unwrap();

    let not_good = not_good(&image);
    assert_eq!(not_good.len(), 60_000);
    for (name, status) in not_good {
        assert!(name.starts_with("affbom"), "{name}");
        assert_eq!(status, SignatureStatus::Bad, "{name}");
    }
}

/// A bill of materials can list a segment any number of times. A page that does not decode is
/// decoded once, and each line of the list has the error.
#[test]
fn a_damaged_page_is_decoded_once_however_often_it_is_listed() {
    let size = 16 << 20;
    let mut page = common::zlib(&vec![0; size]);
    // The page inflates to its end, and its checksum fails there.
    *page.last_mut().unwrap() ^= 1;
    let lines = 4000;
    let entries: Vec<_> = (0..lines)
        .map(|n| ("page0", AF_SIGNATURE_MODE1, sha256("page0", n, b"")))
        .collect();

    let image = common::aff1(&[
        ("pagesize", b"", size as u32),
        ("imagesize", &common::aff_quad(size as u64), 2),
        (SIGN256_CERT, &common::aff_fixture("recipient-2048.crt"), 0),
        ("affbom0", &bill(2048, &entries), 0),
        ("page0", &page, format::AF_PAGE_COMPRESSED),
    ]);
    let (errors, _) = errors_and_not_good(&common::open(&image).unwrap());
    assert_eq!(errors.len(), lines as usize);
    for (name, error) in errors {
        assert_eq!(name, "page0 in affbom0");
        assert_eq!(error, "I/O error: corrupt deflate stream");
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
