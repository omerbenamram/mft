//! Loading EFS keys from PKCS#12 (`.pfx`) files.
//!
//! The files in `testdata/efs` come from OpenSSL and NSS (`make_fixtures.sh` there), and three more
//! are Windows exports inside an NTFS image. The files that no program writes are put together here
//! from the same keys and certificates, by hand, so that nothing under test makes its own input.

use ntfs::image::EwfImage;
use ntfs::ntfs::efs::{EfsFekDecryptor, EfsMetadataV1, EfsRsaKeyBag, KeyListEntry};
use ntfs::ntfs::{FileSystem, Volume};
use std::path::PathBuf;
use std::sync::Arc;

mod common;

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/efs")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The thumbprint of a certificate in `testdata/efs`, as OpenSSL computes it.
fn thumbprint(name: &str) -> [u8; 20] {
    let list = String::from_utf8(fixture("thumbprints.txt")).unwrap();
    let hex = list
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap();
    hex::decode(hex).unwrap().try_into().unwrap()
}

/// The size in bytes and the thumbprint of each key.
type Keys = Vec<(usize, Option<[u8; 20]>)>;

fn load(pfx: &[u8], password: &str) -> Result<Keys, String> {
    use rsa::traits::PublicKeyParts;
    EfsRsaKeyBag::from_pkcs12_der(pfx, Some(password))
        .map(|bag| {
            bag.iter_with_thumbprints()
                .map(|(rsa, thumbprint)| (rsa.size(), thumbprint))
                .collect()
        })
        .map_err(|e| e.to_string())
}

fn assert_refused(pfx: &[u8], expected: &str) {
    let error = load(pfx, "password").unwrap_err();
    assert!(error.contains(expected), "{expected:?} not in {error:?}");
}

/// Writes the parts of a PKCS#12 file in DER.
mod der {
    pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let mut out = vec![tag];
        match content.len() {
            len @ 0..0x80 => out.push(len as u8),
            len => {
                out.push(0x84);
                out.extend((len as u32).to_be_bytes());
                // DER wants the shortest length.
                while out[2] == 0 {
                    out.remove(2);
                    out[1] -= 1;
                }
            }
        }
        out.extend(content);
        out
    }

    pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, parts)
    }

    pub fn octets(content: &[u8]) -> Vec<u8> {
        tlv(0x04, &[content])
    }

    pub fn explicit(content: &[u8]) -> Vec<u8> {
        tlv(0xa0, &[content])
    }

    pub fn int(n: u64) -> Vec<u8> {
        let mut bytes = n.to_be_bytes().to_vec();
        bytes.insert(0, 0);
        while bytes.len() > 1 && bytes[0] == 0 && bytes[1] < 0x80 {
            bytes.remove(0);
        }
        tlv(0x02, &[&bytes])
    }

    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u32> = dotted.split('.').map(|arc| arc.parse().unwrap()).collect();
        let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut bytes = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                bytes.insert(0, 0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            content.extend(bytes);
        }
        tlv(0x06, &[&content])
    }

    /// An `AlgorithmIdentifier`.
    pub fn algorithm(dotted: &str, parameters: &[u8]) -> Vec<u8> {
        seq(&[&oid(dotted), parameters])
    }
}
use der::{algorithm, explicit, int, octets, oid, seq, tlv};

const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const PBE_SHA1_RC4_128: &str = "1.2.840.113549.1.12.1.1";
const PBE_SHA1_3DES: &str = "1.2.840.113549.1.12.1.3";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const SCRYPT: &str = "1.3.6.1.4.1.11591.4.11";
const AES_256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const SHA1: &str = "1.3.14.3.2.26";

fn bag(bag_type: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(bag_type), &explicit(value)])
}

fn key_bag(name: &str) -> Vec<u8> {
    bag(KEY_BAG, &fixture(&format!("{name}.p8")))
}

fn cert_bag(name: &str) -> Vec<u8> {
    let value = explicit(&octets(&fixture(&format!("{name}.crt"))));
    bag(CERT_BAG, &seq(&[&oid("1.2.840.113549.1.9.22.1"), &value]))
}

fn data(content: &[u8]) -> Vec<u8> {
    seq(&[&oid(DATA), &explicit(&octets(content))])
}

/// A file of these `ContentInfo`s, with the `MacData` that `mac` may hold.
fn pfx_of(contents: &[&[u8]], mac: &[u8]) -> Vec<u8> {
    seq(&[&int(3), &data(&seq(contents)), mac])
}

/// A file with these bags in the clear and without a MAC.
fn plain_pfx(bags: &[&[u8]]) -> Vec<u8> {
    pfx_of(&[&data(&seq(bags))], &[])
}

/// A file whose only key says that it is encrypted with `algorithm`.
fn encrypted_key_pfx(algorithm: &[u8]) -> Vec<u8> {
    let key = seq(&[algorithm, &octets(&[0; 64])]);
    plain_pfx(&[&bag(SHROUDED_KEY_BAG, &key)])
}

fn mac(algorithm_id: &[u8], iterations: u64) -> Vec<u8> {
    let digest = seq(&[algorithm_id, &octets(&[0; 20])]);
    seq(&[&digest, &octets(b"saltsalt"), &int(iterations)])
}

fn pbkdf2(iterations: u64) -> Vec<u8> {
    algorithm(PBKDF2, &seq(&[&octets(b"saltsalt"), &int(iterations)]))
}

fn pbes2(key_derivation: &[u8]) -> Vec<u8> {
    let cipher = algorithm(AES_256_CBC, &octets(&[0; 16]));
    algorithm(PBES2, &seq(&[key_derivation, &cipher]))
}

#[test]
fn loads_windows_exports() {
    let image = common::ntfs_fixture_path("ntfs1-gen2.E01");
    if !common::ensure_fixture(&image) {
        return;
    }
    let volume = Volume::open(Arc::new(EwfImage::open(image).unwrap()), 0).unwrap();
    let fs = FileSystem::new(volume);

    let expected = hex::decode("391e9053dbaefa435bd70c578bf78cc297299ea0").unwrap();
    let expected = vec![(128, Some(expected.try_into().unwrap()))];
    for (entry, password) in [(43, ""), (44, "password"), (45, "password")] {
        let pfx = fs.read_file_default_stream(entry).unwrap();
        assert_eq!(load(&pfx, password), Ok(expected.clone()), "entry {entry}");
    }
}

#[test]
fn loads_each_encryption_scheme_and_mac() {
    let expected = vec![(128, Some(thumbprint("a")))];
    for (name, password) in [
        ("legacy", "password"),
        ("rc2-128", "password"),
        ("2des", "password"),
        ("rc4", "password"),
        ("rc4-40", "password"),
        ("pbes2", "password"),
        ("pbes2-sha384", "password"),
        ("pbes2-sha512", "password"),
        ("no-mac", "password"),
        ("empty-password", ""),
        ("empty-password-legacy", ""),
        ("unicode-password", "p\u{e4}ss\u{20ac}\u{1f511}"),
        ("unicode-password-legacy", "p\u{e4}ss\u{20ac}\u{1f511}"),
    ] {
        let pfx = fixture(&format!("{name}.pfx"));
        assert_eq!(load(&pfx, password), Ok(expected.clone()), "{name}");
    }
}

/// NSS writes indefinite lengths, and octet strings in pieces. It encrypts with AES, or with RC4
/// when asked.
#[test]
fn loads_ber_from_nss() {
    for name in ["nss.pfx", "nss-rc4.pfx"] {
        assert_eq!(
            load(&fixture(name), "password"),
            Ok(vec![(128, Some(thumbprint("a")))]),
            "{name}"
        );
    }
}

#[test]
fn a_missing_password_is_an_empty_one() {
    let bag = EfsRsaKeyBag::from_pkcs12_der(&fixture("empty-password.pfx"), None).unwrap();
    assert_eq!(bag.iter().count(), 1);
}

#[test]
fn pbkdf2_without_a_stated_function_uses_hmac_sha1() {
    let key = bag(SHROUDED_KEY_BAG, &fixture("a-prf-sha1.p8"));
    let pfx = plain_pfx(&[&key, &cert_bag("a")]);
    assert_eq!(
        load(&pfx, "password"),
        Ok(vec![(128, Some(thumbprint("a")))])
    );
}

#[test]
fn loads_a_512_bit_key() {
    assert_eq!(
        load(&fixture("rsa512.pfx"), "password"),
        Ok(vec![(64, Some(thumbprint("rsa512")))])
    );
}

#[test]
fn a_key_without_a_certificate_has_no_thumbprint() {
    assert_eq!(
        load(&fixture("no-cert.pfx"), "password"),
        Ok(vec![(128, None)])
    );
}

#[test]
fn iter_matching_thumbprint_filters_keys() {
    let bag = EfsRsaKeyBag::from_pkcs12_der(&fixture("pbes2.pfx"), Some("password")).unwrap();
    assert_eq!(bag.iter_matching_thumbprint(&thumbprint("a")).count(), 1);
    assert_eq!(bag.iter_matching_thumbprint(&[0u8; 20]).count(), 0);
}

#[test]
fn each_key_gets_its_own_certificate() {
    // The certificates are in the other order, one of them belongs to no key, and key `b` has only
    // a certificate of another key.
    let pfx = plain_pfx(&[
        &cert_bag("ec"),
        &cert_bag("rsa512"),
        &cert_bag("a"),
        &key_bag("a"),
        &key_bag("b"),
        &key_bag("rsa512"),
    ]);
    assert_eq!(
        load(&pfx, ""),
        Ok(vec![
            (128, Some(thumbprint("a"))),
            (256, None),
            (64, Some(thumbprint("rsa512"))),
        ])
    );
}

/// Only the public key of a certificate matters. This one has a serial number that is negative and
/// too long.
#[test]
fn a_certificate_that_breaks_the_rules_still_counts() {
    let pfx = plain_pfx(&[&key_bag("a"), &cert_bag("odd-serial")]);
    assert_eq!(
        load(&pfx, ""),
        Ok(vec![(128, Some(thumbprint("odd-serial")))])
    );
}

#[test]
fn a_key_that_is_not_rsa_does_not_hide_an_rsa_key() {
    assert_refused(
        &fixture("ec.pfx"),
        "not usable as RSA: not an RSA key (its algorithm is 1.2.840.10045.2.1)",
    );
    let pfx = plain_pfx(&[&key_bag("ec"), &key_bag("a"), &cert_bag("a")]);
    assert_eq!(load(&pfx, ""), Ok(vec![(128, Some(thumbprint("a")))]));
}

/// A tool shows these to its user: without them, a key that was left out only looks absent.
#[test]
fn says_what_it_left_out_and_why() {
    const EC: &str = "not an RSA key (its algorithm is 1.2.840.10045.2.1)";
    let all_usable = plain_pfx(&[&key_bag("a"), &cert_bag("a")]);
    let keys = EfsRsaKeyBag::from_pkcs12_der(&all_usable, None).unwrap();
    assert!(keys.skipped().is_empty());

    // pbeWithMD5AndDES-CBC of PKCS#5 version 1.
    let pbes1 = seq(&[&octets(b"saltsalt"), &int(1)]);
    let pbes1_key = seq(&[
        &algorithm("1.2.840.113549.1.5.3", &pbes1),
        &octets(&[0; 64]),
    ]);
    let pfx = plain_pfx(&[
        &key_bag("ec"),
        &bag(SHROUDED_KEY_BAG, &pbes1_key),
        &key_bag("a"),
        &cert_bag("ec"),
    ]);
    let keys = EfsRsaKeyBag::from_pkcs12_der(&pfx, None).unwrap();
    assert_eq!(
        keys.skipped(),
        [
            format!("a certificate: {EC}"),
            format!("a private key: Unsupported: PKCS#12 private key is not usable as RSA: {EC}"),
            "a private key: Unsupported: PKCS#12/PFX with the encryption algorithm \
             1.2.840.113549.1.5.3"
                .to_string(),
        ]
    );

    // The one key that loaded has no certificate, so no file names it. The error says what else
    // the file held.
    let metadata = EfsMetadataV1 {
        length: 0,
        efs_version: 2,
        efs_id: [0; 16],
        efs_hash: [0; 16],
        ddf: vec![KeyListEntry {
            length: 0,
            public_key_info_offset: 0,
            encrypted_fek_length: 128,
            encrypted_fek_offset: 0,
            flags: 0,
            encrypted_fek: vec![0; 128],
            cert_thumbprint_sha1: Some(thumbprint("a")),
            owner_hint_sid: None,
            cert_container_name: None,
            cert_provider_name: None,
            cert_display_name: None,
        }],
        drf: Vec::new(),
    };
    let error = EfsFekDecryptor::from_metadata_v1(&metadata, &keys).unwrap_err();
    let expected = format!(
        "pfx_keys:\n- key[0]: rsa_size=128 cert_thumbprint_sha1=<missing>\n\
         pfx_skipped:\n- a certificate: {EC}\n- a private key: "
    );
    assert!(error.to_string().contains(&expected), "{error}");
}

#[test]
fn a_file_without_keys_is_an_error() {
    assert_refused(&plain_pfx(&[&cert_bag("a")]), "no RSA private keys found");
}

/// Windows does not sort the attributes of a bag, which DER asks for.
#[test]
fn loads_bags_with_unsorted_attributes() {
    let attribute = |id, value: &[u8]| seq(&[&oid(id), &tlv(0x31, &[value])]);
    let local_key_id = attribute("1.2.840.113549.1.9.21", &octets(&[1, 0, 0, 0]));
    let provider = attribute("1.3.6.1.4.1.311.17.1", &tlv(0x1e, &[b"\0M\0S"]));
    assert!(provider > local_key_id);
    let attributes = tlv(0x31, &[&provider, &local_key_id]);
    let key = seq(&[&oid(KEY_BAG), &explicit(&fixture("a.p8")), &attributes]);
    assert_eq!(load(&plain_pfx(&[&key]), ""), Ok(vec![(128, None)]));
}

#[test]
fn loads_bags_inside_bags_to_any_depth() {
    let mut nested = seq(&[&key_bag("a"), &cert_bag("a")]);
    for _ in 0..2_000 {
        nested = seq(&[&bag(SAFE_CONTENTS_BAG, &nested)]);
    }
    assert_eq!(
        load(&pfx_of(&[&data(&nested)], &[]), ""),
        Ok(vec![(128, Some(thumbprint("a")))])
    );
}

/// The same depth in indefinite lengths, whose ends can only be found by reading everything inside.
#[test]
fn refuses_indefinite_lengths_that_nest_too_deep() {
    let mut nested = seq(&[&key_bag("a")]);
    for _ in 0..2_000 {
        let bag = [&oid(SAFE_CONTENTS_BAG)[..], &[0xa0, 0x80], &nested, &[0; 2]].concat();
        nested = [&[0x30, 0x80, 0x30, 0x80][..], &bag, &[0; 4]].concat();
    }
    assert_refused(&pfx_of(&[&data(&nested)], &[]), "malformed");
}

#[test]
fn a_wrong_password_is_named_as_such() {
    for name in ["legacy", "pbes2", "no-mac", "empty-password"] {
        for password in ["wrong", "PASSWORD"] {
            let error = load(&fixture(&format!("{name}.pfx")), password).unwrap_err();
            assert!(error.contains("wrong password"), "{name}: {error}");
        }
    }
    let error = load(&fixture("legacy.pfx"), "").unwrap_err();
    assert!(error.contains("wrong password"), "{error}");

    // RC4 has no padding. In a file without a MAC, only what the data decrypts to can tell.
    let rc4 = algorithm(PBE_SHA1_RC4_128, &seq(&[&octets(b"saltsalt"), &int(1)]));
    assert_refused(&encrypted_key_pfx(&rc4), "wrong password");
}

#[test]
fn names_what_it_does_not_support() {
    let scrypt = seq(&[
        &octets(b"saltsalt"),
        &int(1 << 40), // would take 128 TiB of memory
        &int(1),
        &int(1),
    ]);
    assert_refused(
        &encrypted_key_pfx(&pbes2(&algorithm(SCRYPT, &scrypt))),
        "scrypt",
    );

    let pbmac1 = algorithm("1.2.840.113549.1.5.14", &seq(&[]));
    let safe = data(&seq(&[&key_bag("a")]));
    assert_refused(&pfx_of(&[&safe], &mac(&pbmac1, 1)), "PBMAC1");

    let enveloped = seq(&[&oid("1.2.840.113549.1.7.3"), &explicit(&seq(&[]))]);
    assert_refused(&pfx_of(&[&enveloped], &[]), "public key (envelopedData)");
    let signed = seq(&[&oid("1.2.840.113549.1.7.2"), &explicit(&seq(&[]))]);
    assert_refused(&seq(&[&int(3), &signed]), "public key (signedData)");

    // pbeWithMD5AndDES-CBC of PKCS#5 version 1.
    let pbes1 = seq(&[&octets(b"saltsalt"), &int(1)]);
    assert_refused(
        &encrypted_key_pfx(&algorithm("1.2.840.113549.1.5.3", &pbes1)),
        "encryption algorithm 1.2.840.113549.1.5.3",
    );
}

#[test]
fn refuses_too_many_iterations_before_running_them() {
    for iterations in [10_000_001, u64::from(u32::MAX) + 2, u64::MAX >> 1] {
        let expected = format!("{iterations} is too high (the limit is 10000000)");

        let safe = data(&seq(&[&key_bag("a")]));
        let mac = mac(&algorithm(SHA1, &[]), iterations);
        assert_refused(&pfx_of(&[&safe], &mac), &expected);

        let pbe = seq(&[&octets(b"saltsalt"), &int(iterations)]);
        let pbe = algorithm(PBE_SHA1_3DES, &pbe);
        assert_refused(&encrypted_key_pfx(&pbe), &expected);

        assert_refused(&encrypted_key_pfx(&pbes2(&pbkdf2(iterations))), &expected);
    }
    assert_refused(&encrypted_key_pfx(&pbes2(&pbkdf2(0))), "count is zero");
}

/// The lengths of an initialization vector and of a key come from the file too.
#[test]
fn refuses_lengths_that_do_not_fit_the_cipher() {
    let short_iv = algorithm("1.2.840.113549.3.7", &octets(&[0; 4]));
    let pbes2_with = |kdf: &[u8], cipher: &[u8]| algorithm(PBES2, &seq(&[kdf, cipher]));
    assert_refused(
        &encrypted_key_pfx(&pbes2_with(&pbkdf2(1), &short_iv)),
        "initialization vector",
    );

    let long_key = seq(&[&octets(b"saltsalt"), &int(1), &int(u32::MAX.into())]);
    assert_refused(
        &encrypted_key_pfx(&pbes2(&algorithm(PBKDF2, &long_key))),
        "key length",
    );
}

#[test]
fn encrypted_contents_without_data_are_an_error() {
    let pbe = algorithm(PBE_SHA1_3DES, &seq(&[&octets(b"saltsalt"), &int(1)]));
    let content = seq(&[&oid(DATA), &pbe]);
    let encrypted = explicit(&seq(&[&int(0), &content]));
    let safe = seq(&[&oid(ENCRYPTED_DATA), &encrypted]);
    assert_refused(&pfx_of(&[&safe], &[]), "encrypted data is missing");
}

/// No damage may make the parser panic.
#[test]
fn survives_damaged_files() {
    let plain = plain_pfx(&[&key_bag("rsa512"), &cert_bag("rsa512")]);

    // The same in the form that NSS writes: indefinite lengths, and octet strings in pieces.
    let safes = seq(&[&data(&seq(&[&key_bag("rsa512"), &cert_bag("rsa512")]))]);
    let (first, second) = safes.split_at(100);
    let indefinite = |tag, content: &[u8]| [&[tag, 0x80], content, &[0, 0]].concat();
    let pieces = indefinite(0x24, &[octets(first), octets(second)].concat());
    let content = [oid(DATA), indefinite(0xa0, &pieces)].concat();
    let ber = indefinite(0x30, &[int(3), indefinite(0x30, &content)].concat());
    assert_eq!(load(&ber, ""), load(&plain, ""));

    for (name, pfx) in [
        ("fast", fixture("fast.pfx")),
        ("fast-legacy", fixture("fast-legacy.pfx")),
        ("plain", plain),
        ("ber", ber),
    ] {
        assert!(load(&pfx, "password").is_ok(), "{name}");
        for i in 0..pfx.len() {
            assert!(load(&pfx[..i], "password").is_err(), "{name} cut to {i}");
            for bit in [0x01, 0x20, 0x80] {
                let mut damaged = pfx.clone();
                damaged[i] ^= bit;
                let _ = load(&damaged, "password");
            }
        }
    }
}
