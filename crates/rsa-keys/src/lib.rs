//! Reads RSA private keys, and the RSA public key of an X.509 certificate.
//!
//! The `ntfs` crate uses it for EFS keys, and the `aff` crate for sealed and signed images.

#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

use rsa::pkcs1::{self, RsaPrivateKeyRef, RsaPublicKeyRef};
use rsa::pkcs8::der::{self, Decode, Reader, SliceReader};
use rsa::pkcs8::{ObjectIdentifier, PrivateKeyInfoRef, SubjectPublicKeyInfoRef};
use rsa::{BoxedUint, PrivateKey, PublicKey};
use std::ops::RangeInclusive;
use thiserror::Error;

/// The sizes of an RSA modulus, in bits, that this crate accepts.
///
/// They are the sizes that the Windows cryptographic providers make. The upper limit also bounds
/// the time that a crafted key takes.
pub const MODULUS_BITS: RangeInclusive<usize> = 384..=16384;

/// Why a key could not be read.
#[derive(Debug, Error)]
pub enum Error {
    /// The key is of another kind, such as an elliptic curve key.
    #[error("not an RSA key (its algorithm is {algorithm})")]
    NotRsa {
        /// The object identifier of the key's algorithm.
        algorithm: ObjectIdentifier,
    },

    /// The modulus is outside [`MODULUS_BITS`].
    #[error(
        "unsupported RSA key size: {bits} bits (supported: {} to {})",
        MODULUS_BITS.start(),
        MODULUS_BITS.end()
    )]
    Size {
        /// The size of the modulus in bits, rounded up to a whole byte.
        bits: usize,
    },

    /// The input does not hold a key or a certificate.
    #[error("malformed: {0}")]
    Malformed(#[from] der::Error),

    /// The numbers of the key do not belong together.
    #[error("invalid RSA key: {0}")]
    Invalid(String),
}

/// Reads a private key from DER-encoded PKCS#1 (`RSAPrivateKey`).
pub fn private_key_from_pkcs1(der: &[u8]) -> Result<PrivateKey, Error> {
    let key = RsaPrivateKeyRef::from_der(der)?;
    check_size(key.modulus.as_bytes())?;
    PrivateKey::try_from(key).map_err(|e| Error::Invalid(e.to_string()))
}

/// Reads a private key from DER-encoded PKCS#8 (`PrivateKeyInfo`).
pub fn private_key_from_pkcs8(der: &[u8]) -> Result<PrivateKey, Error> {
    let info = PrivateKeyInfoRef::from_der(der)?;
    check_algorithm(info.algorithm.oid)?;
    private_key_from_pkcs1(info.private_key.as_bytes())
}

/// Reads the public key of a DER-encoded X.509 certificate.
///
/// Nothing else of the certificate is checked.
pub fn public_key_from_certificate(der: &[u8]) -> Result<PublicKey, Error> {
    let info = SliceReader::new(der)?.sequence(|certificate| {
        let info = certificate.sequence(subject_public_key_info)?;
        skip_rest(certificate)?;
        Ok::<_, der::Error>(info)
    })?;
    check_algorithm(info.algorithm.oid)?;

    let key = RsaPublicKeyRef::from_der(info.subject_public_key.raw_bytes())?;
    check_size(key.modulus.as_bytes())?;
    PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(key.modulus.as_bytes()),
        BoxedUint::from_be_slice_vartime(key.public_exponent.as_bytes()),
        MODULUS_BITS,
    )
    .map_err(|e| Error::Invalid(e.to_string()))
}

/// Reads the `SubjectPublicKeyInfo` out of the fields of a `TBSCertificate`.
fn subject_public_key_info<'a>(
    tbs: &mut SliceReader<'a>,
) -> der::Result<SubjectPublicKeyInfoRef<'a>> {
    // version [0] (absent in a v1 certificate), then serialNumber, signature, issuer, validity
    // and subject.
    const VERSION_TAG: u8 = 0xa0;
    let fields_before = if tbs.peek_byte() == Some(VERSION_TAG) {
        6
    } else {
        5
    };
    for _ in 0..fields_before {
        tbs.tlv_bytes()?;
    }
    let info = tbs.decode()?;
    skip_rest(tbs)?;
    Ok(info)
}

fn skip_rest(reader: &mut SliceReader<'_>) -> der::Result<()> {
    let rest = reader.remaining_len();
    reader.drain(rest)
}

fn check_algorithm(algorithm: ObjectIdentifier) -> Result<(), Error> {
    if algorithm == pkcs1::ALGORITHM_OID {
        Ok(())
    } else {
        Err(Error::NotRsa { algorithm })
    }
}

fn check_size(modulus: &[u8]) -> Result<(), Error> {
    let bits = modulus.len() * 8;
    if MODULUS_BITS.contains(&bits) {
        Ok(())
    } else {
        Err(Error::Size { bits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;

    /// Reads a file of `testdata/efs`, which has a `make_fixtures.sh` that says what each one is.
    fn fixture(name: &str) -> Vec<u8> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/efs/");
        std::fs::read(format!("{dir}{name}")).unwrap()
    }

    /// `der` without `part`, whose place is inside the elements that start at `parents`. Each of
    /// those has a length of two bytes, or of one.
    fn without(mut der: Vec<u8>, part: &[u8], parents: &[usize]) -> Vec<u8> {
        let at = der.windows(part.len()).position(|w| w == part).unwrap();
        der.drain(at..at + part.len());
        for &parent in parents {
            let low_byte = parent + if der[parent + 1] == 0x82 { 3 } else { 1 };
            der[low_byte] = der[low_byte].checked_sub(part.len() as u8).unwrap();
        }
        der
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let header = match content.len() {
            0..0x80 => vec![tag, low],
            0x80..0x100 => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [&header, content].concat()
    }

    /// A PKCS#1 private key that is all zeros but for a modulus of this many bytes.
    fn key_with_modulus_of(bytes: usize) -> Vec<u8> {
        let zero = tlv(0x02, &[0]);
        let modulus = tlv(0x02, &vec![0x7f; bytes]);
        tlv(0x30, &[&zero, &modulus, &zero.repeat(7)[..]].concat())
    }

    #[test]
    fn a_certificate_has_the_public_key_of_its_private_key() {
        for (name, size) in [("rsa512", 64), ("a", 128), ("b", 256)] {
            let private = private_key_from_pkcs8(&fixture(&format!("{name}.p8"))).unwrap();
            let public = public_key_from_certificate(&fixture(&format!("{name}.crt"))).unwrap();
            assert_eq!(private.size(), size);
            assert_eq!(private.as_public_key(), &public);
        }
    }

    #[test]
    fn a_certificate_may_break_the_rules_outside_its_key() {
        let a = public_key_from_certificate(&fixture("a.crt")).unwrap();
        let odd_serial = public_key_from_certificate(&fixture("odd-serial.crt")).unwrap();
        assert_eq!(a, odd_serial);

        // A version 1 certificate has no version field.
        let version_1 = without(fixture("a.crt"), &[0xa0, 0x03, 0x02, 0x01, 0x02], &[0, 4]);
        assert_eq!(public_key_from_certificate(&version_1).unwrap(), a);
    }

    #[test]
    fn a_pkcs8_key_may_leave_out_the_empty_parameters() {
        const ALGORITHM: usize = 7;
        let key = without(fixture("a.p8"), &[0x05, 0x00], &[0, ALGORITHM]);
        assert_eq!(
            private_key_from_pkcs8(&key).unwrap(),
            private_key_from_pkcs8(&fixture("a.p8")).unwrap()
        );
    }

    #[test]
    fn names_the_algorithm_of_a_key_that_is_not_rsa() {
        const EC: &str = "not an RSA key (its algorithm is 1.2.840.10045.2.1)";
        let private = private_key_from_pkcs8(&fixture("ec.p8")).unwrap_err();
        assert_eq!(private.to_string(), EC);
        let public = public_key_from_certificate(&fixture("ec.crt")).unwrap_err();
        assert_eq!(public.to_string(), EC);
    }

    #[test]
    fn refuses_sizes_outside_the_limits() {
        for bytes in [47, 2049] {
            let error = private_key_from_pkcs1(&key_with_modulus_of(bytes)).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "unsupported RSA key size: {} bits (supported: 384 to 16384)",
                    bytes * 8
                )
            );
        }
        // Within the limits, the numbers count.
        let error = private_key_from_pkcs1(&key_with_modulus_of(48)).unwrap_err();
        assert!(matches!(error, Error::Invalid(_)), "{error}");
    }

    #[test]
    fn refuses_numbers_that_do_not_belong_together() {
        let mut key = fixture("a.p8");
        // Inside the modulus.
        key[60] ^= 1;
        let error = private_key_from_pkcs8(&key).unwrap_err();
        assert!(matches!(error, Error::Invalid(_)), "{error}");
    }
}
