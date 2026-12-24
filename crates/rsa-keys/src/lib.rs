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
        /// The size of the modulus in bits.
        bits: usize,
    },

    /// The key has more than two primes.
    #[error("unsupported RSA key: it has more than two primes")]
    MultiPrime,

    /// The input does not hold a key or a certificate.
    #[error("malformed: {0}")]
    Malformed(#[from] der::Error),

    /// The numbers of the key do not belong together.
    #[error("invalid RSA key: {0}")]
    Invalid(String),
}

impl Error {
    /// Whether the input is a well-formed key of a kind that this crate does not read. The other
    /// errors mean that the input is damaged.
    pub fn is_unsupported(&self) -> bool {
        match self {
            Self::NotRsa { .. } | Self::Size { .. } | Self::MultiPrime => true,
            Self::Malformed(_) | Self::Invalid(_) => false,
        }
    }
}

/// Reads a private key from DER-encoded PKCS#1 (`RSAPrivateKey`).
pub fn private_key_from_pkcs1(der: &[u8]) -> Result<PrivateKey, Error> {
    let key = RsaPrivateKeyRef::from_der(der)?;
    check_size(key.modulus.as_bytes())?;
    if key.version() != pkcs1::Version::TwoPrime {
        return Err(Error::MultiPrime);
    }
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

/// `modulus` is the number without leading zero bytes, as `der` gives it.
fn check_size(modulus: &[u8]) -> Result<(), Error> {
    let unused_bits = modulus.first().map_or(0, |byte| byte.leading_zeros());
    let bits = modulus.len() * 8 - unused_bits as usize;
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

    const ZERO: [u8; 3] = [0x02, 0x01, 0x00];

    /// The INTEGER of a modulus of this many bits, all of them set.
    fn modulus_of(bits: usize) -> Vec<u8> {
        let mut number = vec![0xff; bits.div_ceil(8)];
        number[0] >>= number.len() * 8 - bits;
        if bits.is_multiple_of(8) {
            // Without this byte the number would be negative.
            number.insert(0, 0);
        }
        tlv(0x02, &number)
    }

    /// A PKCS#1 private key that is all zeros but for a modulus of this many bits.
    fn key_with_modulus_of(bits: usize) -> Vec<u8> {
        tlv(
            0x30,
            &[&ZERO[..], &modulus_of(bits), &ZERO.repeat(7)].concat(),
        )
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
        for bits in [383, 16385] {
            let error = private_key_from_pkcs1(&key_with_modulus_of(bits)).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("unsupported RSA key size: {bits} bits (supported: 384 to 16384)")
            );
            assert!(error.is_unsupported());
        }
        // Within the limits, the numbers count.
        for bits in [384, 16384] {
            let error = private_key_from_pkcs1(&key_with_modulus_of(bits)).unwrap_err();
            assert!(matches!(error, Error::Invalid(_)), "{error}");
            assert!(!error.is_unsupported());
        }
    }

    /// A certificate and a private key count the bits of a modulus in the same way.
    #[test]
    fn refuses_a_certificate_whose_key_is_too_small() {
        let algorithm = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        let public_key = tlv(0x30, &[modulus_of(383), vec![0x02, 0x01, 0x03]].concat());
        let info = tlv(
            0x30,
            &[
                tlv(0x30, &algorithm),
                tlv(0x03, &[&[0][..], &public_key].concat()),
            ]
            .concat(),
        );
        // serialNumber, signature, issuer, validity and subject can be anything.
        let tbs = tlv(0x30, &[&ZERO.repeat(5)[..], &info].concat());
        let error = public_key_from_certificate(&tlv(0x30, &tbs)).unwrap_err();
        assert!(matches!(error, Error::Size { bits: 383 }), "{error}");
    }

    #[test]
    fn names_a_key_with_more_than_two_primes() {
        let other_primes = tlv(0x30, &tlv(0x30, &ZERO.repeat(3)));
        const MULTI_PRIME: [u8; 3] = [0x02, 0x01, 0x01];
        let key = tlv(
            0x30,
            &[
                &MULTI_PRIME[..],
                &modulus_of(1024),
                &ZERO.repeat(7),
                &other_primes,
            ]
            .concat(),
        );
        let error = private_key_from_pkcs1(&key).unwrap_err();
        assert!(matches!(error, Error::MultiPrime), "{error}");
        assert!(error.is_unsupported());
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
