//! Reads the private keys and certificates out of a PKCS#12 file (RFC 7292).
//!
//! The ciphers, digests and PBKDF2 come from other crates, and `der` reads the ASN.1. The structure
//! of the file is read here, field by field, because the types of the `pkcs12` and `cms` crates
//! refuse BER, which Firefox (NSS) writes: they lose track of an octet string that is stored in
//! pieces. `der` itself reads that form. Without those types, [`derive_key`] would be the only use of
//! `pkcs12`, which brings `cms` and `x509-cert`, so it is here too.

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit, StreamCipher};
use der::asn1::{ContextSpecific, ObjectIdentifier, OctetString};
use der::{Decode, EncodingRules, ErrorKind, Header, Reader, SliceReader, Tag, TagNumber};
use des::{TdesEde2, TdesEde3};
use hmac::digest::Digest;
use hmac::digest::block_api::BlockSizeUser;
use hmac::{EagerHash, Hmac, Mac as _};
use log::debug;
use pbkdf2::pbkdf2_hmac;
use rc2::Rc2;
use rc4::Rc4;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use std::collections::VecDeque;
use thiserror::Error;

/// The highest iteration count that a key derivation in the file may ask for.
///
/// Windows writes 2,000, OpenSSL 2,048 and NSS 600,000. The count sets how long the derivation
/// takes, so a crafted file could otherwise keep the parser busy for hours.
const MAX_ITERATIONS: u64 = 10_000_000;

/// The highest sum of the iteration counts of one file, which can have any number of bags.
const MAX_TOTAL_ITERATIONS: u64 = 10 * MAX_ITERATIONS;

mod oid {
    use der::asn1::ObjectIdentifier;

    const fn oid(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(s)
    }

    pub const DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.1");
    pub const SIGNED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.2");
    pub const ENVELOPED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.3");
    pub const ENCRYPTED_DATA: ObjectIdentifier = oid("1.2.840.113549.1.7.6");

    pub const KEY_BAG: ObjectIdentifier = oid("1.2.840.113549.1.12.10.1.1");
    pub const SHROUDED_KEY_BAG: ObjectIdentifier = oid("1.2.840.113549.1.12.10.1.2");
    pub const CERT_BAG: ObjectIdentifier = oid("1.2.840.113549.1.12.10.1.3");
    pub const SAFE_CONTENTS_BAG: ObjectIdentifier = oid("1.2.840.113549.1.12.10.1.6");
    pub const X509_CERTIFICATE: ObjectIdentifier = oid("1.2.840.113549.1.9.22.1");

    pub const PBE_SHA1_RC4_128: ObjectIdentifier = oid("1.2.840.113549.1.12.1.1");
    pub const PBE_SHA1_RC4_40: ObjectIdentifier = oid("1.2.840.113549.1.12.1.2");
    pub const PBE_SHA1_3DES: ObjectIdentifier = oid("1.2.840.113549.1.12.1.3");
    pub const PBE_SHA1_2DES: ObjectIdentifier = oid("1.2.840.113549.1.12.1.4");
    pub const PBE_SHA1_RC2_128: ObjectIdentifier = oid("1.2.840.113549.1.12.1.5");
    pub const PBE_SHA1_RC2_40: ObjectIdentifier = oid("1.2.840.113549.1.12.1.6");

    pub const PBKDF2: ObjectIdentifier = oid("1.2.840.113549.1.5.12");
    pub const PBES2: ObjectIdentifier = oid("1.2.840.113549.1.5.13");
    pub const PBMAC1: ObjectIdentifier = oid("1.2.840.113549.1.5.14");
    pub const SCRYPT: ObjectIdentifier = oid("1.3.6.1.4.1.11591.4.11");

    pub const DES_EDE3_CBC: ObjectIdentifier = oid("1.2.840.113549.3.7");
    pub const AES_128_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.2");
    pub const AES_192_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.22");
    pub const AES_256_CBC: ObjectIdentifier = oid("2.16.840.1.101.3.4.1.42");

    pub const HMAC_SHA1: ObjectIdentifier = oid("1.2.840.113549.2.7");
    pub const HMAC_SHA224: ObjectIdentifier = oid("1.2.840.113549.2.8");
    pub const HMAC_SHA256: ObjectIdentifier = oid("1.2.840.113549.2.9");
    pub const HMAC_SHA384: ObjectIdentifier = oid("1.2.840.113549.2.10");
    pub const HMAC_SHA512: ObjectIdentifier = oid("1.2.840.113549.2.11");

    pub const SHA1: ObjectIdentifier = oid("1.3.14.3.2.26");
    pub const SHA224: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.4");
    pub const SHA256: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.1");
    pub const SHA384: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.2");
    pub const SHA512: ObjectIdentifier = oid("2.16.840.1.101.3.4.2.3");
}

/// Why a PKCS#12 file, or one key in it, could not be read.
#[derive(Debug, Error)]
pub(super) enum Pkcs12Error {
    #[error("malformed: {0}")]
    Malformed(#[from] der::Error),

    #[error("malformed: {0}")]
    Invalid(&'static str),

    #[error("{0}")]
    Unsupported(String),

    #[error("wrong password, or a damaged file: {0}")]
    WrongPassword(&'static str),

    #[error("an iteration count of {0} is too high (the limit is {MAX_ITERATIONS})")]
    TooManyIterations(u64),

    #[error(
        "the iteration counts of the file add up to more than {MAX_TOTAL_ITERATIONS}, which is the limit"
    )]
    TooManyTotalIterations,
}

type Result<T, E = Pkcs12Error> = std::result::Result<T, E>;

/// What a PKCS#12 file holds, decrypted.
#[derive(Debug, Default)]
pub(super) struct Contents {
    /// Each private key as PKCS#8 `PrivateKeyInfo`, or why it could not be decrypted.
    pub(super) keys: Vec<Result<Vec<u8>>>,
    /// Each X.509 certificate, exactly as stored.
    pub(super) certificates: Vec<Vec<u8>>,
}

/// Reads a PKCS#12 file.
///
/// Like OpenSSL, this takes a file without a MAC, and tries both ways to write an empty password.
pub(super) fn read(pfx: &[u8], password: &str) -> Result<Contents> {
    let (content, mac) = ber(pfx)?.sequence(|r| {
        r.decode::<Element<'_>>()?; // version
        let content = Content::read(r)?;
        let mac = if r.is_finished() {
            None
        } else {
            Some(MacData::read(r)?)
        };
        Ok::<_, Pkcs12Error>((content, mac))
    })?;
    let Content::Data(authenticated_safe) = content else {
        return Err(Pkcs12Error::Invalid(
            "the file's outer content is encrypted",
        ));
    };

    let mut reader = PfxReader {
        password_utf8: password,
        password_utf16: utf16_password(password),
        total_iterations: 0,
        contents: Contents::default(),
    };
    match mac {
        Some(mac) => reader.check_mac(&mac, authenticated_safe.as_bytes())?,
        // Without a MAC nothing tells the two forms of an empty password apart.
        None if password.is_empty() => reader.password_utf16.clear(),
        None => {}
    }

    ber(authenticated_safe.as_bytes())?.sequence(|r| {
        while !r.is_finished() {
            match Content::read(r)? {
                Content::Data(safe) => reader.read_safe(safe.as_bytes())?,
                Content::Encrypted { algorithm, data } => {
                    let safe = reader.decrypt(&algorithm, data.as_bytes())?;
                    reader.read_safe(&safe)?;
                }
            }
        }
        Ok::<_, Pkcs12Error>(())
    })?;
    Ok(reader.contents)
}

/// The password as the PKCS#12 key derivation takes it: UTF-16BE with a terminator.
fn utf16_password(password: &str) -> Vec<u8> {
    password
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_be_bytes)
        .collect()
}

/// An element with its tag and length, for reading later.
struct Element<'a>(&'a [u8]);

impl<'a> Decode<'a> for Element<'a> {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        // `Reader::tlv_bytes` takes the wrong number of bytes when the length is indefinite.
        let mut after_header = reader.clone();
        let header = Header::decode(&mut after_header)?;
        let header_len = (after_header.position() - reader.position())?;
        reader.read_slice((header_len + header.length())?).map(Self)
    }
}

/// What a derived key is for. The number goes into the derivation.
#[derive(Clone, Copy)]
enum Purpose {
    Encryption = 1,
    Iv = 2,
    Mac = 3,
}

/// Derives `len` bytes from a password with the key derivation of RFC 7292 Appendix B.2, which names
/// the variables in the comments.
fn derive_key<D: Digest + BlockSizeUser>(
    password: &[u8],
    salt: &[u8],
    purpose: Purpose,
    iterations: u32,
    len: usize,
) -> Vec<u8> {
    let block_len = D::block_size();
    // I: the salt and then the password, each repeated to fill whole blocks.
    let mut input = Vec::new();
    for part in [salt, password] {
        let filled = part.len().next_multiple_of(block_len);
        input.extend(part.iter().cycle().take(filled));
    }

    let mut key = Vec::new();
    loop {
        // A_i: the digest of D || I, digested again for each further iteration.
        let mut digest = D::new()
            .chain_update(vec![purpose as u8; block_len])
            .chain_update(&input)
            .finalize();
        for _ in 1..iterations {
            digest = D::digest(&digest);
        }
        key.extend_from_slice(&digest);
        if key.len() >= len {
            key.truncate(len);
            return key;
        }

        // Each block I_j becomes I_j + B + 1, as big-endian numbers that wrap. B is A_i repeated to
        // fill a block.
        for block in input.chunks_exact_mut(block_len) {
            let mut carry = 1;
            for (at, byte) in block.iter_mut().enumerate().rev() {
                let sum = u16::from(*byte) + u16::from(digest[at % digest.len()]) + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
        }
    }
}

fn ber(bytes: &[u8]) -> der::Result<SliceReader<'_>> {
    SliceReader::new_with_encoding_rules(bytes, EncodingRules::Ber)
}

/// Reads the value of a mandatory `[0] EXPLICIT` field.
fn explicit<'a, T>(r: &mut SliceReader<'a>) -> der::Result<T>
where
    T: Decode<'a, Error = der::Error>,
{
    const NUMBER: TagNumber = TagNumber(0);
    if let Some(field) = ContextSpecific::decode_explicit(r, NUMBER)? {
        return Ok(field.value);
    }
    let error = ErrorKind::TagUnexpected {
        expected: Some(Tag::ContextSpecific {
            constructed: true,
            number: NUMBER,
        }),
        actual: Tag::peek(r)?,
    };
    Err(r.error(error))
}

fn skip_rest(r: &mut SliceReader<'_>) -> der::Result<()> {
    r.read_slice(r.remaining_len()).map(|_| ())
}

/// A `ContentInfo` that a PKCS#12 file with a password is made of.
enum Content<'a> {
    Data(OctetString),
    Encrypted {
        algorithm: Algorithm<'a>,
        data: OctetString,
    },
}

impl<'a> Content<'a> {
    fn read(r: &mut SliceReader<'a>) -> Result<Self> {
        r.sequence(|r| match r.decode()? {
            oid::DATA => Ok(Self::Data(explicit(r)?)),
            oid::ENCRYPTED_DATA => {
                let Element(encrypted_data) = explicit(r)?;
                ber(encrypted_data)?.sequence(|r| {
                    r.decode::<Element<'_>>()?; // version
                    let content = r.sequence(|r| {
                        r.decode::<Element<'_>>()?; // contentType
                        let algorithm = Algorithm::read(r)?;
                        let data = ContextSpecific::decode_implicit(r, TagNumber(0))?
                            .ok_or(Pkcs12Error::Invalid("encrypted data is missing"))?
                            .value;
                        Ok::<_, Pkcs12Error>(Self::Encrypted { algorithm, data })
                    })?;
                    skip_rest(r)?; // unprotectedAttrs
                    Ok(content)
                })
            }
            oid::ENVELOPED_DATA => Err(Pkcs12Error::Unsupported(
                "contents that are encrypted with a public key (envelopedData)".into(),
            )),
            oid::SIGNED_DATA => Err(Pkcs12Error::Unsupported(
                "contents that are signed with a public key (signedData)".into(),
            )),
            other => Err(Pkcs12Error::Unsupported(format!("content of type {other}"))),
        })
    }
}

/// An `AlgorithmIdentifier`.
struct Algorithm<'a> {
    oid: ObjectIdentifier,
    parameters: Option<Element<'a>>,
}

impl<'a> Algorithm<'a> {
    fn read(r: &mut SliceReader<'a>) -> der::Result<Self> {
        r.sequence(|r| {
            Ok(Self {
                oid: r.decode()?,
                parameters: if r.is_finished() {
                    None
                } else {
                    Some(r.decode()?)
                },
            })
        })
    }

    fn parameters(&self) -> Result<SliceReader<'a>> {
        match self.parameters {
            Some(Element(parameters)) => Ok(ber(parameters)?),
            None => Err(Pkcs12Error::Invalid("an algorithm has no parameters")),
        }
    }
}

struct MacData {
    algorithm: ObjectIdentifier,
    digest: OctetString,
    salt: OctetString,
    iterations: u64,
}

impl MacData {
    fn read(r: &mut SliceReader<'_>) -> der::Result<Self> {
        r.sequence(|r| {
            let (algorithm, digest) =
                r.sequence(|r| Ok::<_, der::Error>((Algorithm::read(r)?.oid, r.decode()?)))?;
            Ok(Self {
                algorithm,
                digest,
                salt: r.decode()?,
                iterations: if r.is_finished() { 1 } else { r.decode()? },
            })
        })
    }

    /// Whether `password` gives the MAC of `content`.
    fn verify<D: EagerHash>(&self, password: &[u8], iterations: u32, content: &[u8]) -> bool {
        let key = derive_key::<D>(
            password,
            self.salt.as_bytes(),
            Purpose::Mac,
            iterations,
            <D as Digest>::output_size(),
        );
        let mut mac = Hmac::<D>::new_from_slice(&key).expect("HMAC takes a key of any length");
        mac.update(content);
        mac.verify_slice(self.digest.as_bytes()).is_ok()
    }
}

struct PfxReader<'p> {
    /// The password for PBES2.
    password_utf8: &'p str,
    /// The password for the MAC and for the encryption schemes of PKCS#12 itself.
    password_utf16: Vec<u8>,
    total_iterations: u64,
    contents: Contents,
}

impl PfxReader<'_> {
    /// Checks an iteration count from the file before anything runs with it.
    fn iterations(&mut self, count: u64) -> Result<u32> {
        if count == 0 {
            return Err(Pkcs12Error::Invalid("an iteration count is zero"));
        }
        if count > MAX_ITERATIONS {
            return Err(Pkcs12Error::TooManyIterations(count));
        }
        self.total_iterations += count;
        if self.total_iterations > MAX_TOTAL_ITERATIONS {
            return Err(Pkcs12Error::TooManyTotalIterations);
        }
        Ok(u32::try_from(count).expect("MAX_ITERATIONS fits in a u32"))
    }

    /// Checks the password against the file's MAC.
    ///
    /// Programs differ in how they write an empty password: as nothing, or as only the terminator.
    /// The MAC tells which, and the rest of the file uses the same form.
    fn check_mac(&mut self, mac: &MacData, content: &[u8]) -> Result<()> {
        let verify = match mac.algorithm {
            oid::SHA1 => MacData::verify::<Sha1>,
            oid::SHA224 => MacData::verify::<Sha224>,
            oid::SHA256 => MacData::verify::<Sha256>,
            oid::SHA384 => MacData::verify::<Sha384>,
            oid::SHA512 => MacData::verify::<Sha512>,
            oid::PBMAC1 => return Err(Pkcs12Error::Unsupported("a PBMAC1 MAC".into())),
            other => {
                return Err(Pkcs12Error::Unsupported(format!(
                    "a MAC with the digest {other}"
                )));
            }
        };
        let iterations = self.iterations(mac.iterations)?;
        if verify(mac, &self.password_utf16, iterations, content) {
            return Ok(());
        }
        if self.password_utf8.is_empty() && verify(mac, &[], iterations, content) {
            self.password_utf16.clear();
            return Ok(());
        }
        Err(Pkcs12Error::WrongPassword("the MAC does not match"))
    }

    /// Collects the keys and certificates of a `SafeContents`.
    fn read_safe(&mut self, safe: &[u8]) -> Result<()> {
        // A bag can hold another SafeContents, to any depth. They queue up here, so that a crafted
        // file cannot overflow the stack.
        let mut queue = VecDeque::from([safe]);
        while let Some(safe_contents) = queue.pop_front() {
            ber(safe_contents)?.sequence(|r| {
                while !r.is_finished() {
                    let (bag_type, Element(value)) = r.sequence(|r| {
                        let bag = (r.decode()?, explicit(r)?);
                        skip_rest(r)?; // bagAttributes
                        Ok::<_, der::Error>(bag)
                    })?;
                    match bag_type {
                        oid::KEY_BAG => self.contents.keys.push(Ok(value.to_vec())),
                        oid::SHROUDED_KEY_BAG => {
                            let key = self.decrypt_key(value);
                            self.contents.keys.push(key);
                        }
                        oid::CERT_BAG => self.contents.certificates.extend(certificate(value)?),
                        oid::SAFE_CONTENTS_BAG => queue.push_back(value),
                        other => debug!("PKCS#12: skipping a bag of type {other}"),
                    }
                }
                Ok::<_, Pkcs12Error>(())
            })?;
        }
        Ok(())
    }

    /// Decrypts an `EncryptedPrivateKeyInfo`.
    fn decrypt_key(&mut self, encrypted: &[u8]) -> Result<Vec<u8>> {
        let (algorithm, data) = ber(encrypted)?
            .sequence(|r| Ok::<_, der::Error>((Algorithm::read(r)?, r.decode::<OctetString>()?)))?;
        self.decrypt(&algorithm, data.as_bytes())
    }

    fn decrypt(&mut self, algorithm: &Algorithm<'_>, data: &[u8]) -> Result<Vec<u8>> {
        let plaintext = match algorithm.oid {
            oid::PBE_SHA1_3DES => self.decrypt_pkcs12_pbe::<TdesEde3>(24, algorithm, data)?,
            oid::PBE_SHA1_2DES => self.decrypt_pkcs12_pbe::<TdesEde2>(16, algorithm, data)?,
            oid::PBE_SHA1_RC2_128 => self.decrypt_pkcs12_pbe::<Rc2>(16, algorithm, data)?,
            oid::PBE_SHA1_RC2_40 => self.decrypt_pkcs12_pbe::<Rc2>(5, algorithm, data)?,
            oid::PBE_SHA1_RC4_128 => self.decrypt_pkcs12_rc4(16, algorithm, data)?,
            oid::PBE_SHA1_RC4_40 => self.decrypt_pkcs12_rc4(5, algorithm, data)?,
            oid::PBES2 => self.decrypt_pbes2(algorithm, data)?,
            other => {
                return Err(Pkcs12Error::Unsupported(format!(
                    "the encryption algorithm {other}"
                )));
            }
        };

        // A wrong password can by chance leave valid padding, RC4 has no padding to check, and a
        // file without a MAC has no other check. Everything that is encrypted in PKCS#12 is a
        // SEQUENCE.
        const SEQUENCE_TAG: u8 = 0x30;
        if plaintext.first() != Some(&SEQUENCE_TAG) {
            return Err(Pkcs12Error::WrongPassword(
                "the decrypted data is not ASN.1",
            ));
        }
        Ok(plaintext)
    }

    /// Reads the salt and the iteration count of one of the schemes of RFC 7292 Appendix C, and
    /// gives the function that derives its key and its IV. They all derive with SHA-1.
    fn pkcs12_pbe_derivation(
        &mut self,
        algorithm: &Algorithm<'_>,
    ) -> Result<impl Fn(Purpose, usize) -> Vec<u8>> {
        let (salt, iterations) = algorithm
            .parameters()?
            .sequence(|r| Ok::<_, der::Error>((r.decode::<OctetString>()?, r.decode()?)))?;
        let iterations = self.iterations(iterations)?;
        let password = &self.password_utf16;
        Ok(move |purpose, len| {
            derive_key::<Sha1>(password, salt.as_bytes(), purpose, iterations, len)
        })
    }

    /// Decrypts with one of the schemes of RFC 7292 Appendix C that use a block cipher in CBC mode.
    fn decrypt_pkcs12_pbe<C>(
        &mut self,
        key_len: usize,
        algorithm: &Algorithm<'_>,
        data: &[u8],
    ) -> Result<Vec<u8>>
    where
        C: BlockCipherDecrypt + KeyInit,
    {
        let derive = self.pkcs12_pbe_derivation(algorithm)?;
        let key = derive(Purpose::Encryption, key_len);
        let iv = derive(Purpose::Iv, C::block_size());
        decrypt_cbc::<C>(&key, &iv, data)
    }

    /// Decrypts with one of the two schemes of RFC 7292 Appendix C that use RC4, which takes no IV
    /// and adds no padding.
    fn decrypt_pkcs12_rc4(
        &mut self,
        key_len: usize,
        algorithm: &Algorithm<'_>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let key = self.pkcs12_pbe_derivation(algorithm)?(Purpose::Encryption, key_len);
        let mut plaintext = data.to_vec();
        Rc4::new_from_slice(&key)
            .expect("RC4 takes a key of 1 to 256 bytes")
            .apply_keystream(&mut plaintext);
        Ok(plaintext)
    }

    /// Decrypts with PBES2 of RFC 8018 and a key from PBKDF2.
    fn decrypt_pbes2(&mut self, algorithm: &Algorithm<'_>, data: &[u8]) -> Result<Vec<u8>> {
        let (kdf, cipher) = algorithm
            .parameters()?
            .sequence(|r| Ok::<_, der::Error>((Algorithm::read(r)?, Algorithm::read(r)?)))?;

        type Decrypt = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>>;
        let (key_len, decrypt): (usize, Decrypt) = match cipher.oid {
            oid::AES_128_CBC => (16, decrypt_cbc::<Aes128>),
            oid::AES_192_CBC => (24, decrypt_cbc::<Aes192>),
            oid::AES_256_CBC => (32, decrypt_cbc::<Aes256>),
            oid::DES_EDE3_CBC => (24, decrypt_cbc::<TdesEde3>),
            other => {
                return Err(Pkcs12Error::Unsupported(format!(
                    "PBES2 encryption with the cipher {other}"
                )));
            }
        };
        let iv: OctetString = cipher.parameters()?.decode()?;

        match kdf.oid {
            oid::PBKDF2 => {}
            // The parameters in the file set how much memory scrypt takes.
            oid::SCRYPT => {
                return Err(Pkcs12Error::Unsupported("a key derived with scrypt".into()));
            }
            other => {
                return Err(Pkcs12Error::Unsupported(format!(
                    "the key derivation {other}"
                )));
            }
        }
        let (salt, iterations, stated_key_len, prf) = kdf.parameters()?.sequence(|r| {
            let salt: OctetString = r.decode()?;
            let iterations = r.decode()?;
            let stated_key_len: Option<u32> = r.decode()?;
            let prf = if r.is_finished() {
                oid::HMAC_SHA1
            } else {
                Algorithm::read(r)?.oid
            };
            Ok::<_, der::Error>((salt, iterations, stated_key_len, prf))
        })?;
        if stated_key_len.is_some_and(|len| usize::try_from(len) != Ok(key_len)) {
            return Err(Pkcs12Error::Invalid(
                "the key length does not fit the cipher",
            ));
        }
        let derive = match prf {
            oid::HMAC_SHA1 => pbkdf2_hmac::<Sha1>,
            oid::HMAC_SHA224 => pbkdf2_hmac::<Sha224>,
            oid::HMAC_SHA256 => pbkdf2_hmac::<Sha256>,
            oid::HMAC_SHA384 => pbkdf2_hmac::<Sha384>,
            oid::HMAC_SHA512 => pbkdf2_hmac::<Sha512>,
            other => {
                return Err(Pkcs12Error::Unsupported(format!(
                    "PBKDF2 with the function {other}"
                )));
            }
        };

        let iterations = self.iterations(iterations)?;
        let mut key = vec![0u8; key_len];
        derive(
            self.password_utf8.as_bytes(),
            salt.as_bytes(),
            iterations,
            &mut key,
        );
        decrypt(&key, iv.as_bytes(), data)
    }
}

fn decrypt_cbc<C>(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>>
where
    C: BlockCipherDecrypt + KeyInit,
{
    cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| Pkcs12Error::Invalid("an initialization vector has the wrong length"))?
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| Pkcs12Error::WrongPassword("the padding of the decrypted data is invalid"))
}

/// Reads the certificate out of a `CertBag`, if it is an X.509 one.
fn certificate(cert_bag: &[u8]) -> Result<Option<Vec<u8>>> {
    ber(cert_bag)?.sequence(|r| match r.decode()? {
        oid::X509_CERTIFICATE => Ok(Some(explicit::<OctetString>(r)?.into_bytes().into_vec())),
        other => {
            debug!("PKCS#12: skipping a certificate of type {other}");
            skip_rest(r)?;
            Ok(None)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each count is within its own limit, but a file can hold any number of them.
    #[test]
    fn limits_the_sum_of_the_iteration_counts() {
        let mut reader = PfxReader {
            password_utf8: "",
            password_utf16: Vec::new(),
            total_iterations: 0,
            contents: Contents::default(),
        };
        for _ in 0..10 {
            assert_eq!(reader.iterations(MAX_ITERATIONS).unwrap(), 10_000_000);
        }
        assert!(matches!(
            reader.iterations(1),
            Err(Pkcs12Error::TooManyTotalIterations)
        ));
    }

    #[test]
    fn utf16_password_has_surrogate_pairs_and_a_terminator() {
        assert_eq!(
            utf16_password("a\u{1f511}"),
            [0x00, 0x61, 0xd8, 0x3d, 0xdd, 0x11, 0x00, 0x00]
        );
        assert_eq!(utf16_password(""), [0, 0]);
    }
}
