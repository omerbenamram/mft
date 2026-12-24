//! PKCS#12 (`.pfx`) handling for EFS private keys.
//!
//! In Windows EFS workflows, user/DRA private keys are commonly exported as PKCS#12 files. We
//! parse the `.pfx` and extract RSA private keys to unwrap the FEK from `$EFS` metadata.
//!
//! The on-disk `$EFS` metadata identifies the intended certificate via a **certificate thumbprint**
//! which is defined as `SHA1(DER(X.509 certificate))` (ref: `external/refs/specs/MS-EFSR.md`
//! §2.2.2.1.4 “Certificate Thumbprint”). Reference tooling extracts the same SHA‑1 fingerprint from
//! the PFX’s embedded certificate when selecting the matching key (ref:
//! `external/refs/repos/ntfsprogs-plus__ntfsprogs-plus@*/src/deprecated/ntfsdecrypt.c`,
//! function `ntfs_pkcs12_extract_rsa_key`).
//!
//! ## Supported files
//!
//! Files in DER or BER, as Windows, OpenSSL and Firefox write them:
//!
//! - MAC: SHA-1 or SHA-2. A file without a MAC loads too.
//! - Encryption: the schemes of PKCS#12 itself with 3DES or RC2, and PBES2 with PBKDF2 and AES-CBC
//!   or 3DES-CBC.
//!
//! RC4, scrypt, PBMAC1 and files that are encrypted with a public key give an error that names
//! what is unsupported.

use super::pkcs12::{self, Pkcs12Error};
use crate::ntfs::{Error, Result};
use rsa::PrivateKey;
use sha1::{Digest as _, Sha1};

/// Collection of RSA private keys loaded from a PKCS#12/PFX.
///
/// This bag retains (when available) the SHA-1 thumbprint of the X.509 certificate associated
/// with each RSA key. This enables deterministic “thumbprint-first” selection against `$EFS`
/// metadata (ref: `external/refs/specs/MS-EFSR.md` §2.2.2.1.4).
#[derive(Debug, Clone)]
pub struct EfsRsaKeyBag {
    keys: Vec<EfsRsaKeyEntry>,
    skipped: Vec<String>,
}

#[derive(Debug, Clone)]
struct EfsRsaKeyEntry {
    rsa: PrivateKey,
    cert_thumbprint_sha1: Option<[u8; 20]>,
}

impl From<Pkcs12Error> for Error {
    fn from(error: Pkcs12Error) -> Self {
        match error {
            Pkcs12Error::Unsupported(what) => Self::Unsupported {
                what: format!("PKCS#12/PFX with {what}"),
            },
            error => Self::InvalidData {
                message: format!("failed to parse PKCS#12/PFX: {error}"),
            },
        }
    }
}

impl EfsRsaKeyBag {
    /// Load every RSA key of a PKCS#12/PFX blob (`.pfx`).
    ///
    /// The certificate of a key is the one with the same public key.
    ///
    /// A private key or a certificate that is not RSA, or that cannot be read, is left out, and
    /// [`Self::skipped`] says why. When no RSA key is left, the first such problem is the error.
    ///
    /// - `password`: `None` is the same as an empty password.
    pub fn from_pkcs12_der(pfx: &[u8], password: Option<&str>) -> Result<Self> {
        let contents = pkcs12::read(pfx, password.unwrap_or(""))?;

        let mut skipped = Vec::new();
        let mut certificates = Vec::new();
        for der in &contents.certificates {
            match rsa_keys::public_key_from_certificate(der) {
                Ok(public_key) => certificates.push((public_key, Sha1::digest(der).into())),
                Err(e) => skipped.push(format!("a certificate: {e}")),
            }
        }

        let mut keys = Vec::new();
        let mut first_error = None;
        for key in contents.keys {
            let rsa = key.map_err(Error::from).and_then(|pkcs8| {
                rsa_keys::private_key_from_pkcs8(&pkcs8).map_err(|e| {
                    let message = format!("PKCS#12 private key is not usable as RSA: {e}");
                    if e.is_unsupported() {
                        Error::Unsupported { what: message }
                    } else {
                        Error::InvalidData { message }
                    }
                })
            });
            match rsa {
                Ok(rsa) => {
                    let cert_thumbprint_sha1 = certificates
                        .iter()
                        .find(|(public_key, _)| public_key == rsa.as_public_key())
                        .map(|(_, thumbprint)| *thumbprint);
                    keys.push(EfsRsaKeyEntry {
                        rsa,
                        cert_thumbprint_sha1,
                    });
                }
                Err(e) => {
                    skipped.push(format!("a private key: {e}"));
                    first_error.get_or_insert(e);
                }
            }
        }

        if keys.is_empty() {
            return Err(first_error.unwrap_or_else(|| Error::NotFound {
                what: "no RSA private keys found in PKCS#12/PFX".to_string(),
            }));
        }

        Ok(Self { keys, skipped })
    }

    /// Why each private key or certificate of the file was left out.
    ///
    /// A key that is left out opens no file. Neither does a key whose certificate is left out: it
    /// has no thumbprint, and a file names its key by the thumbprint.
    pub fn skipped(&self) -> &[String] {
        &self.skipped
    }

    /// Iterate all RSA keys stored in this bag.
    pub fn iter(&self) -> impl Iterator<Item = &PrivateKey> {
        self.keys.iter().map(|k| &k.rsa)
    }

    /// Iterate the stored certificate SHA-1 thumbprints (if present) alongside their keys.
    pub fn iter_with_thumbprints(&self) -> impl Iterator<Item = (&PrivateKey, Option<[u8; 20]>)> {
        self.keys.iter().map(|k| (&k.rsa, k.cert_thumbprint_sha1))
    }

    /// Iterate the stored certificate SHA-1 thumbprints (if present).
    pub fn thumbprints(&self) -> impl Iterator<Item = Option<[u8; 20]>> + '_ {
        self.keys.iter().map(|k| k.cert_thumbprint_sha1)
    }

    /// Iterate RSA keys whose associated certificate thumbprint matches `thumbprint`.
    pub fn iter_matching_thumbprint<'a>(
        &'a self,
        thumbprint: &'a [u8; 20],
    ) -> impl Iterator<Item = &'a PrivateKey> + 'a {
        self.keys.iter().filter_map(move |k| {
            if k.cert_thumbprint_sha1.as_ref() == Some(thumbprint) {
                Some(&k.rsa)
            } else {
                None
            }
        })
    }
}
