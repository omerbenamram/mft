//! Reads RSA keys from the PEM text that AFFLIB's users have: a key file, or a `cert-sha256` segment.
//!
//! Such a text can hold several blocks, as when a key and its certificate share a file, and other
//! text around them. The readers of PEM crates want one block that fills the whole input.

use crate::{Error, Result};
use base64ct::{Base64, Encoding as _};
use rsa::{PrivateKey, PublicKey};
use std::str::Lines;

/// One `-----BEGIN <label>-----` block.
struct Block {
    label: String,
    /// The lines before the content, such as `Proc-Type: 4,ENCRYPTED`.
    headers: String,
    base64: String,
}

impl Block {
    fn decode(&self) -> Result<Vec<u8>> {
        Base64::decode_vec(&self.base64).map_err(|e| Error::InvalidData {
            message: format!("the PEM block \"{}\" is malformed: {e}", self.label),
        })
    }
}

/// Finds the complete blocks of a text.
struct Blocks<'a>(Lines<'a>);

impl Iterator for Blocks<'_> {
    type Item = Block;

    fn next(&mut self) -> Option<Block> {
        let label = self.0.find_map(|line| {
            trim(line)
                .strip_prefix("-----BEGIN ")?
                .strip_suffix("-----")
        })?;
        let end = format!("-----END {label}-----");
        let mut block = Block {
            label: label.to_string(),
            headers: String::new(),
            base64: String::new(),
        };
        for line in self.0.by_ref().map(trim) {
            if line == end {
                return Some(block);
            }
            // Base64 has no colon, and each header has one.
            if line.contains(':') {
                block.headers.push_str(line);
            } else {
                block.base64.extend(line.split_whitespace());
            }
        }
        None
    }
}

/// Removes spaces and control characters around a line, as OpenSSL does. A segment can end with NUL.
fn trim(line: &str) -> &str {
    line.trim_matches(|c| c <= ' ')
}

/// Reads the first RSA private key, in PKCS#1 or PKCS#8.
pub(crate) fn private_key(pem: &[u8]) -> Result<PrivateKey> {
    let text = String::from_utf8_lossy(pem);
    let mut first_error = None;
    for block in Blocks(text.lines()) {
        match private_key_from_block(&block) {
            Some(Ok(key)) => return Ok(key),
            Some(Err(e)) => {
                first_error.get_or_insert(e);
            }
            None => {}
        }
    }
    Err(first_error.unwrap_or_else(|| Error::InvalidData {
        message: "the key file has no PEM private key".to_string(),
    }))
}

/// Returns `None` for a block that is not a private key.
fn private_key_from_block(block: &Block) -> Option<Result<PrivateKey>> {
    let read = match block.label.as_str() {
        "RSA PRIVATE KEY" => rsa_keys::private_key_from_pkcs1,
        "PRIVATE KEY" => rsa_keys::private_key_from_pkcs8,
        "ENCRYPTED PRIVATE KEY" => return Some(Err(encrypted_key())),
        label if label.ends_with("PRIVATE KEY") => {
            return Some(Err(Error::Unsupported {
                what: format!("the private key is not an RSA key, but \"{label}\""),
            }));
        }
        _ => return None,
    };
    if block.headers.contains("ENCRYPTED") {
        return Some(Err(encrypted_key()));
    }
    Some(
        block
            .decode()
            .and_then(|der| read(&der).map_err(|e| key_error("the private key", e))),
    )
}

fn encrypted_key() -> Error {
    Error::Unsupported {
        what: "the private key is encrypted. Decrypt it first, for example with \
               `openssl pkey -in key.pem -out decrypted.pem`"
            .to_string(),
    }
}

/// Reads the RSA public key of the first certificate.
pub(crate) fn certificate_public_key(pem: &[u8]) -> Result<PublicKey> {
    let text = String::from_utf8_lossy(pem);
    let block = Blocks(text.lines())
        .find(|block| matches!(block.label.as_str(), "CERTIFICATE" | "X509 CERTIFICATE"))
        .ok_or_else(|| Error::InvalidData {
            message: "cert-sha256 has no PEM certificate".to_string(),
        })?;
    rsa_keys::public_key_from_certificate(&block.decode()?)
        .map_err(|e| key_error("the certificate in cert-sha256", e))
}

fn key_error(what: &str, error: rsa_keys::Error) -> Error {
    let message = format!("{what} cannot be used: {error}");
    match error {
        rsa_keys::Error::NotRsa { .. } | rsa_keys::Error::Size { .. } => {
            Error::Unsupported { what: message }
        }
        rsa_keys::Error::Malformed(_) | rsa_keys::Error::Invalid(_) => {
            Error::InvalidData { message }
        }
    }
}
