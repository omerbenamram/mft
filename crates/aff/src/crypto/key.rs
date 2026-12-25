//! The key of an encrypted image: finding it, and decrypting segments with it.

use crate::backends::aff1::Aff1File;
use crate::backends::page::decrypted_len;
use crate::backends::segments::find;
use crate::crypto::pem;
use crate::format::AF_AFFKEY;
use crate::{AffOpenOptions, Error, Result};
use aes::Aes256;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{Array, BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use rsa::PrivateKey;
use sha2::{Digest as _, Sha256};
use std::io;
use std::path::Path;

/// Why an image has no key.
pub(crate) const NO_KEY: &str = "the image was opened without its passphrase or an unseal key file";

/// The AES-256 key that AFFLIB encrypts the segments of an image with.
pub(crate) struct AffKey([u8; 32]);

impl AffKey {
    /// Decrypts the data of segment `name`: AES-256-CBC with an IV that is the first 15 bytes of the
    /// name, padded with zeros. AFFLIB copies the name as a C string, so the last byte of the IV is
    /// always the zero that ends it.
    pub(crate) fn decrypt(&self, name: &str, data: &[u8]) -> io::Result<Vec<u8>> {
        let len = decrypted_len(data.len())?;
        let mut data = data[..data.len() / 16 * 16].to_vec();

        let mut iv = [0u8; 16];
        let n = name.len().min(15);
        iv[..n].copy_from_slice(&name.as_bytes()[..n]);

        cbc::Decryptor::<Aes256>::new(&self.0.into(), &iv.into())
            .decrypt_padded::<NoPadding>(&mut data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        data.truncate(len);
        Ok(data)
    }
}

/// Finds the key that the options ask for, in the files of an image.
pub(crate) fn find_key(files: &[Aff1File], opts: &AffOpenOptions) -> Result<Option<AffKey>> {
    let mut key = None;
    if let Some(passphrase) = opts.passphrase.as_deref() {
        key = Some(key_of_passphrase(files, passphrase)?);
    }
    if let Some(keyfile) = opts.unseal_keyfile.as_deref() {
        key = Some(key_of_keyfile(files, keyfile)?);
    }
    Ok(key)
}

fn key_of_passphrase(files: &[Aff1File], passphrase: &str) -> Result<AffKey> {
    let seg = find(files, AF_AFFKEY).ok_or_else(|| Error::InvalidData {
        message: "missing affkey_aes256 segment".to_string(),
    })?;

    // On-disk can be 52 bytes (correct) or 56 bytes (legacy packing bug).
    if seg.data.len() < 52 {
        return Err(Error::InvalidData {
            message: format!("affkey_aes256 too small: {}", seg.data.len()),
        });
    }

    let version = u32::from_be_bytes(seg.data[0..4].try_into().expect("len=4"));
    if version != 1 {
        return Err(Error::InvalidData {
            message: format!("affkey_aes256 wrong version: {version}"),
        });
    }

    // The AFF key and a block of zeros, which tells whether the passphrase is the right one.
    // Each block is encrypted on its own (ECB) with SHA256(passphrase).
    let mut plain: [u8; 48] = seg.data[4..52].try_into().expect("len=48");
    let cipher = Aes256::new(&Sha256::digest(passphrase));
    let (blocks, _) = Array::slice_as_chunks_mut(&mut plain);
    cipher.decrypt_blocks(blocks);

    let (aes_key, zeros) = plain.split_at(32);
    if zeros.iter().any(|&b| b != 0) {
        return Err(Error::InvalidData {
            message: "wrong passphrase (zeros check failed)".to_string(),
        });
    }
    Ok(AffKey(aes_key.try_into().expect("len=32")))
}

/// Port of AFFLIB's `af_get_affkey_using_keyfile`, rev-1 only.
fn key_of_keyfile(files: &[Aff1File], keyfile: &Path) -> Result<AffKey> {
    let pem = std::fs::read(keyfile)?;
    let key = pem::private_key(&pem)?;

    // An image can be sealed for several recipients, with one segment for each. AFFLIB stops at the
    // first number that is missing.
    (0..1000)
        .map_while(|i| find(files, &format!("affkey_evp{i}")))
        .find_map(|seg| unseal_affkey(seg.data, &key))
        .map(AffKey)
        .ok_or_else(|| Error::InvalidData {
            message: "failed to unseal affkey using private key".to_string(),
        })
}

/// Opens an `affkey_evp%d` segment, as OpenSSL's `EVP_Open*` functions do for AFFLIB: the RSA key
/// decrypts a session key, which decrypts the AFF key with AES-256-CBC.
///
/// Returns `None` when the segment is malformed or sealed for another key. RSA cannot always tell:
/// for a wrong key it can return random bytes in place of an error, so the lengths and the padding
/// have to fit too.
fn unseal_affkey(segment: &[u8], key: &PrivateKey) -> Option<[u8; 32]> {
    // Layout:
    // u32 version (BE) == 1
    // u32 ek_size (BE)
    // u32 total_encrypted_bytes (BE)
    // iv[EVP_MAX_IV_LENGTH==16]
    // ek[ek_size]
    // encrypted_affkey[total_encrypted_bytes]
    fn split_u32(data: &[u8]) -> Option<(u32, &[u8])> {
        let (value, rest) = data.split_first_chunk()?;
        Some((u32::from_be_bytes(*value), rest))
    }
    let (version, rest) = split_u32(segment)?;
    let (ek_size, rest) = split_u32(rest)?;
    let (total, rest) = split_u32(rest)?;
    let (iv, rest) = rest.split_at_checked(16)?;
    let (ek, encrypted) = rest.split_at_checked(ek_size as usize)?;
    if version != 1 || encrypted.len() != total as usize {
        return None;
    }

    let session_key = key.pkcs1v15_decrypt(ek).ok()?;
    cbc::Decryptor::<Aes256>::new_from_slices(&session_key, iv)
        .ok()?
        .decrypt_padded_vec::<Pkcs7>(encrypted)
        .ok()?
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ciphertexts come from `openssl enc -aes-256-cbc -nopad`, with the key 32 x 0x11 and
    /// "hello" and zeros as the IV. The plaintext was padded to a whole block with the byte 16, as
    /// AFFLIB does, and the zeros at the end are the bytes that AFFLIB appends.
    const ENCRYPTED: [(&[u8], &[u8]); 4] = [
        (b"", &[]),
        (
            b"hello from aff",
            &[
                0xe3, 0x15, 0x04, 0xa9, 0xba, 0x0a, 0x2b, 0xbe, 0x90, 0x01, 0x46, 0x77, 0x12, 0x6a,
                0x29, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
        ),
        (
            b"sixteen bytes !!",
            &[
                0x2c, 0x87, 0x9f, 0x75, 0xc5, 0x8d, 0xd8, 0xf9, 0xd6, 0xd6, 0x27, 0xe4, 0xba, 0x4f,
                0xa5, 0x04,
            ],
        ),
        (
            b"seventeen bytes !",
            &[
                0x2a, 0xae, 0xa0, 0x5a, 0xe9, 0x59, 0x79, 0x03, 0x10, 0xf0, 0x4f, 0x25, 0xf7, 0x82,
                0x18, 0x94, 0xe7, 0x3e, 0xe9, 0x95, 0x3a, 0x6b, 0x8e, 0xbd, 0xdc, 0x0e, 0x22, 0x6b,
                0xbc, 0x09, 0x9a, 0xad, 0x00,
            ],
        ),
    ];

    fn decrypt_hello(data: &[u8]) -> io::Result<Vec<u8>> {
        AffKey([0x11; 32]).decrypt("hello", data)
    }

    #[test]
    fn test_decrypt_trims_extra_and_padding() {
        for (plaintext, encrypted) in ENCRYPTED {
            assert_eq!(decrypt_hello(encrypted).unwrap(), plaintext);
        }
    }

    #[test]
    fn test_decrypt_refuses_less_than_a_block() {
        let error = decrypt_hello(&[0; 15]).unwrap_err();
        assert_eq!(error.to_string(), "encrypted segment too small");
    }
}
