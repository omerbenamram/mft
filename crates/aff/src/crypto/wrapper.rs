use crate::backends::AffOpenOptions;
use crate::backends::backend::Backend;
use crate::backends::page::{EncryptedPage, PageCache, copy_page_bytes, decode_compressed_page};
use crate::crypto::pem;
use crate::format;
use crate::format::AF_AFFKEY;
use crate::{ContainerKind, Segment};
use crate::{Error, Result};
use aes::Aes256;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::{Array, BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use forensic_image::ReadAt;
use rsa::PrivateKey;
use sha2::{Digest as _, Sha256};
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;

pub(crate) fn wrap_backend(
    inner: Arc<dyn Backend>,
    opts: &AffOpenOptions,
) -> Result<Arc<dyn Backend>> {
    let mut state = CryptoState::new(inner.clone());

    if let Some(pass) = opts.passphrase.as_deref() {
        state.try_set_passphrase(&*inner, pass)?;
    }
    if let Some(keyfile) = opts.unseal_keyfile.as_deref() {
        state.try_set_unseal_keyfile(&*inner, keyfile)?;
    }

    Ok(Arc::new(CryptoBackend {
        inner,
        state,
        auto_decrypt: opts.auto_decrypt,
        cache: new_page_cache(opts.page_cache_pages),
    }))
}

fn new_page_cache(pages: usize) -> PageCache {
    PageCache::new(NonZeroUsize::new(pages).unwrap_or(NonZeroUsize::MIN))
}

#[derive(Debug, Clone)]
struct CryptoState {
    aes_key: Option<[u8; 32]>,
}

impl CryptoState {
    fn new(_inner: Arc<dyn Backend>) -> Self {
        Self { aes_key: None }
    }

    fn try_set_passphrase(&mut self, inner: &dyn Backend, passphrase: &str) -> Result<()> {
        let seg = match inner.read_segment(AF_AFFKEY).map_err(Error::Io)? {
            Some(s) => s,
            None => {
                return Err(Error::InvalidData {
                    message: "missing affkey_aes256 segment".to_string(),
                });
            }
        };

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
        self.aes_key = Some(aes_key.try_into().expect("len=32"));
        Ok(())
    }

    fn try_set_unseal_keyfile(
        &mut self,
        inner: &dyn Backend,
        private_keyfile: &Path,
    ) -> Result<()> {
        // Port of AFFLIB's `af_get_affkey_using_keyfile` rev-1 only.
        let pem = std::fs::read(private_keyfile)?;
        let key = pem::private_key(&pem)?;

        // An image can be sealed for several recipients, with one segment for each.
        for i in 0..1000u32 {
            let name = format!("affkey_evp{i}");
            let Some(seg) = inner.read_segment(&name).map_err(Error::Io)? else {
                // AFFLIB treats missing as failure; stop searching.
                break;
            };
            if let Some(aes_key) = unseal_affkey(&seg.data, &key) {
                self.aes_key = Some(aes_key);
                return Ok(());
            }
        }

        Err(Error::InvalidData {
            message: "failed to unseal affkey using private key".to_string(),
        })
    }

    // Signature verification lives in `crate::verify`.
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

/// Crypto wrapper backend.
struct CryptoBackend {
    inner: Arc<dyn Backend>,
    state: CryptoState,
    auto_decrypt: bool,
    /// Decoded pages, each holding only the bytes its segment decodes to.
    cache: PageCache,
}

impl std::fmt::Debug for CryptoBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptoBackend")
            .field("kind", &self.kind())
            .field("auto_decrypt", &self.auto_decrypt)
            .finish()
    }
}

impl ReadAt for CryptoBackend {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset.saturating_add(buf.len() as u64) > self.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let page_size = self.page_size();
        if page_size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "page_size is 0"));
        }

        let mut remaining = buf.len();
        let mut out_pos = 0usize;
        let mut cur = offset;

        while remaining > 0 {
            let page_index = cur / page_size as u64;
            let within = (cur % page_size as u64) as usize;
            let take = remaining.min(page_size - within);

            let dst = &mut buf[out_pos..out_pos + take];
            match self.read_page(page_index)? {
                Some(page) => copy_page_bytes(&page, within, dst),
                None => dst.fill(0),
            }

            out_pos += take;
            remaining -= take;
            cur = cur.saturating_add(take as u64);
        }

        Ok(())
    }
}

impl Backend for CryptoBackend {
    fn kind(&self) -> ContainerKind {
        self.inner.kind()
    }

    fn page_size(&self) -> usize {
        self.inner.page_size()
    }

    fn segment_names(&self) -> Vec<String> {
        self.inner.segment_names()
    }

    fn read_segment(&self, name: &str) -> io::Result<Option<Segment>> {
        // Implement AFFLIB-style auto-decrypt:
        // - if auto_decrypt and key present: try "<name>/aes256" first; if found, decrypt and return as `name`.
        // - otherwise return plain segment.

        if let Some(key) = self.decryption_key() {
            let enc_name = format!("{name}{}", format::AES256_SUFFIX);
            if let Some(mut seg) = self.inner.read_segment(&enc_name)? {
                decrypt_segment_data(name, &key, &mut seg.data)?;
                seg.name = name.to_string();
                return Ok(Some(seg));
            }
        }

        self.inner.read_segment(name)
    }

    fn has_segment(&self, name: &str) -> io::Result<bool> {
        // As in `read_segment`, an encrypted segment that this image decrypts has the plain name.
        if self.decryption_key().is_some() {
            let enc_name = format!("{name}{}", format::AES256_SUFFIX);
            if self.inner.has_segment(&enc_name)? {
                return Ok(true);
            }
        }
        self.inner.has_segment(name)
    }
}

/// Decrypts the data of segment `name` in place: AES-256-CBC with an IV that is the first 15 bytes
/// of the name, padded with zeros. AFFLIB copies the name as a C string, so the last byte of the
/// IV is always the zero that ends it.
fn decrypt_segment_data(name: &str, key: &[u8; 32], data: &mut Vec<u8>) -> io::Result<()> {
    // AFFLIB pads the plaintext to whole blocks, and then appends as many bytes as the last block
    // had before the padding. So the length of the data tells the length of the plaintext.
    let extra = data.len() % 16;
    let pad = (16 - extra) % 16;
    if extra != 0 && data.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted segment too small",
        ));
    }
    data.truncate(data.len() - extra);

    let mut iv = [0u8; 16];
    let n = name.len().min(15);
    iv[..n].copy_from_slice(&name.as_bytes()[..n]);

    cbc::Decryptor::<Aes256>::new(key.into(), &iv.into())
        .decrypt_padded::<NoPadding>(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    data.truncate(data.len() - pad);
    Ok(())
}

impl CryptoBackend {
    /// The key that this image decrypts segments with, or `None` when it leaves them as they
    /// are: it has no key, or `auto_decrypt` is off.
    fn decryption_key(&self) -> Option<[u8; 32]> {
        self.state.aes_key.filter(|_| self.auto_decrypt)
    }

    /// Returns the decoded bytes of page `page_index`: what its (possibly decrypted) segment
    /// holds, at most one page; the rest of the page is zeros. Returns `None` for a page the
    /// container does not store, which is all zeros.
    ///
    /// Decoded pages are cached and shared, so a run of small reads decodes a page once and
    /// never copies it as a whole.
    fn read_page(&self, page_index: u64) -> io::Result<Option<Arc<Vec<u8>>>> {
        if let Some(hit) = self.cache.get(page_index) {
            return Ok(Some(hit));
        }

        // A page that is not stored costs nothing to "decode"; keep it out of the cache so it
        // does not push out a page that does.
        Ok(self
            .decode_page(page_index)?
            .map(|page| self.cache.insert(page_index, page)))
    }

    /// Decodes page `page_index`, or returns `None` when the container does not store it.
    ///
    /// A page that is stored encrypted and that this image does not decrypt is an error.
    fn decode_page(&self, page_index: u64) -> io::Result<Option<Vec<u8>>> {
        let page_size = self.page_size();

        // AFFLIB supports both `page<N>` and the deprecated `seg<N>` nomenclature.
        let names = [format!("page{page_index}"), format!("seg{page_index}")];
        let mut seg = self.read_segment(&names[0])?;
        if seg.is_none() {
            seg = self.read_segment(&names[1])?;
        }
        let Some(seg) = seg else {
            // `read_segment` found no plain page and none that it decrypts. A page that the
            // container stores encrypted is then not a page of zeros. This asks the container,
            // and does not conclude it from the key, so that it holds whatever `read_segment`
            // decides.
            for name in &names {
                let enc_name = format!("{name}{}", format::AES256_SUFFIX);
                if self.inner.has_segment(&enc_name)? {
                    let why = if self.state.aes_key.is_none() {
                        "the image was opened without its passphrase or an unseal key file"
                    } else {
                        "`auto_decrypt` is off"
                    };
                    return Err(EncryptedPage::error(page_index, why));
                }
            }
            return Ok(None);
        };

        // Decode page bytes from the (possibly decrypted) segment data.
        if (seg.arg & format::AF_PAGE_COMPRESSED) == 0 {
            let mut data = seg.data;
            data.truncate(page_size);
            return Ok(Some(data));
        }

        decode_compressed_page(seg.arg, &seg.data, page_size).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io;

    #[derive(Debug)]
    struct MemBackend {
        kind: ContainerKind,
        page_size: usize,
        segments: HashMap<String, Segment>,
    }

    impl ReadAt for MemBackend {
        fn len(&self) -> u64 {
            0
        }

        fn read_exact_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof))
        }
    }

    impl Backend for MemBackend {
        fn kind(&self) -> ContainerKind {
            self.kind
        }

        fn page_size(&self) -> usize {
            self.page_size
        }

        fn segment_names(&self) -> Vec<String> {
            let mut out = self.segments.keys().cloned().collect::<Vec<_>>();
            out.sort();
            out
        }

        fn read_segment(&self, name: &str) -> io::Result<Option<Segment>> {
            Ok(self.segments.get(name).cloned())
        }

        fn has_segment(&self, name: &str) -> io::Result<bool> {
            Ok(self.segments.contains_key(name))
        }
    }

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

    fn read_encrypted_hello(data: &[u8]) -> io::Result<Option<Segment>> {
        let name = format!("hello{}", format::AES256_SUFFIX);
        let segment = Segment {
            name: name.clone(),
            arg: 0,
            data: data.to_vec(),
        };
        let crypto = CryptoBackend {
            inner: Arc::new(MemBackend {
                kind: ContainerKind::Aff1,
                page_size: 4096,
                segments: HashMap::from([(name, segment)]),
            }),
            state: CryptoState {
                aes_key: Some([0x11; 32]),
            },
            auto_decrypt: true,
            cache: new_page_cache(2),
        };
        crypto.read_segment("hello")
    }

    #[test]
    fn test_auto_decrypt_aes256_segment_trims_extra_and_padding() {
        for (plaintext, encrypted) in ENCRYPTED {
            let seg = read_encrypted_hello(encrypted).unwrap().unwrap();
            assert_eq!(seg.name, "hello");
            assert_eq!(seg.data, plaintext);
        }
    }

    #[test]
    fn test_auto_decrypt_refuses_less_than_a_block() {
        let error = read_encrypted_hello(&[0; 15]).unwrap_err();
        assert_eq!(error.to_string(), "encrypted segment too small");
    }
}
