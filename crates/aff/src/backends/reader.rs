//! Reads the content of an image from its page segments.

use super::aff1::{Aff1File, StoredSegment};
use super::page::{
    EncryptedPage, PageCache, copy_page_bytes, decode_page, decoded_len, decrypted_len, visit_page,
};
use super::segments::{Segments, encrypted};
use crate::format;
use crate::key::{AffKey, NO_KEY};
use crate::{Error, Result};
use forensic_image::ReadAt;
use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;

/// The content of an AFF1 file or an AFD directory. A page that no file stores reads as zeros.
pub(crate) struct PageReader {
    segments: Arc<Segments>,
    page_size: usize,
    image_size: u64,
    pages: HashMap<u64, PageSegment>,
    /// The pages that had to be decrypted or decompressed. Each holds only the bytes that its
    /// segment decodes to.
    cache: PageCache,
}

/// The segment that a page is read from: the index of its file, and the name it is stored under.
struct PageSegment {
    file: usize,
    name: String,
}

impl PageReader {
    pub(crate) fn new(
        segments: Arc<Segments>,
        page_size: usize,
        cache_pages: NonZeroUsize,
    ) -> Result<Self> {
        let decrypts = segments.decryption_key().is_ok();
        // In an AFD, a file can give a smaller size than another one and still store pages past it.
        let mut image_size = 0;
        for file in &segments.files {
            let size = image_size_of(file, segments.key.as_ref(), decrypts, page_size)?;
            image_size = image_size.max(size);
        }
        Ok(Self {
            page_size,
            image_size,
            pages: index_pages(&segments.files, decrypts),
            cache: PageCache::new(cache_pages),
            segments,
        })
    }

    /// Copies `buf.len()` bytes of page `number` into `buf`, starting `within` bytes into the page.
    fn read_page(&self, number: u64, within: usize, buf: &mut [u8]) -> io::Result<()> {
        let Some(page) = self.pages.get(&number) else {
            buf.fill(0);
            return Ok(());
        };
        if let Some(decoded) = self.cache.get(number) {
            copy_page_bytes(&decoded, within, buf);
            return Ok(());
        }
        let stored = page.stored(&self.segments.files);
        let data = page.data(number, stored, self.segments.decryption_key())?;
        match decode_page(stored.arg, data, self.page_size)? {
            Cow::Borrowed(bytes) => copy_page_bytes(bytes, within, buf),
            Cow::Owned(bytes) => copy_page_bytes(&self.cache.insert(number, bytes), within, buf),
        }
        Ok(())
    }

    /// Gives `visit` the bytes that the segment of page `number` decodes to, in parts, and returns
    /// `false` when no segment stores the page. The bytes can be fewer than a page anywhere in the
    /// image, and they do not end with the image.
    pub(crate) fn visit_page(&self, number: u64, visit: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        let Some(page) = self.pages.get(&number) else {
            return Ok(false);
        };
        let stored = page.stored(&self.segments.files);
        let data = page.data(number, stored, self.segments.decryption_key())?;
        visit_page(stored.arg, &data, self.page_size, visit)?;
        Ok(true)
    }
}

impl ReadAt for PageReader {
    fn len(&self) -> u64 {
        self.image_size
    }

    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64);
        if end.is_none_or(|end| end > self.image_size) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let page_size = self.page_size as u64;
        while !buf.is_empty() {
            let within = (offset % page_size) as usize;
            let take = buf.len().min(self.page_size - within);
            let (part, rest) = std::mem::take(&mut buf).split_at_mut(take);
            self.read_page(offset / page_size, within, part)?;
            offset += take as u64;
            buf = rest;
        }
        Ok(())
    }
}

impl PageSegment {
    fn stored<'a>(&self, files: &'a [Aff1File]) -> StoredSegment<'a> {
        files[self.file]
            .get(&self.name)
            .expect("the index names a segment of the file")
    }

    /// The data of the segment, decrypted when it is encrypted. `key` is the key, or the reason why
    /// there is none.
    fn data<'a>(
        &self,
        number: u64,
        stored: StoredSegment<'a>,
        key: std::result::Result<&AffKey, &'static str>,
    ) -> io::Result<Cow<'a, [u8]>> {
        let Some(name) = self.name.strip_suffix(format::AES256_SUFFIX) else {
            return Ok(Cow::Borrowed(stored.data));
        };
        let key = key.map_err(|why| EncryptedPage::error(number, why))?;
        key.decrypt(name, stored.data).map(Cow::Owned)
    }
}

/// Finds the segment to read for each page.
///
/// A page can be stored more than once: as `page<N>` or under the deprecated name `seg<N>`, and
/// plain or encrypted. An image that decrypts takes them in the order of AFFLIB's `af_get_page_raw`
/// and `af_get_seg`: `page<N>` first, and of each name the encrypted segment first. An image that
/// does not decrypt takes any plain segment before an encrypted one, which it cannot read. Of equal
/// names, the first file's counts.
fn index_pages(files: &[Aff1File], decrypts: bool) -> HashMap<u64, PageSegment> {
    let rank = |name: &str| {
        let encrypted = name.ends_with(format::AES256_SUFFIX);
        let deprecated = name.starts_with("seg");
        if decrypts {
            (deprecated, !encrypted)
        } else {
            (encrypted, deprecated)
        }
    };

    let mut pages = HashMap::new();
    for (file, segments) in files.iter().enumerate() {
        for name in segments.names() {
            let plain_name = name.strip_suffix(format::AES256_SUFFIX).unwrap_or(name);
            let Some(number) = format::page_number(plain_name) else {
                continue;
            };
            let page = PageSegment {
                file,
                name: name.to_string(),
            };
            match pages.entry(number) {
                Entry::Vacant(entry) => {
                    entry.insert(page);
                }
                Entry::Occupied(mut entry) => {
                    let known: &PageSegment = entry.get();
                    if rank(name) < rank(&known.name) {
                        entry.insert(page);
                    }
                }
            }
        }
    }
    pages
}

/// The page size of an image, which all of its files must agree on. `decrypts` tells whether the
/// image decrypts its segments.
pub(crate) fn page_size(files: &[Aff1File], decrypts: bool) -> Result<usize> {
    let page_size = page_size_of(&files[0], decrypts)?;
    for file in &files[1..] {
        if page_size_of(file, decrypts)? != page_size {
            return Err(Error::InvalidData {
                message: "AFD pagesize mismatch across subfiles".to_string(),
            });
        }
    }
    Ok(page_size)
}

/// Finds the segment that a size of the image is read from, and tells whether it is encrypted.
///
/// The form that [`Segments::read`] gives under this name comes first, so that the size in use is the
/// one whose signature is checked: a segment that someone adds in the other form changes nothing.
/// The other form is used when it is the only one, because the image cannot be read without its
/// sizes.
fn size_segment<'a>(
    file: &'a Aff1File,
    name: &str,
    decrypts: bool,
) -> Option<(StoredSegment<'a>, bool)> {
    let plain = file.get(name).map(|stored| (stored, false));
    let encrypted = file.get(&encrypted(name)).map(|stored| (stored, true));
    if decrypts {
        encrypted.or(plain)
    } else {
        plain.or(encrypted)
    }
}

/// AFFLIB stores the page size in the `arg` field, which it does not encrypt.
fn page_size_of(file: &Aff1File, decrypts: bool) -> Result<usize> {
    let (stored, _) = [format::SEG_PAGESIZE, format::SEG_SEGSIZE_DEPRECATED]
        .iter()
        .find_map(|name| size_segment(file, name, decrypts))
        .ok_or(Error::InvalidFormat {
            message: "missing pagesize/segsize segment",
        })?;
    if !stored.data.is_empty() {
        return Err(Error::InvalidData {
            message: "pagesize/segsize segment must have empty data".to_string(),
        });
    }
    if stored.arg == 0 {
        return Err(Error::InvalidData {
            message: "pagesize cannot be 0".to_string(),
        });
    }
    Ok(stored.arg as usize)
}

/// The size of the image according to one of its files (AFFLIB's `af_read_sizes`): the `imagesize`
/// segment, or else the end of the last page.
///
/// What is encrypted is decrypted with `key` also when `auto_decrypt` is off, as in AFFLIB, which
/// reads the size before a caller can turn the option off.
fn image_size_of(
    file: &Aff1File,
    key: Option<&AffKey>,
    decrypts: bool,
    page_size: usize,
) -> Result<u64> {
    match (size_segment(file, format::SEG_IMAGESIZE, decrypts), key) {
        (Some((stored, false)), _) => return read_aff_quad(stored.data),
        (Some((stored, true)), Some(key)) => {
            return read_aff_quad(&key.decrypt(format::SEG_IMAGESIZE, stored.data)?);
        }
        // Without the key, the last page can still tell.
        (Some((_, true)), None) | (None, _) => {}
    }

    let files = std::slice::from_ref(file);
    let pages = index_pages(files, decrypts);
    let Some((&number, page)) = pages.iter().max_by_key(|&(number, _)| number) else {
        return Ok(0);
    };
    let stored = page.stored(files);
    let is_compressed = stored.arg & format::AF_PAGE_COMPRESSED != 0;
    let len = if key.is_none() && page.name.ends_with(format::AES256_SUFFIX) && !is_compressed {
        decrypted_len(stored.data.len())?.min(page_size) as u64
    } else {
        let data = page.data(number, stored, key.ok_or(NO_KEY))?;
        decoded_len(stored.arg, &data, page_size)?
    };
    Ok(number.saturating_mul(page_size as u64).saturating_add(len))
}

/// Reads an AFFLIB `aff_quad` (8 bytes) as `u64`.
///
/// The encoding is **little-endian in 32-bit words**:
/// - bytes `[0..4]` are the low 32 bits in network order (`htonl(low)`),
/// - bytes `[4..8]` are the high 32 bits in network order (`htonl(high)`).
fn read_aff_quad(bytes: &[u8]) -> Result<u64> {
    let bytes = bytes.try_into().map_err(|_| Error::InvalidData {
        message: "imagesize segment must be 8 bytes".to_string(),
    })?;
    Ok(u64::from_be_bytes(bytes).rotate_left(32))
}
