//! Reads the content of an image from its page segments.

use super::aff1::{Aff1File, SegmentEntry, StoredSegment};
use super::page::{
    PageCache, compression, copy_page_bytes, decode_page, decoded_len, decrypted_len, visit_page,
};
use super::segments::Segments;
use crate::format;
use crate::key::{AffKey, NO_KEY};
use crate::{Error, Result};
use forensic_image::ReadAt;
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::HashMap;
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

/// The segment that a page is read from.
#[derive(Clone, Copy)]
struct PageSegment {
    /// The index of its file.
    file: usize,
    entry: SegmentEntry,
    /// Its name ends with `/aes256`.
    encrypted: bool,
    /// Its name is `seg<N>`, which early AFF writers used for `page<N>`.
    deprecated: bool,
}

impl PageReader {
    pub(crate) fn new(
        segments: Arc<Segments>,
        page_size: usize,
        cache_pages: NonZeroUsize,
    ) -> Result<Self> {
        // In an AFD, a file can give a smaller size than another one and still store pages past it.
        let mut image_size = 0;
        for file in &segments.files {
            image_size = image_size.max(image_size_of(&segments, file, page_size)?);
        }
        Ok(Self {
            page_size,
            image_size,
            pages: index_pages(&segments),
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
        let stored = self.segments.files[page.file].stored(page.entry);
        // The cache holds only pages that had to be decrypted or decompressed. A read of a page
        // that is stored as it reads, or that is all zeros, does not wait for its lock.
        let compression = compression(stored.arg);
        let cacheable = compression != Some(format::AF_PAGE_COMP_ALG_ZERO)
            && (page.encrypted || compression.is_some());
        if cacheable && let Some(decoded) = self.cache.get(number) {
            copy_page_bytes(&decoded, within, buf);
            return Ok(());
        }
        let data = page.data(number, stored, self.segments.decryption_key())?;
        match decode_page(stored.arg, data, self.page_size)? {
            Cow::Borrowed(bytes) => copy_page_bytes(bytes, within, buf),
            Cow::Owned(bytes) => copy_page_bytes(&self.cache.insert(number, bytes), within, buf),
        }
        Ok(())
    }

    /// Gives `visit` the bytes that the segment of page `number` decodes to, in parts. The bytes can
    /// be fewer than a page anywhere in the image, and they do not end with the image.
    ///
    /// Returns `false` when the image has no segment that it can read for the page: none at all,
    /// or an encrypted one that it does not decrypt.
    pub(crate) fn visit_page(&self, number: u64, visit: &mut dyn FnMut(&[u8])) -> io::Result<bool> {
        let key = self.segments.decryption_key();
        let readable = |page: &&PageSegment| !page.encrypted || key.is_ok();
        let Some(page) = self.pages.get(&number).filter(readable) else {
            return Ok(false);
        };
        let stored = self.segments.files[page.file].stored(page.entry);
        visit_page(
            stored.arg,
            &page.data(number, stored, key)?,
            self.page_size,
            visit,
        )?;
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
    /// Reads the name of a stored segment, and gives the number of the page that it holds.
    fn new(file: usize, name: &str, entry: SegmentEntry) -> Option<(u64, Self)> {
        let plain_name = name.strip_suffix(format::AES256_SUFFIX);
        let encrypted = plain_name.is_some();
        let plain_name = plain_name.unwrap_or(name);
        let page = Self {
            file,
            entry,
            encrypted,
            deprecated: plain_name.starts_with("seg"),
        };
        Some((format::page_number(plain_name)?, page))
    }

    /// The order in which the image takes the segments that can hold one page, lowest first: by
    /// [`Segments::precedence`], and of the segments that it can read `page<N>` before `seg<N>`, as
    /// in AFFLIB's `af_get_page_raw`.
    fn rank(&self, segments: &Segments) -> (bool, bool, bool) {
        let (unreadable, plain) = segments.precedence(self.encrypted);
        (unreadable, self.deprecated, plain)
    }

    /// The data of the segment, decrypted when it is encrypted. `key` is the key, or the reason why
    /// there is none.
    fn data<'a>(
        &self,
        number: u64,
        stored: StoredSegment<'a>,
        key: std::result::Result<&AffKey, &'static str>,
    ) -> io::Result<Cow<'a, [u8]>> {
        if !self.encrypted {
            return Ok(Cow::Borrowed(stored.data));
        }
        // Nobody knows the bytes of a page that is not decrypted, so the read must fail: zeros, or
        // the encrypted bytes, would pass for the content of the disk.
        let key =
            key.map_err(|why| io::Error::other(format!("page {number} is encrypted, and {why}")))?;
        // AFFLIB encrypts a segment with its name.
        let prefix = if self.deprecated { "seg" } else { "page" };
        let data = key.decrypt(&format!("{prefix}{number}"), stored.data)?;
        Ok(Cow::Owned(data))
    }
}

/// Finds the segment to read for each page.
///
/// A page can be stored more than once: as `page<N>` or under the deprecated name `seg<N>`, and
/// plain or encrypted. The one of the lowest [`PageSegment::rank`] counts, and of equal names the
/// first file's.
fn index_pages(segments: &Segments) -> HashMap<u64, PageSegment> {
    let mut pages: HashMap<u64, PageSegment> = HashMap::new();
    for (file, entries) in segments.files.iter().enumerate() {
        for (name, entry) in entries.entries() {
            let Some((number, page)) = PageSegment::new(file, name, entry) else {
                continue;
            };
            let known = pages.get(&number);
            if known.is_none_or(|known| page.rank(segments) < known.rank(segments)) {
                pages.insert(number, page);
            }
        }
    }
    pages
}

/// The page size of an image, which all of its files must agree on.
pub(crate) fn page_size(segments: &Segments) -> Result<usize> {
    let page_size = page_size_of(segments, &segments.files[0])?;
    for file in &segments.files[1..] {
        if page_size_of(segments, file)? != page_size {
            return Err(Error::InvalidData {
                message: "AFD pagesize mismatch across subfiles".to_string(),
            });
        }
    }
    Ok(page_size)
}

/// AFFLIB stores the page size in the `arg` field, which it does not encrypt.
fn page_size_of(segments: &Segments, file: &Aff1File) -> Result<usize> {
    let files = std::slice::from_ref(file);
    let (stored, _) = [format::SEG_PAGESIZE, format::SEG_SEGSIZE_DEPRECATED]
        .iter()
        .find_map(|name| segments.lookup(files, name))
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
/// What is encrypted is decrypted with the key also when `auto_decrypt` is off, as in AFFLIB, which
/// reads the size before a caller can turn the option off.
fn image_size_of(segments: &Segments, file: &Aff1File, page_size: usize) -> Result<u64> {
    let files = std::slice::from_ref(file);
    let key = segments.key.as_ref();
    match (segments.lookup(files, format::SEG_IMAGESIZE), key) {
        (Some((stored, false)), _) => return read_aff_quad(stored.data),
        (Some((stored, true)), Some(key)) => {
            return read_aff_quad(&key.decrypt(format::SEG_IMAGESIZE, stored.data)?);
        }
        // Without the key, the last page can still tell.
        (Some((_, true)), None) | (None, _) => {}
    }

    let pages = file.entries();
    let pages = pages.filter_map(|(name, entry)| PageSegment::new(0, name, entry));
    let last = pages.max_by_key(|(number, page)| (*number, Reverse(page.rank(segments))));
    let Some((number, page)) = last else {
        return Ok(0);
    };
    let stored = file.stored(page.entry);
    let len = if key.is_none() && page.encrypted && compression(stored.arg).is_none() {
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
