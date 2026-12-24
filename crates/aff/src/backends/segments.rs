//! The segments of an image, across all of its files.

use super::aff1::{Aff1File, StoredSegment};
use crate::format::AES256_SUFFIX;
use crate::key::{AffKey, NO_KEY, find_key};
use crate::{AffOpenOptions, Result};
use std::io;

/// A segment of an image. Its data is decrypted when the image decrypts it.
#[derive(Debug, Clone)]
pub struct Segment {
    /// Segment name (e.g. `pagesize`, `imagesize`, `page0`).
    pub name: String,
    /// Segment `arg` field (AFFLIB calls this `flag` in `af_segment_head`).
    pub arg: u32,
    /// Segment data bytes.
    pub data: Vec<u8>,
}

/// The files of an image and the key to them.
pub(crate) struct Segments {
    /// One file, or the files of an AFD directory in their order.
    pub(crate) files: Vec<Aff1File>,
    pub(crate) key: Option<AffKey>,
    auto_decrypt: bool,
}

impl Segments {
    pub(crate) fn new(files: Vec<Aff1File>, opts: &AffOpenOptions) -> Result<Self> {
        Ok(Self {
            key: find_key(&files, opts)?,
            files,
            auto_decrypt: opts.auto_decrypt,
        })
    }

    /// The key that this image decrypts segments with, or the reason why it leaves them as they
    /// are, which ends the sentence "page N is encrypted, and ...".
    pub(crate) fn decryption_key(&self) -> std::result::Result<&AffKey, &'static str> {
        match &self.key {
            None => Err(NO_KEY),
            Some(_) if !self.auto_decrypt => Err("`auto_decrypt` is off"),
            Some(key) => Ok(key),
        }
    }

    /// The names of all stored segments, sorted.
    pub(crate) fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.files.iter().flat_map(Aff1File::names).collect();
        names.sort_unstable();
        names.dedup();
        names.into_iter().map(str::to_string).collect()
    }

    /// Tells whether [`Segments::read`] would find a segment of this name, without reading its
    /// data: a page segment can hold megabytes.
    pub(crate) fn contains(&self, name: &str) -> bool {
        find(&self.files, name).is_some()
            || self.decryption_key().is_ok() && find(&self.files, &encrypted(name)).is_some()
    }

    pub(crate) fn read(&self, name: &str) -> io::Result<Option<Segment>> {
        read_segment(&self.files, name, self.decryption_key().ok())
    }
}

/// The name under which AFFLIB stores the encrypted segment `name`.
pub(crate) fn encrypted(name: &str) -> String {
    format!("{name}{AES256_SUFFIX}")
}

/// Finds a segment by the name that it is stored under. The first file that has it counts.
pub(crate) fn find<'a>(files: &'a [Aff1File], name: &str) -> Option<StoredSegment<'a>> {
    files.iter().find_map(|file| file.get(name))
}

/// Reads segment `name` as AFFLIB's `af_get_seg` does: with a key, an encrypted segment of any file
/// comes before a plain one.
pub(crate) fn read_segment(
    files: &[Aff1File],
    name: &str,
    key: Option<&AffKey>,
) -> io::Result<Option<Segment>> {
    let segment = |arg, data| Segment {
        name: name.to_string(),
        arg,
        data,
    };
    if let Some(key) = key
        && let Some(stored) = find(files, &encrypted(name))
    {
        let data = key.decrypt(name, stored.data)?;
        return Ok(Some(segment(stored.arg, data)));
    }
    Ok(find(files, name).map(|stored| segment(stored.arg, stored.data.to_vec())))
}
