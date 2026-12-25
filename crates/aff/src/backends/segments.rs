//! The segments of an image, across all of its files.

use super::aff1::{Aff1File, StoredSegment};
use crate::format::AES256_SUFFIX;
use crate::key::{AffKey, NO_KEY, find_key};
use crate::{AffOpenOptions, Result};
use std::borrow::Cow;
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

/// What files have of a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SegmentCopy<T> {
    /// They do not store the segment.
    Absent,
    /// They store the segment encrypted, and the image does not decrypt it.
    NotDecrypted,
    /// The segment was read.
    Read(T),
}

impl<T> SegmentCopy<T> {
    /// Applies `f` to what was read.
    #[cfg(feature = "crypto")]
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> SegmentCopy<U> {
        match self {
            Self::Absent => SegmentCopy::Absent,
            Self::NotDecrypted => SegmentCopy::NotDecrypted,
            Self::Read(read) => SegmentCopy::Read(f(read)),
        }
    }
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

    /// Tells whether the image decrypts its segments.
    pub(crate) fn decrypts(&self) -> bool {
        self.decryption_key().is_ok()
    }

    /// The order in which the image takes the forms of a segment, lowest first. What it can read
    /// comes before an encrypted segment that it cannot decrypt. Then an encrypted segment comes
    /// before a plain one, as in AFFLIB's `af_get_seg`.
    pub(crate) fn precedence(&self, encrypted: bool) -> (bool, bool) {
        (encrypted && !self.decrypts(), !encrypted)
    }

    /// Finds the segment that stands for `name` in `files`, which are the files of the image or one
    /// of them, and tells whether it is encrypted.
    ///
    /// A file can store a name twice, plain and encrypted. The one that comes first by
    /// [`Segments::precedence`] counts everywhere, so that the image reads what
    /// [`Segments::read`] gives, whose signature is checked: a segment that someone adds in the
    /// other form changes nothing. An encrypted segment that the image does not decrypt is found
    /// when it is alone, because the sizes of the image can still be read from it.
    pub(crate) fn lookup<'a>(
        &self,
        files: &'a [Aff1File],
        name: &str,
    ) -> Option<(StoredSegment<'a>, bool)> {
        let plain = find(files, name).map(|stored| (stored, false));
        let encrypted = find(files, &encrypted(name)).map(|stored| (stored, true));
        let found = [plain, encrypted].into_iter().flatten();
        found.min_by_key(|&(_, encrypted)| self.precedence(encrypted))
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
        let found = self.lookup(&self.files, name);
        found.is_some_and(|(_, encrypted)| !encrypted || self.decrypts())
    }

    /// Reads segment `name` as AFFLIB's `af_get_seg` does: an image that decrypts takes an encrypted
    /// segment of any file before a plain one.
    pub(crate) fn read(&self, name: &str) -> io::Result<Option<Segment>> {
        Ok(match self.copy_in(&self.files, name)? {
            SegmentCopy::Read((arg, data)) => Some(Segment {
                name: name.to_string(),
                arg,
                data: data.into_owned(),
            }),
            SegmentCopy::Absent | SegmentCopy::NotDecrypted => None,
        })
    }

    /// Reads segment `name` from `files`, which are the files of the image or one of them: its arg,
    /// and its data, which is decrypted when the segment is stored encrypted.
    pub(super) fn copy_in<'a>(
        &self,
        files: &'a [Aff1File],
        name: &str,
    ) -> io::Result<SegmentCopy<(u32, Cow<'a, [u8]>)>> {
        let data = match (self.lookup(files, name), self.decryption_key()) {
            (None, _) => return Ok(SegmentCopy::Absent),
            (Some((stored, false)), _) => (stored.arg, Cow::Borrowed(stored.data)),
            (Some((stored, true)), Ok(key)) => {
                (stored.arg, Cow::Owned(key.decrypt(name, stored.data)?))
            }
            (Some((_, true)), Err(_)) => return Ok(SegmentCopy::NotDecrypted),
        };
        Ok(SegmentCopy::Read(data))
    }
}

/// The name under which AFFLIB stores the encrypted segment `name`.
fn encrypted(name: &str) -> String {
    format!("{name}{AES256_SUFFIX}")
}

/// Finds a segment by the name that it is stored under. The first file that has it counts.
pub(crate) fn find<'a>(files: &'a [Aff1File], name: &str) -> Option<StoredSegment<'a>> {
    files.iter().find_map(|file| file.get(name))
}
