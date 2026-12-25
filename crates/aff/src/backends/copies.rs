//! What the check of the signatures reads of an image: every copy of a segment.
//!
//! [`AffImage::read_segment`] gives one copy, and each file of an AFD directory can have its own.

use super::AffImage;
use super::open::Content;
use super::page::{compression, decode_page, decoded_len};
use super::segments::Segment;
use crate::format;
use std::borrow::Cow;
use std::{io, slice};

impl AffImage {
    /// The number of files that store segments: one, or those of an AFD directory.
    pub(crate) fn file_count(&self) -> usize {
        self.segments.files.len()
    }

    /// Reads the copy of a segment that the file of this index has.
    pub(crate) fn read_copy(&self, file: usize, name: &str) -> io::Result<Option<Segment>> {
        if self.raw_page(name).is_some() {
            return self.read_segment(name);
        }
        let file = slice::from_ref(&self.segments.files[file]);
        self.segments.read_from(file, name)
    }

    /// Tells whether the file of this index stores the segment `name` only encrypted, while the image
    /// does not decrypt it. [`AffImage::read_copy`] finds no copy then, and the size of the image
    /// can still come from that file.
    pub(crate) fn has_unread_copy(&self, file: usize, name: &str) -> bool {
        let file = slice::from_ref(&self.segments.files[file]);
        let stored = self.segments.lookup(file, name).is_some();
        stored && self.raw_page(name).is_none() && self.segments.readable(file, name).is_none()
    }

    /// Gives `visit` the bytes that a file's copy of the page segment `name` decodes to, in parts,
    /// and returns `false` when the file has no copy that the image can read.
    ///
    /// This is the page of AFFLIB's `af_get_page`, which a mode 1 signature covers. The bytes can be
    /// fewer than a page anywhere in the image. In an AFM container they are the page up to the end
    /// of the raw files.
    pub(crate) fn visit_page_copy(
        &self,
        file: usize,
        name: &str,
        visit: &mut dyn FnMut(&[u8]),
    ) -> io::Result<bool> {
        if let Some((raw, number)) = self.raw_page(name) {
            raw.visit(number, visit)?;
            return Ok(true);
        }
        let Some(page) = self.read_copy(file, name)? else {
            return Ok(false);
        };
        visit_page(page.arg, &page.data, self.page_size, visit)?;
        Ok(true)
    }

    /// The number of pages that only [`AffImage::read_segment`] knows, and not
    /// [`AffImage::segment_names`]: those in the raw files of an AFM container.
    pub(crate) fn raw_page_count(&self) -> u64 {
        match &*self.content {
            Content::Pages(_) => 0,
            Content::Raw(raw) => raw.count(),
        }
    }
}

/// Gives `visit` the page that a page segment holds, in parts: at most `page_size` bytes, with the
/// zeros that a ZERO page stands for.
fn visit_page(
    flags: u32,
    data: &[u8],
    page_size: usize,
    visit: &mut dyn FnMut(&[u8]),
) -> io::Result<()> {
    if compression(flags) != Some(format::AF_PAGE_COMP_ALG_ZERO) {
        visit(&decode_page(flags, Cow::Borrowed(data), page_size)?);
        return Ok(());
    }
    let zeros = [0; 64 * 1024];
    let mut left = decoded_len(flags, data, page_size)?;
    while left > 0 {
        let part = &zeros[..left.min(zeros.len() as u64) as usize];
        visit(part);
        left -= part.len() as u64;
    }
    Ok(())
}
