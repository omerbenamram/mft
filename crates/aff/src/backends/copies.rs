//! What the check of the signatures reads of an image: every copy of a segment.
//!
//! [`AffImage::read_segment`] gives one copy, and each file of an AFD directory can have its own.

use super::AffImage;
use super::open::Content;
use super::page::{compression, decode_page, decoded_len};
use super::segments::Segment;
use crate::format;
use std::borrow::Cow;
use std::io::{self, ErrorKind};
use std::slice;

/// What [`AffImage::visit_page_copy`] found.
pub(crate) enum PageCopy {
    /// The file has no copy that the image can read.
    Missing,
    /// The copy does not decode, so it has no content.
    Damaged,
    /// The copy was visited, and its segment has this arg.
    Visited { arg: u32 },
}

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

    /// Gives `visit` the bytes that a file's copy of the page segment `name` decodes to, in parts.
    ///
    /// This is the page of AFFLIB's `af_get_page`, which a mode 1 signature covers. The bytes can be
    /// fewer than a page anywhere in the image. In an AFM container they are the page up to the end
    /// of the raw files.
    pub(crate) fn visit_page_copy(
        &self,
        file: usize,
        name: &str,
        visit: &mut dyn FnMut(&[u8]),
    ) -> io::Result<PageCopy> {
        if let Some((raw, number)) = self.raw_page(name) {
            return Ok(if raw.visit(number, visit)? {
                PageCopy::Visited { arg: 0 }
            } else {
                PageCopy::Missing
            });
        }
        let Some(page) = self.read_copy(file, name)? else {
            return Ok(PageCopy::Missing);
        };
        match visit_page(page.arg, &page.data, self.page_size, visit) {
            Ok(()) => Ok(PageCopy::Visited { arg: page.arg }),
            // These say nothing about the page: this build cannot decode it, or not on this machine.
            Err(e) if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::OutOfMemory) => Err(e),
            Err(_) => Ok(PageCopy::Damaged),
        }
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
