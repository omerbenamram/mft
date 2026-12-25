//! What the check of the signatures reads of an image: every copy of a segment.
//!
//! [`AffImage::read_segment`] gives one copy, and each file of an AFD directory can have its own.

use super::AffImage;
use super::page::{compression, decode_page, decoded_len};
use super::segments::SegmentCopy;
use crate::format;
use std::borrow::Cow;
use std::{io, slice};

impl AffImage {
    /// The number of files that store segments: one, or those of an AFD directory.
    pub(crate) fn file_count(&self) -> usize {
        self.segments.files.len()
    }

    /// Reads the copy of a segment that the file of this index has: its arg and its data.
    pub(crate) fn read_copy(
        &self,
        file: usize,
        name: &str,
    ) -> io::Result<SegmentCopy<(u32, Cow<'_, [u8]>)>> {
        if self.raw_page(name).is_some() {
            return Ok(match self.read_segment(name)? {
                Some(page) => SegmentCopy::Read((page.arg, Cow::Owned(page.data))),
                None => SegmentCopy::Absent,
            });
        }
        let file = slice::from_ref(&self.segments.files[file]);
        self.segments.copy_in(file, name)
    }

    /// The arg of each file's copy of the segment `name`. This does not read the data of the
    /// segment, and a page of raw files has no arg.
    pub(crate) fn copy_args(&self, name: &str) -> Vec<u32> {
        if self.raw_page(name).is_some() {
            return Vec::new();
        }
        let files = self.segments.files.iter().map(slice::from_ref);
        let stored = files.filter_map(|file| self.segments.lookup(file, name));
        stored.map(|(segment, _)| segment.arg).collect()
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
    ) -> io::Result<SegmentCopy<()>> {
        if let Some((raw, number)) = self.raw_page(name) {
            return Ok(if raw.visit(number, visit)? {
                SegmentCopy::Read(())
            } else {
                SegmentCopy::Absent
            });
        }
        Ok(match self.read_copy(file, name)? {
            SegmentCopy::Read((arg, data)) => {
                visit_page(arg, &data, self.page_size(), visit)?;
                SegmentCopy::Read(())
            }
            SegmentCopy::Absent => SegmentCopy::Absent,
            SegmentCopy::NotDecrypted => SegmentCopy::NotDecrypted,
        })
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
