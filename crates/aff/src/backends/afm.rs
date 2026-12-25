//! AFM (`.afm`) backend.
//!
//! An AFM container is a **compound** format:
//! - Metadata is stored as an AFF1 file (segments) in the `.afm` path.
//! - The disk bytes are stored as one or more split-raw files, where the first file extension
//!   is given by the segment `raw_image_file_extension` (usually `"000"`).
//!
//! So the pages come from the raw files, and all other segments from the `.afm` file.

use super::aff1::Aff1File;
use super::segments::find;
use super::split_raw::SplitRawImage;
use crate::format;
use crate::{Error, Result};
use forensic_image::ReadAt;
use std::io;
use std::path::{Path, PathBuf};

/// The pages of an AFM image, which are in its raw files.
pub(crate) struct RawPages {
    pub(crate) files: SplitRawImage,
    page_size: u64,
}

impl RawPages {
    /// Opens the raw files of the AFM image whose metadata is in the file `path`, parsed as `files`.
    pub(crate) fn open(path: &Path, files: &[Aff1File], page_size: usize) -> Result<Self> {
        let raw_path = replace_extension(path, &read_raw_extension(files)?)?;
        Ok(Self {
            files: SplitRawImage::open(raw_path)?,
            page_size: page_size as u64,
        })
    }

    /// The number of pages up to the end of the raw files.
    #[cfg(feature = "crypto")]
    pub(crate) fn count(&self) -> u64 {
        self.files.len().div_ceil(self.page_size)
    }

    /// Gives `visit` page `number` in parts: the page up to the end of the raw files, which is
    /// nothing for a page past it.
    pub(crate) fn visit(&self, number: u64, visit: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        let len = self.files.len();
        let start = number.saturating_mul(self.page_size).min(len);
        let end = start.saturating_add(self.page_size).min(len);
        // In parts, because the page size is a field of the file and can be 4 GiB.
        let mut part = vec![0; (end - start).min(1024 * 1024) as usize];
        for start in (start..end).step_by(part.len().max(1)) {
            let part = &mut part[..(end - start).min(1024 * 1024) as usize];
            self.files.read_exact_at(start, part)?;
            visit(part);
        }
        Ok(())
    }
}

fn read_raw_extension(files: &[Aff1File]) -> Result<String> {
    let seg = find(files, format::AF_RAW_IMAGE_FILE_EXTENSION).ok_or(Error::InvalidFormat {
        message: "AFM missing raw_image_file_extension segment",
    })?;

    let s = std::str::from_utf8(seg.data).map_err(|_| Error::InvalidData {
        message: "AFM raw_image_file_extension is not UTF-8".to_string(),
    })?;
    let s = s.trim_matches(char::from(0)).trim();

    if s.is_empty() {
        return Err(Error::InvalidData {
            message: "AFM raw_image_file_extension is empty".to_string(),
        });
    }
    if s.len() != 3 {
        return Err(Error::InvalidData {
            message: "AFM raw_image_file_extension must be 3 characters".to_string(),
        });
    }
    if s.contains('.') || s.contains('/') || s.contains('\\') {
        return Err(Error::InvalidData {
            message: "AFM raw_image_file_extension contains invalid characters".to_string(),
        });
    }

    Ok(s.to_string())
}

fn replace_extension(path: &Path, new_ext: &str) -> Result<PathBuf> {
    let Some(old_ext) = path.extension().and_then(|e| e.to_str()) else {
        return Err(Error::InvalidData {
            message: "AFM path has no extension".to_string(),
        });
    };
    if old_ext.len() != 3 {
        return Err(Error::InvalidData {
            message: "AFM path extension must be 3 characters".to_string(),
        });
    }
    Ok(path.with_extension(new_ext))
}
