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
use std::path::{Path, PathBuf};

/// Opens the raw files of the AFM image whose metadata is in the file `path`, parsed as `files`.
pub(crate) fn open_raw(path: &Path, files: &[Aff1File]) -> Result<SplitRawImage> {
    let raw_path = replace_extension(path, &read_raw_extension(files)?)?;
    Ok(SplitRawImage::open(raw_path)?)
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
