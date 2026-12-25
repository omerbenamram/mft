//! AFD (AFF directory) containers.
//!
//! An AFD container is a directory containing multiple `.aff` files named like:
//! - `file_000.aff`
//! - `file_001.aff`
//! - ...
//!
//! Together they hold the segments of one image.

use super::aff1::Aff1File;
use crate::{Error, Result};
use std::path::Path;

/// Opens the files of an AFD directory, in the order of their numbers.
pub(crate) fn open_files(dir: &Path) -> Result<Vec<Aff1File>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_afd_file_name) {
            paths.push(entry.path());
        }
    }
    if paths.is_empty() {
        return Err(Error::InvalidFormat {
            message: "AFD directory contains no file_###.aff entries",
        });
    }

    // Each number has three digits, so this is the order of the numbers.
    paths.sort();
    paths.iter().map(|path| Aff1File::open(path)).collect()
}

/// Matches `file_###.aff`.
fn is_afd_file_name(name: &str) -> bool {
    name.strip_prefix("file_")
        .and_then(|rest| rest.strip_suffix(".aff"))
        .is_some_and(|number| number.len() == 3 && number.bytes().all(|b| b.is_ascii_digit()))
}
