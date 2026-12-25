//! Shared abstractions for reading from disk images.
//!
//! Many forensic formats provide a **logical** byte-addressable view of a disk (or partition)
//! even when the underlying container is segmented, compressed, sparse, or encrypted.
//! This crate defines a minimal random-access API (`ReadAt`) that higher-level parsers can
//! depend on without committing to a specific container format.
//!
//! It also holds what the image readers share:
//!
//! - [`RawImage`], a plain file read as an image;
//! - [`ReadAtCursor`], which reads any [`ReadAt`] as `Read + Seek`;
//! - [`Error`], the error type of the VMDK, VHD and VHDX readers;
//! - [`linked`]: finding and checking the files an image names by path, such as the parent of a
//!   differencing disk, and opening a chain of such parents.
//!
//! For the tools that read images, [`output`] opens an output file only where no data is, so that a
//! tool cannot write over its evidence.
//!
//! ## Design goals
//!
//! - **Small API surface**: only what most parsers need (length + random reads).
//! - **No `unsafe`**: implementations can be fully safe Rust.
//! - **Format-agnostic**: nothing here knows a container format or a file system. The readers
//!   of each format live in crates of their own.
//!
//! ## Example
//!
//! ```no_run
//! use forensic_image::ReadAt;
//! use std::sync::Arc;
//!
//! # fn open_some_image() -> Arc<dyn ReadAt> { todo!() }
//! let img = open_some_image();
//! let mut sector0 = [0u8; 512];
//! img.read_exact_at(0, &mut sector0).unwrap();
//! ```

#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(debug_assertions), deny(clippy::dbg_macro))]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod cursor;
mod error;
pub mod linked;
pub mod output;
mod raw;

use std::io;
use std::sync::Arc;

pub use cursor::ReadAtCursor;
pub use error::{Error, Result};
pub use raw::RawImage;

/// Random-access reading over an image-like source.
///
/// Implementations should treat the image as a **logical byte array** of length `len()`.
/// Reads beyond `len()` must return `UnexpectedEof`.
pub trait ReadAt: Send + Sync {
    /// Returns the logical image size in bytes.
    fn len(&self) -> u64;

    /// Reads exactly `buf.len()` bytes starting at `offset`.
    ///
    /// Implementations must return `UnexpectedEof` if the requested range is out of bounds.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Returns `true` iff `len() == 0`.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// An image shared behind an [`Arc`] reads as the image does.
impl<T: ReadAt + ?Sized> ReadAt for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_exact_at(offset, buf)
    }
}
