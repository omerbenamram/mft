//! Expert Witness Compression Format (EWF) reader/writer.
//!
//! This crate is a Rust implementation of the EWF family of formats (e.g. EnCase `.E01`, SMART
//! `.S01`, EnCase EWF2 `.Ex01`, and the logical evidence variants `.L01`/`.Lx01`).
//!
//! The implementation is intended to be **spec-driven** and **compatible with libewf** (see the
//! pinned libewf reference commit in `external/refs/repos/libyal__libewf.commit`).
//!
//! Note: The public API is stabilized as part of the crate extraction work. Expect additions as we
//! expand format coverage (EWF2, delta/shadow files, write resume, etc.).
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod error;
mod ewf1;
mod ewf2;
mod info;
mod util;

pub mod delta;
pub mod metadata;
pub mod reader;
pub mod writer;

pub use delta::EwfDelta;
pub use error::{Error, Result};
pub use info::{EwfCompression, EwfFileFormat, EwfFormat, EwfInfo};
pub use reader::{EwfReader, LefEntry, LefExtent, LefReader, VerifyOptions};
pub use writer::{Ewf2CompressionMethod, Ewf2Writer, Ewf2WriterOptions, EwfWriter};

/// Tells whether `head`, the first bytes of a file, start a segment file of a disk image: the
/// EWF1 (`.E01`, `.S01`) or EWF2 (`.Ex01`) `EVF` signature.
///
/// Logical evidence files (`.L01`, `.Lx01`) are not disk images and are not recognised here.
pub fn probe(head: &[u8]) -> bool {
    head.starts_with(&ewf1::EWF1_EVF_SIGNATURE)
        || head.starts_with(&ewf2::file_header::EWF2_EVF_SIGNATURE)
}
