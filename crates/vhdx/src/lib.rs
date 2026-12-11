//! Read-only readers for Hyper-V and Virtual PC virtual disks: VHDX and VHD.
//!
//! [`VhdxImage`] and [`VhdImage`] read a virtual disk through [`forensic_image::ReadAt`], so the
//! tools of this workspace (the `ntfs` reader, for one) read a virtual machine's disk without
//! converting it to a raw image first. Each type's documentation lists the variants it reads.
//!
//! VHDX follows [MS-VHDX] ("Virtual Hard Disk v2 (VHDX) File Format", Microsoft), including log
//! replay, which this crate does in memory without changing the file. VHD follows Microsoft's
//! "Virtual Hard Disk Image Format Specification" 1.0. The crate does not write images.
#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod error;
mod log;
mod util;
mod vhd;
mod vhdx;

pub use error::{Error, Result};
pub use vhd::VhdImage;
pub use vhdx::VhdxImage;
