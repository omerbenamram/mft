//! Read-only reader for VMware virtual disks (VMDK).
//!
//! [`VmdkImage`] opens a VMDK and reads its virtual disk through [`forensic_image::ReadAt`], so
//! the tools of this workspace (the `ntfs` reader, for one) read a virtual machine's disk without
//! converting it to a raw image first. See [`VmdkImage`] for the disk and extent types it reads
//! and the ones it refuses.
//!
//! The format follows VMware's "Virtual Disk Format" 1.1 and 5.0 and the libvmdk documentation
//! (<https://github.com/libyal/libvmdk/blob/main/documentation>). The crate does not write VMDKs.
#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod descriptor;
mod error;
mod image;
mod sparse;

pub use descriptor::{AccessMode, Descriptor, ExtentDescriptor, ExtentType, MAX_DESCRIPTOR_BYTES};
pub use error::{Error, Result};
pub use image::VmdkImage;
