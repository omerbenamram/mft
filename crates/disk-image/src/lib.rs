//! Opens a disk image of any format the workspace reads: raw, EWF, AFF, VMDK, VHD and VHDX.
//!
//! [`Image::open`] chooses the format by the file's content, and [`Image`] reads the image as
//! one byte array through [`ReadAt`]. Each format is read by a crate of its own; this crate only
//! tells them apart, so a tool can open any image without depending on a file system crate.
#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod aff;
mod ewf;

use std::io;
use std::path::Path;

pub use forensic_image::{RawImage, ReadAt};
pub use vhdx::{VhdImage, VhdxImage};
pub use vmdk::VmdkImage;

pub use aff::AffImage;
pub use ewf::EwfImage;

/// A disk image of any format this crate reads.
#[derive(Debug)]
pub enum Image {
    Raw(RawImage),
    Ewf(EwfImage),
    Aff(AffImage),
    Vmdk(VmdkImage),
    Vhd(VhdImage),
    Vhdx(VhdxImage),
}

impl Image {
    /// Opens a disk image, choosing the format by the file's content.
    ///
    /// The signature at the start of the file picks EWF (`EVF`), AFF (`AFF10`), VHDX
    /// (`vhdxfile`) or VMDK (a sparse extent, or a descriptor that starts with
    /// `# Disk DescriptorFile`); a VHD footer at its end (or its copy at the start) picks VHD.
    /// ESXi `COWD` and `SESPARSE` extents are told by their signature too, and refused as
    /// unsupported.
    ///
    /// The extension decides only when no signature matches. A `.vmdk` is then opened as a
    /// descriptor when it is one, and as a raw image otherwise: it is a flat extent (such as an
    /// ESXi `-flat.vmdk` whose descriptor is missing), whose bytes are the disk. A change-tracking
    /// file (`-ctk.vmdk`) is refused as unsupported instead. A file named `.E01`/`.S01`/`.Ex01`,
    /// `.aff`, `.vhd`/`.avhd` or `.vhdx`/`.avhdx` gets that format's error. Any other file is a
    /// raw image.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use disk_image::{Image, ReadAt};
    ///
    /// let img = Image::open("evidence/server.vmdk")?;
    /// let mut sector0 = [0u8; 512];
    /// img.read_exact_at(0, &mut sector0)?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let file = RawImage::open(path)?;
        let mut head = [0u8; 512];
        let head = &mut head[..file.len().min(512) as usize];
        file.read_exact_at(0, head)?;

        if ::ewf::probe(head) {
            return Ok(Image::Ewf(EwfImage::open(path)?));
        }
        if ::aff::probe(head) {
            return Ok(Image::Aff(AffImage::open(path)?));
        }
        if VhdxImage::probe(head) {
            return Ok(Image::Vhdx(VhdxImage::open(path)?));
        }
        if VmdkImage::probe(head) {
            return Ok(Image::Vmdk(VmdkImage::open(path)?));
        }
        if VhdImage::probe(&file)? {
            return Ok(Image::Vhd(VhdImage::open(path)?));
        }

        let extension = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        Ok(match extension.as_str() {
            "e01" | "s01" | "ex01" => Image::Ewf(EwfImage::open(path)?),
            "aff" => Image::Aff(AffImage::open(path)?),
            "vhd" | "avhd" => Image::Vhd(VhdImage::open(path)?),
            "vhdx" | "avhdx" => Image::Vhdx(VhdxImage::open(path)?),
            "vmdk" => match VmdkImage::open(path) {
                Err(vmdk::Error::Unrecognized(_)) => Image::Raw(file),
                vmdk => Image::Vmdk(vmdk?),
            },
            _ => Image::Raw(file),
        })
    }

    /// The image's size in bytes.
    pub fn len(&self) -> u64 {
        self.inner().len()
    }

    /// Returns `true` when the image has no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn inner(&self) -> &dyn ReadAt {
        match self {
            Image::Raw(x) => x,
            Image::Ewf(x) => x,
            Image::Aff(x) => x,
            Image::Vmdk(x) => x,
            Image::Vhd(x) => x,
            Image::Vhdx(x) => x,
        }
    }
}

impl ReadAt for Image {
    fn len(&self) -> u64 {
        self.inner().len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner().read_exact_at(offset, buf)
    }
}
