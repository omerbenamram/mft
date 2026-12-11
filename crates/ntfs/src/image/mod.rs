//! Abstractions for reading from disk images (raw, EWF/E01, AFF, VMDK, VHDX, VHD).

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

/// The formats `Image::open` tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Raw,
    Ewf,
    Aff,
    Vmdk,
    Vhd,
    Vhdx,
}

impl Image {
    /// Opens a disk image, choosing the format by the file's extension: `.E01`/`.S01`/`.Ex01`
    /// (EWF), `.aff`, `.vmdk`, `.vhd`/`.avhd`, `.vhdx`/`.avhdx`.
    ///
    /// A file with any other extension is opened by its content: the signature of one of those
    /// formats at its start (or a VHD footer at its end) picks that format, and anything else is
    /// read as a raw image.
    ///
    /// A `.vmdk` that is neither a sparse extent nor a descriptor is a flat extent (such as an
    /// ESXi `-flat.vmdk` whose descriptor is missing), whose bytes are the disk: it is read as a
    /// raw image.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use ntfs::image::{Image, ReadAt};
    ///
    /// let img = Image::open("evidence/server.vmdk")?;
    /// let mut sector0 = [0u8; 512];
    /// img.read_exact_at(0, &mut sector0)?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let lower = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let format = match lower.as_str() {
            "e01" | "s01" | "ex01" => Format::Ewf,
            "aff" => Format::Aff,
            "vmdk" => vmdk_or_flat(path)?,
            "vhd" | "avhd" => Format::Vhd,
            "vhdx" | "avhdx" => Format::Vhdx,
            _ => sniff(path)?,
        };
        Ok(match format {
            Format::Raw => Image::Raw(RawImage::open(path)?),
            Format::Ewf => Image::Ewf(EwfImage::open(path)?),
            Format::Aff => Image::Aff(AffImage::open(path)?),
            Format::Vmdk => Image::Vmdk(VmdkImage::open(path)?),
            Format::Vhd => Image::Vhd(VhdImage::open(path)?),
            Format::Vhdx => Image::Vhdx(VhdxImage::open(path)?),
        })
    }

    pub fn len(&self) -> u64 {
        self.inner().len()
    }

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

/// Tells a VMDK sparse extent or descriptor from a flat extent, which is raw data.
fn vmdk_or_flat(path: &Path) -> io::Result<Format> {
    let format = sniff(path)?;
    if format != Format::Raw {
        return Ok(format);
    }
    // A descriptor without the `# Disk DescriptorFile` line: one that parses is a descriptor.
    let file = RawImage::open(path)?;
    if file.len() <= vmdk::MAX_DESCRIPTOR_BYTES {
        let mut text = vec![0u8; file.len() as usize];
        file.read_exact_at(0, &mut text)?;
        if vmdk::Descriptor::parse(&text, &path.display().to_string()).is_ok() {
            return Ok(Format::Vmdk);
        }
    }
    Ok(Format::Raw)
}

/// Picks a format by the file's signature; `Raw` when none matches.
fn sniff(path: &Path) -> io::Result<Format> {
    let file = RawImage::open(path)?;
    let mut head = [0u8; 64];
    let head = &mut head[..file.len().min(64) as usize];
    file.read_exact_at(0, head)?;

    let starts = |sig: &[u8]| head.starts_with(sig);
    if starts(b"EVF\x09\x0d\x0a\xff\x00") || starts(b"EVF2\x0d\x0a\x81\x00") {
        return Ok(Format::Ewf);
    }
    if starts(b"AFF10\r\n\0") {
        return Ok(Format::Aff);
    }
    if starts(b"vhdxfile") {
        return Ok(Format::Vhdx);
    }
    // A sparse extent, or a COWD extent that `VmdkImage` refuses by name.
    if starts(b"KDMV") || starts(b"COWD") {
        return Ok(Format::Vmdk);
    }
    // A dynamic VHD starts with a copy of its footer; a fixed one only has it at the end.
    if starts(b"conectix") {
        return Ok(Format::Vhd);
    }
    if file.len() >= 512 {
        let mut cookie = [0u8; 8];
        file.read_exact_at(file.len() - 512, &mut cookie)?;
        if &cookie == b"conectix" {
            return Ok(Format::Vhd);
        }
    }
    let text = String::from_utf8_lossy(head);
    if text
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("# disk descriptorfile")
    {
        return Ok(Format::Vmdk);
    }
    Ok(Format::Raw)
}

impl ReadAt for Image {
    fn len(&self) -> u64 {
        self.inner().len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner().read_exact_at(offset, buf)
    }
}
