use std::fs::File;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::Path;

use crate::ReadAt;

#[cfg(unix)]
fn file_read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn file_read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.seek_read(buf, offset)
}

/// A raw (`dd`-style) image: a file whose bytes are the logical image.
///
/// Reads use positional IO (`pread` on Unix, `seek_read` on Windows), so one `RawImage` can be
/// shared between threads.
///
/// ## Example
///
/// ```no_run
/// use forensic_image::{RawImage, ReadAt};
///
/// let img = RawImage::open("disk.raw")?;
/// let mut sector0 = [0u8; 512];
/// img.read_exact_at(0, &mut sector0)?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct RawImage {
    file: File,
    len: u64,
}

impl RawImage {
    /// Opens `path` read-only. The image is as long as the file is when it is opened.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl ReadAt for RawImage {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        if offset.saturating_add(buf.len() as u64) > self.len {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }

        let mut cur_offset = offset;
        while !buf.is_empty() {
            let read = file_read_at(&self.file, buf, cur_offset)?;
            if read == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            cur_offset = cur_offset.saturating_add(read as u64);
            let tmp = buf;
            buf = &mut tmp[read..];
        }

        Ok(())
    }
}
