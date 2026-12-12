use std::io::{self, Read, Seek, SeekFrom};

use crate::ReadAt;

/// Reads a [`ReadAt`] source as a stream: [`Read`] and [`Seek`] over its bytes, from a position
/// that this cursor keeps.
///
/// This is for code that takes `Read + Seek`, such as a parser that reads a file, and is given
/// an image or a stream inside one. Nothing is buffered or copied: each read goes to
/// [`ReadAt::read_exact_at`].
///
/// A read at the end of the source returns 0 bytes, and one that starts before the end returns
/// what is left, as a file does. An error of the source is returned as it is, and the position
/// stays where it was. Seeking past the end is allowed, as on a file; reads there return 0 bytes.
///
/// ## Example
///
/// ```no_run
/// use forensic_image::{RawImage, ReadAtCursor};
/// use std::io::{Read, Seek, SeekFrom};
///
/// let mut cursor = ReadAtCursor::new(RawImage::open("disk.raw")?);
/// cursor.seek(SeekFrom::Start(512))?;
/// let mut sector = [0u8; 512];
/// cursor.read_exact(&mut sector)?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug, Clone)]
pub struct ReadAtCursor<R> {
    inner: R,
    position: u64,
}

impl<R: ReadAt> ReadAtCursor<R> {
    /// A cursor at the start of `inner`.
    pub fn new(inner: R) -> Self {
        Self { inner, position: 0 }
    }

    /// The source.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The source, without the cursor.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: ReadAt> Read for ReadAtCursor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.inner.len().saturating_sub(self.position);
        let n = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
        if n == 0 {
            return Ok(0);
        }
        self.inner.read_exact_at(self.position, &mut buf[..n])?;
        self.position += n as u64;
        Ok(n)
    }
}

impl<R: ReadAt> Seek for ReadAtCursor<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek to a negative or overflowing position",
            )
        };
        let position = match pos {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.inner.len().checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        }
        .ok_or_else(invalid)?;
        self.position = position;
        Ok(position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct Mem(Vec<u8>);

    impl ReadAt for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let start = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
            let src = start
                .checked_add(buf.len())
                .and_then(|end| self.0.get(start..end))
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn reads_and_seeks_like_a_file() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let mut cursor = ReadAtCursor::new(Mem(bytes.clone()));

        let mut all = Vec::new();
        cursor.read_to_end(&mut all).unwrap();
        assert_eq!(all, bytes);
        assert_eq!(cursor.read(&mut [0u8; 4]).unwrap(), 0);

        assert_eq!(cursor.seek(SeekFrom::End(-10)).unwrap(), 990);
        let mut buf = [0u8; 64];
        assert_eq!(cursor.read(&mut buf).unwrap(), 10);
        assert_eq!(&buf[..10], &bytes[990..]);

        assert_eq!(cursor.seek(SeekFrom::Start(100)).unwrap(), 100);
        assert_eq!(cursor.seek(SeekFrom::Current(-50)).unwrap(), 50);
        cursor.read_exact(&mut buf[..8]).unwrap();
        assert_eq!(&buf[..8], &bytes[50..58]);
    }

    #[test]
    fn seeks_past_the_end_read_nothing_and_negative_seeks_fail() {
        let mut cursor = ReadAtCursor::new(Arc::new(Mem(vec![1; 16])) as Arc<dyn ReadAt>);
        assert_eq!(cursor.seek(SeekFrom::Start(u64::MAX)).unwrap(), u64::MAX);
        assert_eq!(cursor.read(&mut [0u8; 4]).unwrap(), 0);
        assert!(cursor.seek(SeekFrom::Current(1)).is_err());
        assert!(cursor.seek(SeekFrom::End(-17)).is_err());
        // A failed seek leaves the position where it was.
        assert_eq!(cursor.stream_position().unwrap(), u64::MAX);
    }
}
