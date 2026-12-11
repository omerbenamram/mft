use std::io;
use std::path::PathBuf;

/// Result type of the image readers built on this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors from opening or reading an image.
///
/// Every message names the file and, where it applies, the offset or structure at fault.
///
/// An `Error` turned into an [`io::Error`] (as [`ReadAt`](crate::ReadAt) returns it) can be turned
/// back with `Error::from`, and comes back as the same variant.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading a file failed, or a read asked for bytes past the end of the image
    /// (`UnexpectedEof`).
    #[error(transparent)]
    Io(io::Error),

    /// The file does not start like the format: it has no signature, or (for a VMDK descriptor)
    /// it is not descriptor text. The file may be an image of another format, or raw data.
    #[error("unrecognized: {0}")]
    Unrecognized(String),

    /// The file uses a feature of its format that is not read. No data is returned for it
    /// rather than data that could be wrong.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// The file breaks its format: a bad checksum, a table that points outside the file, data
    /// that does not decompress.
    #[error("corrupt image: {0}")]
    Corrupt(String),

    /// The parent of a differencing disk or snapshot was not found, or none of the files found
    /// has the identity that the child records for it.
    #[error("parent of {child} not found: {reason}")]
    MissingParent {
        /// The file whose parent is missing.
        child: PathBuf,
        /// The paths tried and why each was rejected.
        reason: String,
    },
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        if err.get_ref().is_some_and(|inner| inner.is::<Error>()) {
            let inner = err.into_inner().expect("checked above");
            return *inner.downcast::<Error>().expect("checked above");
        }
        Error::Io(err)
    }
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        let kind = match err {
            Error::Io(e) => return e,
            Error::Unrecognized(_) | Error::Corrupt(_) => io::ErrorKind::InvalidData,
            Error::Unsupported(_) => io::ErrorKind::Unsupported,
            Error::MissingParent { .. } => io::ErrorKind::NotFound,
        };
        io::Error::new(kind, err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_survive_a_trip_through_io_error() {
        let io_err = io::Error::from(Error::Corrupt("x: bad".into()));
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(io_err.to_string(), "corrupt image: x: bad");
        assert!(matches!(Error::from(io_err), Error::Corrupt(m) if m == "x: bad"));

        let eof = io::Error::from(Error::Io(io::ErrorKind::UnexpectedEof.into()));
        assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            matches!(Error::from(eof), Error::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}
