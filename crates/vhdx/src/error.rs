use std::io;
use std::path::PathBuf;

/// Result type used by this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors from opening or reading a VHDX or VHD.
///
/// Every message names the file and, where it applies, the offset or table entry at fault.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading a file failed, or a read asked for bytes past the end of the virtual disk
    /// (`UnexpectedEof`).
    #[error(transparent)]
    Io(#[from] io::Error),

    /// The file uses a feature this crate does not read, such as an unknown required metadata
    /// item. No data is returned for it rather than data that could be wrong.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// The file breaks its format: a bad signature or checksum, a table that points outside the
    /// file, a log that cannot be replayed.
    #[error("corrupt image: {0}")]
    Corrupt(String),

    /// A differencing disk's parent was not found, or none of the files found has the identity
    /// that the child records for its parent.
    #[error("parent of {child} not found: {reason}")]
    MissingParent {
        /// The differencing disk whose parent is missing.
        child: PathBuf,
        /// The paths tried and why each was rejected.
        reason: String,
    },
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        match err {
            Error::Io(e) => e,
            Error::Unsupported(_) => io::Error::new(io::ErrorKind::Unsupported, err.to_string()),
            Error::Corrupt(_) => io::Error::new(io::ErrorKind::InvalidData, err.to_string()),
            Error::MissingParent { .. } => io::Error::new(io::ErrorKind::NotFound, err.to_string()),
        }
    }
}
