use crate::parse::ParseError;
use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

// `Io`, `Parse` and `Mft` print as the error that they wrap, and give its source as theirs. So
// that error shows with `{}` alone, and shows once where a caller prints the chain of sources.
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    Parse(#[from] ParseError),

    #[error(transparent)]
    Mft(#[from] mft::err::Error),

    #[error("Invalid NTFS boot sector: {message}")]
    InvalidBootSector { message: &'static str },

    #[error("Invalid filesystem data: {message}")]
    InvalidData { message: String },

    #[error("Not found: {what}")]
    NotFound { what: String },

    #[error("Unsupported: {what}")]
    Unsupported { what: String },
}

impl From<forensic_image::output::Error> for Error {
    fn from(err: forensic_image::output::Error) -> Self {
        Self::Io(err.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `err` and its sources, as a caller that prints the whole chain shows them.
    fn chain(err: &dyn std::error::Error) -> Vec<String> {
        std::iter::successors(Some(err), |err| err.source())
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn an_io_error_prints_as_its_cause() {
        let err = Error::from(io::Error::other("the disk is gone"));
        assert_eq!(chain(&err), ["the disk is gone"]);
    }

    #[test]
    fn an_mft_error_prints_as_its_cause_and_once_in_a_chain() {
        let err = Error::from(mft::err::Error::from(io::Error::other("short read")));
        assert_eq!(chain(&err), ["An I/O error has occurred", "short read"]);
    }

    #[test]
    fn a_parse_error_prints_once_in_a_chain() {
        let cause = Box::new(io::Error::other("short read"));
        let err = Error::from(ParseError::new(16, "field", "message", "00 01", cause));
        let chain = chain(&err);
        assert_eq!(chain.len(), 2, "{chain:?}");
        assert!(chain[0].contains("failed to parse `field`"), "{chain:?}");
        assert_eq!(chain[1], "short read");
    }
}
