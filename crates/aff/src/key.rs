//! The key of an encrypted image.
//!
//! Every build of the crate has these names, so that the code that reads an image needs no
//! `#[cfg]`. A build without the `crypto` feature never has a key.

#[cfg(feature = "crypto")]
pub(crate) use crate::crypto::key::{AffKey, NO_KEY, find_key};
#[cfg(not(feature = "crypto"))]
pub(crate) use without_crypto::{AffKey, NO_KEY, find_key};

#[cfg(not(feature = "crypto"))]
mod without_crypto {
    use crate::backends::aff1::Aff1File;
    use crate::{AffOpenOptions, Error, Result};
    use std::io;

    /// Why an image has no key.
    pub(crate) const NO_KEY: &str = "this build of `aff` has no `crypto` feature to decrypt it";

    /// The key of an image. There is none in this build, so this type has no value.
    pub(crate) enum AffKey {}

    impl AffKey {
        pub(crate) fn decrypt(&self, _name: &str, _data: &[u8]) -> io::Result<Vec<u8>> {
            match *self {}
        }
    }

    /// Refuses the options that ask for a key.
    pub(crate) fn find_key(_files: &[Aff1File], opts: &AffOpenOptions) -> Result<Option<AffKey>> {
        if opts.passphrase.is_some() || opts.unseal_keyfile.is_some() {
            return Err(Error::Unsupported {
                what: "a passphrase or an unseal key file needs the `crypto` feature, \
                       which this build of `aff` does not have"
                    .to_string(),
            });
        }
        Ok(None)
    }
}
