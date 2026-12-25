//! AFF crypto (read-side).
//!
//! This module can:
//! - derive an AFF AES key from `affkey_aes256` using a passphrase
//! - unseal `affkey_evp%d` using an RSA private key (PEM)
//! - decrypt `/aes256` segments (CBC with IV derived from segment name)
//!
//! Signature verification is implemented in [`crate::verify`].
//!
//! The implementation is modeled after AFFLIBv3 (`lib/crypto.cpp` + `lib/afflib.cpp`).

pub(crate) mod key;
pub(crate) mod pem;
