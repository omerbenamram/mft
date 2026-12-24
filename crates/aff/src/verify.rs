//! Signature verification for AFF segments.
//!
//! AFFLIBv3 supports attaching SHA-256 RSA signatures to segments by writing a companion segment
//! named `"{segname}/sha256"`. The signing certificate is stored in the segment `cert-sha256` as
//! a PEM-encoded X.509 certificate.
//!
//! This module provides read-side signature verification matching AFFLIB semantics.
//!
//! ## Example
//!
//! ```no_run
//! use aff::{AffOpenOptions, Verifier};
//!
//! let img = AffOpenOptions::new().open("image.aff")?;
//! let v = Verifier::new(&img);
//! let status = v.verify_segment("pagesize")?;
//! println!("{status:?}");
//! # Ok::<(), aff::Error>(())
//! ```

use crate::{AffImage, Result};

/// Signature verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The segment verified successfully.
    Good,
    /// The signature segment is missing.
    MissingSignature,
    /// The signing certificate segment (`cert-sha256`) is missing.
    MissingCertificate,
    /// The segment being verified is missing.
    MissingSegment,
    /// The signature did not verify.
    Bad,
    /// Unsupported signature mode (unknown arg in the `*/sha256` segment).
    UnsupportedMode(u32),
    /// Signature verification requires the `crypto` feature.
    CryptoDisabled,
    /// The signed page or segment, or the certificate, is stored encrypted and the image does
    /// not decrypt it, so there is nothing to check the signature against. Open the image with
    /// its passphrase or key.
    NotDecrypted,
}

/// Signature verification helper bound to a specific [`AffImage`].
pub struct Verifier<'a> {
    img: &'a AffImage,
}

impl<'a> Verifier<'a> {
    /// Creates a verifier for an opened image.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::{AffImage, Verifier};
    ///
    /// let img = AffImage::open("image.aff")?;
    /// let v = Verifier::new(&img);
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn new(img: &'a AffImage) -> Self {
        Self { img }
    }

    /// Verifies a single segment against its companion `"{segname}/sha256"` signature segment.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::{AffImage, SignatureStatus, Verifier};
    ///
    /// let img = AffImage::open("image.aff")?;
    /// let v = Verifier::new(&img);
    /// let status = v.verify_segment("page0")?;
    /// assert!(matches!(status, SignatureStatus::Good | SignatureStatus::MissingSignature));
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn verify_segment(&self, segname: &str) -> Result<SignatureStatus> {
        self.verify_segment_impl(segname)
    }

    /// Verifies all signature segments present in the container.
    ///
    /// This method iterates `segment_names()`, finds segments ending with `/sha256`, and verifies
    /// their corresponding base segment.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::{AffImage, Verifier};
    ///
    /// let img = AffImage::open("image.aff")?;
    /// let v = Verifier::new(&img);
    /// for (name, status) in v.verify_all()? {
    ///     println!("{status:?}\t{name}");
    /// }
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn verify_all(&self) -> Result<Vec<(String, SignatureStatus)>> {
        let mut out = Vec::new();
        for name in self.img.segment_names() {
            if let Some(base) = name.strip_suffix(crate::format::SIG256_SUFFIX) {
                let status = self.verify_segment(base)?;
                out.push((base.to_string(), status));
            }
        }
        Ok(out)
    }

    /// The status of a signature when the image has no segment `name` to read: `NotDecrypted`
    /// when it stores the segment encrypted, and else `missing`.
    #[cfg(feature = "crypto")]
    fn status_without(&self, name: &str, missing: SignatureStatus) -> Result<SignatureStatus> {
        let encrypted = format!("{name}{}", crate::format::AES256_SUFFIX);
        Ok(if self.img.has_segment(&encrypted)? {
            SignatureStatus::NotDecrypted
        } else {
            missing
        })
    }

    fn verify_segment_impl(&self, segname: &str) -> Result<SignatureStatus> {
        #[cfg(not(feature = "crypto"))]
        {
            let _ = segname;
            Ok(SignatureStatus::CryptoDisabled)
        }

        #[cfg(feature = "crypto")]
        {
            use crate::Error;
            use crate::backends::page::EncryptedPage;
            use forensic_image::ReadAt as _;
            use sha2::{Digest as _, Sha256};

            let sigseg = format!("{segname}{}", crate::format::SIG256_SUFFIX);

            let Some(sig) = self.img.read_segment(&sigseg)? else {
                return Ok(SignatureStatus::MissingSignature);
            };

            let sigmode = sig.arg;
            if sigmode != crate::format::AF_SIGNATURE_MODE0
                && sigmode != crate::format::AF_SIGNATURE_MODE1
            {
                return Ok(SignatureStatus::UnsupportedMode(sigmode));
            }

            let Some(certseg) = self.img.read_segment(crate::format::SIGN256_CERT)? else {
                return self.status_without(
                    crate::format::SIGN256_CERT,
                    SignatureStatus::MissingCertificate,
                );
            };

            let public_key = crate::crypto::pem::certificate_public_key(&certseg.data)?;

            let (arg_net, bytes) = if sigmode == crate::format::AF_SIGNATURE_MODE1 {
                // Mode1: arg=0 and uncompressed page bytes for page segments.
                //
                // Important: AFFLIB hashes only the bytes returned by `af_get_page()`, which may be
                // less than `page_size` for the final (partial) page. Do **not** include any
                // implicit zero-padding in the hash input.
                let page_index = segname
                    .strip_prefix("page")
                    .or_else(|| segname.strip_prefix("seg"))
                    .and_then(|r| r.parse::<u64>().ok())
                    .ok_or_else(|| Error::InvalidData {
                        message: format!("MODE1 signature for non-page segment: {segname}"),
                    })?;

                let page_size = self.img.page_size() as u64;
                let base = page_index.saturating_mul(page_size);
                let len = self.img.len();
                let take = if base < len {
                    (len - base).min(page_size) as usize
                } else {
                    0
                };

                let mut buf = vec![0u8; take];
                if take > 0 {
                    match self.img.read_exact_at(base, &mut buf) {
                        Ok(()) => {}
                        Err(e) if EncryptedPage::is_cause_of(&e) => {
                            return Ok(SignatureStatus::NotDecrypted);
                        }
                        Err(e) => return Err(Error::Io(e)),
                    }
                }

                (0u32.to_be_bytes(), buf)
            } else {
                let Some(seg) = self.img.read_segment(segname)? else {
                    return self.status_without(segname, SignatureStatus::MissingSegment);
                };
                (seg.arg.to_be_bytes(), seg.data)
            };

            // AFFLIB signs/verifies with:
            // - segname including a terminating NUL byte
            // - arg in network byte order
            // - segment bytes
            let digest = Sha256::new()
                .chain_update(segname)
                .chain_update([0])
                .chain_update(arg_net)
                .chain_update(&bytes)
                .finalize();

            // The only reason to fail is that the signature is not one of this key and digest: it
            // can have any length and content.
            let ok = public_key
                .pkcs1v15_verify_prehash::<Sha256>(&digest, &sig.data)
                .is_ok();

            Ok(if ok {
                SignatureStatus::Good
            } else {
                SignatureStatus::Bad
            })
        }
    }
}
