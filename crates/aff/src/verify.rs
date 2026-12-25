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

use crate::{AffImage, Result, format};
use std::collections::BTreeSet;

/// Signature verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The segment verified successfully.
    Good,
    /// The signature segment is missing.
    MissingSignature,
    /// The segment is a chain-of-custody bill of materials (`affbom<N>`). It has no signature
    /// segment: its signature is part of its content, and this crate does not check it.
    BillOfMaterials,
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

impl SignatureStatus {
    /// Tells whether this status of the segment `name` means that the image does not verify.
    ///
    /// Every status but `Good` and `BillOfMaterials` does, with one exception. Of the segments
    /// without a signature, only those that decide the content of the image count: the pages, the
    /// page size and the image size. AFFLIB's `affverify` rejects only the pages. A size that
    /// someone changed, and whose signature they removed, changes the content too, and would show
    /// nowhere else.
    pub fn fails(self, name: &str) -> bool {
        match self {
            Self::Good | Self::BillOfMaterials => false,
            Self::MissingSignature => {
                let sizes = [
                    format::SEG_PAGESIZE,
                    format::SEG_SEGSIZE_DEPRECATED,
                    format::SEG_IMAGESIZE,
                ];
                format::page_number(name).is_some() || sizes.contains(&name)
            }
            _ => true,
        }
    }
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

    /// Verifies the signature of every segment of a signed image, as AFFLIB's `affverify` does.
    ///
    /// Each segment comes once, under the name that it has when it is decrypted. A segment without
    /// a signature has the status `MissingSignature`, and [`SignatureStatus::fails`] tells whether
    /// that leaves the content of the image without protection. A signature without its segment
    /// is `MissingSegment`. There are no results for an image that is not signed at all.
    ///
    /// A signature of the encrypted form of a segment (`cert-sha256/aes256/sha256`) is not checked,
    /// and nothing says so in the results, because it is no evidence: AFFLIB computes it over
    /// memory that it has already freed (`af_update_segf`), so it often does not fit, and
    /// `affverify` does not look at it. The signature of the content (`cert-sha256/sha256`) counts.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::{AffImage, Verifier};
    ///
    /// let img = AffImage::open("image.aff")?;
    /// for result in Verifier::new(&img).verify_all() {
    ///     let (name, status) = result?;
    ///     println!("{status:?}\t{name}");
    /// }
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn verify_all(&self) -> impl Iterator<Item = Result<(String, SignatureStatus)>> {
        let mut is_signed = false;
        let mut names = BTreeSet::new();
        for stored in self.img.segment_names() {
            let signed = stored.strip_suffix(format::SIG256_SUFFIX);
            let name = signed.unwrap_or(&stored);
            let name = name.strip_suffix(format::AES256_SUFFIX).unwrap_or(name);
            is_signed |= signed.is_some()
                || name == format::SIGN256_CERT
                || format::is_bill_of_materials(name);
            // AFFLIB leaves segments without a name where it has deleted one.
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }

        let mut raw_pages = 0..self.img.raw_page_count();
        if !is_signed {
            names.clear();
            raw_pages = 0..0;
        }

        // The page size is a field of the file, so there can be any number of raw pages: they are
        // not collected. Some are among the names already, through their signatures.
        let listed = if raw_pages.is_empty() {
            BTreeSet::new()
        } else {
            names.clone()
        };
        let raw_pages = raw_pages
            .map(|number| format!("page{number}"))
            .filter(move |name| !listed.contains(name));
        names
            .into_iter()
            .chain(raw_pages)
            .map(|name| self.verify_segment(&name).map(|status| (name, status)))
    }

    /// The status of a signature when the image has no segment `name` to read: `NotDecrypted`
    /// when it stores the segment encrypted, and else `missing`.
    #[cfg(feature = "crypto")]
    fn status_without(&self, name: &str, missing: SignatureStatus) -> Result<SignatureStatus> {
        let encrypted = format!("{name}{}", format::AES256_SUFFIX);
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

            let sigseg = format!("{segname}{}", format::SIG256_SUFFIX);

            let Some(sig) = self.img.read_segment(&sigseg)? else {
                return Ok(if format::is_bill_of_materials(segname) {
                    SignatureStatus::BillOfMaterials
                } else {
                    SignatureStatus::MissingSignature
                });
            };

            let sigmode = sig.arg;
            if sigmode != format::AF_SIGNATURE_MODE0 && sigmode != format::AF_SIGNATURE_MODE1 {
                return Ok(SignatureStatus::UnsupportedMode(sigmode));
            }

            let Some(certseg) = self.img.read_segment(format::SIGN256_CERT)? else {
                return self
                    .status_without(format::SIGN256_CERT, SignatureStatus::MissingCertificate);
            };

            let public_key = crate::crypto::pem::certificate_public_key(&certseg.data)?;

            let (arg_net, bytes) = if sigmode == format::AF_SIGNATURE_MODE1 {
                // Mode1: arg=0 and uncompressed page bytes for page segments.
                //
                // Important: AFFLIB hashes only the bytes returned by `af_get_page()`, which may be
                // less than `page_size` for the final (partial) page. Do **not** include any
                // implicit zero-padding in the hash input.
                let page_index =
                    format::page_number(segname).ok_or_else(|| Error::InvalidData {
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
