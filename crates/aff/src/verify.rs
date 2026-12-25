//! Signature verification for AFF segments.
//!
//! AFFLIBv3 supports attaching SHA-256 RSA signatures to segments by writing a companion segment
//! named `"{segname}/sha256"`. The signing certificate is stored in the segment `cert-sha256` as
//! a PEM-encoded X.509 certificate.
//!
//! These signatures say nothing about a segment that was deleted together with its signature. The
//! bill of materials does: `affsign` also stores a signed list of all segments and their hashes, in
//! the segment `affbom<N>`. [`Verifier::verify_all`] checks the image against it. AFFLIB's
//! `affverify` checks only the signature of the list, and accepts an image that lacks a listed page.
//!
//! A bill of materials shows what was removed or changed since it was signed. It cannot show that
//! an image was put back to an earlier state that its signer had signed: a segment that was added
//! later, with a later bill, can be removed together with that bill.
//!
//! ## Example
//!
//! ```no_run
//! use aff::{AffOpenOptions, Verifier};
//!
//! let img = AffOpenOptions::new().open("image.aff")?;
//! for check in Verifier::new(&img).verify_all()? {
//!     if check.fails() {
//!         println!("{:?}\t{}", check.status, check.segment);
//!     }
//! }
//! # Ok::<(), aff::Error>(())
//! ```

use crate::backends::SegmentCopy;
use crate::crypto::bill::{Bill, Entry};
use crate::crypto::pem::certificate_public_key;
use crate::{AffImage, Error, Result, format};
use rsa::PublicKey;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

/// The segments that AFFLIB writes into each file that it creates, and whose copies in the files of
/// an AFD directory it does not keep alike: the version of AFFLIB that created the file, its type
/// (`AFD` in one file and `AFF` in the others), and the number of bad sectors (an imaging program
/// updates one copy, and the others stay 0).
///
/// AFFLIB signs the copy of one file, the one that the file system lists first.
///
/// `imagesize` is in every file too, and is not one of these: when AFFLIB closes the directory, it
/// writes the size of the image into each file whose `imagesize` differs (`afd_close`).
const DIFFERS_BETWEEN_FILES: [&str; 3] = ["afflib_version", "aff_file_type", "badsectors"];

/// The args that AFFLIB gives to a compressed page: each algorithm, without and with the flag that
/// says that it compressed as well as it can.
const COMPRESSED_PAGE_ARGS: [u32; 6] = {
    const ZLIB: u32 = format::AF_PAGE_COMPRESSED | format::AF_PAGE_COMP_ALG_ZLIB;
    const LZMA: u32 = format::AF_PAGE_COMPRESSED | format::AF_PAGE_COMP_ALG_LZMA;
    const ZERO: u32 = format::AF_PAGE_COMPRESSED | format::AF_PAGE_COMP_ALG_ZERO;
    const MAX: u32 = format::AF_PAGE_COMP_MAX;
    [ZLIB, ZLIB | MAX, LZMA, LZMA | MAX, ZERO, ZERO | MAX]
};

/// The outcome of the check of a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The segment verified successfully.
    Good,
    /// The signature segment is missing.
    MissingSignature,
    /// The segment is a bill of materials with a good signature, by another certificate than the
    /// `cert-sha256` of the image. `affcopy -k` adds one when another person copies a signed image.
    OtherSigner,
    /// The image has no bill of materials with the signature of its own certificate, so nothing
    /// shows whether segments were removed from it. [`Verifier::verify_all`] gives this status to
    /// the segment `cert-sha256`.
    NoBillOfMaterials,
    /// The signing certificate segment (`cert-sha256`) is missing.
    MissingCertificate,
    /// The segment being verified is missing.
    MissingSegment,
    /// The signature did not verify, or the segment is not the one that a bill of materials lists.
    Bad,
    /// Unsupported signature mode (unknown arg in the `*/sha256` segment).
    UnsupportedMode(u32),
    /// The signed page or segment, or the certificate, is stored encrypted and the image does
    /// not decrypt it, so there is nothing to check the signature against. Open the image with
    /// its passphrase or key.
    NotDecrypted,
}

impl SignatureStatus {
    /// Tells whether this status of the segment `name` means that the image does not verify.
    ///
    /// Every status but `Good` and `OtherSigner` does, with one exception. Of the segments
    /// without a signature, only those that decide the content of the image count: the pages, the
    /// page size and the image size. AFFLIB's `affverify` rejects only the pages. A size that
    /// someone changed, and whose signature they removed, changes the content too, and would show
    /// nowhere else.
    pub fn fails(self, name: &str) -> bool {
        match self {
            Self::Good | Self::OtherSigner => false,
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

/// The result of one check of [`Verifier::verify_all`].
#[derive(Debug)]
pub struct Verification {
    /// The segment, under the name that it has when it is decrypted.
    pub segment: String,
    /// The bill of materials (`affbom<N>`) that lists the segment, when the check was against its
    /// hash there, and `None` when it was against the signature of the segment itself.
    pub bill: Option<String>,
    /// The outcome, or the reason why the segment could not be checked: it cannot be read, or it
    /// is in a form that this crate does not support.
    pub status: Result<SignatureStatus>,
}

impl Verification {
    /// Tells whether this result means that the image does not verify. An error does, and a status
    /// does when [`SignatureStatus::fails`] says so.
    pub fn fails(&self) -> bool {
        match &self.status {
            Ok(status) => status.fails(&self.segment),
            Err(_) => true,
        }
    }
}

/// Signature verification helper bound to a specific [`AffImage`].
#[derive(Clone, Copy)]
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
    /// When several files of an AFD directory store the segment, every copy must fit the signature.
    /// Of `afflib_version`, `aff_file_type` and `badsectors` one is enough: AFFLIB writes them into
    /// each file, does not keep the copies alike, and signs only one of them.
    ///
    /// A bill of materials (`affbom<N>`) has its signature in its content, with the certificate that
    /// it was made with, and that is what counts for it. This does not check the segments that it
    /// lists: [`Verifier::verify_all`] does.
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
        let signer = self.signer()?;
        let bills = self.bills(segname, signer.as_ref())?;
        let bills: Vec<_> = bills.iter().map(|bill| bill.status).collect();
        self.signature_status(signer.as_ref(), &bills, &mut Hashes::new(self.img, segname))
    }

    /// Verifies a signed image: the signature of every segment, as AFFLIB's `affverify` does, and
    /// every segment that a bill of materials lists.
    ///
    /// Each segment comes once with the check of its signature, under the name that it has when it
    /// is decrypted. A segment without a signature has the status `MissingSignature`, and
    /// [`SignatureStatus::fails`] tells whether that leaves the content of the image without
    /// protection. A signature without its segment is `MissingSegment`. There are no results for
    /// an image that is not signed at all.
    ///
    /// A segment that is not as a bill of materials lists it comes once more for each such bill,
    /// which [`Verification::bill`] names. It is `MissingSegment` when it was deleted, and `Bad` when
    /// it was changed. The segments that are as listed do not come again: the status of the bill
    /// itself, `Good` or `OtherSigner`, stands for them. Every bill counts, also an older one and
    /// one of another signer: AFFLIB's tools add bills and never sign a segment again, and
    /// `affsign -Z` removes the bills with the signatures. The list of a bill whose own signature
    /// is `Bad` is not used. An image that has no bill, or only bills of other signers, has the
    /// status `NoBillOfMaterials`: `affsign` always adds one.
    ///
    /// A segment that cannot be read, or that is in a form that this crate does not support, has
    /// the error as its result, and the other results still come.
    ///
    /// A signature of the encrypted form of a segment (`cert-sha256/aes256/sha256`) is not checked,
    /// and nothing says so in the results, because it is no evidence: AFFLIB computes it over
    /// memory that it has already freed (`af_update_segf`), so it often does not fit, and
    /// `affverify` does not look at it. The signature of the content (`cert-sha256/sha256`) counts.
    ///
    /// ## Errors
    ///
    /// Fails when the certificate of the image cannot be used: no signature can be checked then.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::{AffImage, Verifier};
    ///
    /// let img = AffImage::open("image.aff")?;
    /// let mut verifies = true;
    /// for check in Verifier::new(&img).verify_all()? {
    ///     println!("{:?}\t{}", check.status, check.segment);
    ///     verifies &= !check.fails();
    /// }
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn verify_all(&self) -> Result<impl Iterator<Item = Verification> + use<'a>> {
        let mut is_signed = false;
        let mut subjects = BTreeMap::<String, Subject>::new();
        for stored in self.img.segment_names() {
            let signed = stored.strip_suffix(format::SIG256_SUFFIX);
            let name = signed.unwrap_or(&stored);
            let name = name.strip_suffix(format::AES256_SUFFIX).unwrap_or(name);
            is_signed |= signed.is_some()
                || name == format::SIGN256_CERT
                || format::is_bill_of_materials(name);
            // AFFLIB leaves segments without a name where it has deleted one.
            if !name.is_empty() {
                subjects.entry(name.to_string()).or_default().is_stored = true;
            }
        }

        let signer = self.signer()?;
        let mut raw_pages = 0..self.img.raw_page_count();
        if !is_signed {
            subjects.clear();
            raw_pages = 0..0;
        }

        // The bills of materials, and what they list.
        let mut bill_names = Vec::new();
        let mut listed = Vec::new();
        let mut has_own_bill = false;
        for (name, subject) in &mut subjects {
            let bills = self.bills(name, signer.as_ref()).unwrap_or_else(|error| {
                subject.bill_error = Some(error);
                Vec::new()
            });
            // A bill that fails the image shows already that something is wrong with the bills.
            has_own_bill |= subject.bill_error.is_some();
            for bill in bills {
                has_own_bill |= bill.status != SignatureStatus::OtherSigner;
                subject.bills.push(bill.status);
                for entry in bill.entries {
                    listed.push((entry.segment, (bill_names.len(), entry.mode, entry.sha256)));
                }
            }
            if format::is_bill_of_materials(name) {
                bill_names.push(name.clone());
            }
        }
        for (segment, entry) in listed {
            subjects.entry(segment).or_default().listed.insert(entry);
        }
        let no_bill = (is_signed && !has_own_bill).then(|| Verification {
            segment: format::SIGN256_CERT.to_string(),
            bill: None,
            status: Ok(SignatureStatus::NoBillOfMaterials),
        });

        // The page size is a field of the file, so there can be any number of raw pages: they are
        // not collected. Some are among the subjects already, through their signatures or a bill.
        let mut known = BTreeSet::new();
        for (name, subject) in &mut subjects {
            if let Some((_, number)) = self.img.raw_page(name) {
                subject.is_stored |= raw_pages.contains(&number);
                known.insert(number);
            }
        }
        let raw_pages = raw_pages
            .filter(move |number| !known.contains(number))
            .map(|number| {
                let subject = Subject {
                    is_stored: true,
                    ..Subject::default()
                };
                (format!("page{number}"), subject)
            });
        let verifier = *self;
        let checks = subjects
            .into_iter()
            .chain(raw_pages)
            .flat_map(move |(name, subject)| {
                verifier.check(name, subject, signer.as_ref(), &bill_names)
            });
        Ok(no_bill.into_iter().chain(checks))
    }

    /// The results for one segment.
    fn check(
        &self,
        name: String,
        subject: Subject,
        signer: Option<&PublicKey>,
        bill_names: &[String],
    ) -> Vec<Verification> {
        let mut hashes = Hashes::new(self.img, &name);
        let mut checks = Vec::new();
        if subject.is_stored {
            let status = match subject.bill_error {
                Some(error) => Err(error),
                None => self.signature_status(signer, &subject.bills, &mut hashes),
            };
            checks.push((None, status));
        }
        for (bill, mode, sha256) in &subject.listed {
            let status = hashes.listed_status(*mode, sha256);
            if !matches!(status, Ok(SignatureStatus::Good)) {
                checks.push((Some(bill_names[*bill].clone()), status));
            }
        }
        let checks = checks.into_iter().map(|(bill, status)| Verification {
            segment: name.clone(),
            bill,
            status,
        });
        checks.collect()
    }

    /// The status of a segment by its own signature. `bills` has the status of each copy of the
    /// segment that is a bill of materials.
    fn signature_status(
        &self,
        signer: Option<&PublicKey>,
        bills: &[SignatureStatus],
        hashes: &mut Hashes,
    ) -> Result<SignatureStatus> {
        let segment = self.signature_segment_status(signer, hashes)?;
        // A bill has its signature in its content. When it has a signature segment too, both count.
        let statuses = bills.iter().copied().chain([segment]);
        let worst = statuses.max_by_key(|status| match status {
            SignatureStatus::MissingSignature => 0,
            SignatureStatus::Good => 1,
            SignatureStatus::OtherSigner => 2,
            _ => 3,
        });
        Ok(worst.unwrap_or(segment))
    }

    /// The status of a segment by the segment with its signature.
    fn signature_segment_status(
        &self,
        signer: Option<&PublicKey>,
        hashes: &mut Hashes,
    ) -> Result<SignatureStatus> {
        let sigseg = format!("{}{}", hashes.name, format::SIG256_SUFFIX);
        let Some(sig) = self.img.read_segment(&sigseg)? else {
            return Ok(SignatureStatus::MissingSignature);
        };
        let Some(form) = hashes.form(sig.arg) else {
            return Ok(SignatureStatus::UnsupportedMode(sig.arg));
        };
        let Some(signer) = signer else {
            // AFFLIB encrypts the certificate of an encrypted image too.
            let encrypted = format!("{}{}", format::SIGN256_CERT, format::AES256_SUFFIX);
            return Ok(if self.img.has_segment(&encrypted)? {
                SignatureStatus::NotDecrypted
            } else {
                SignatureStatus::MissingCertificate
            });
        };
        // The only reason to fail is that the signature is not one of this key and hash: it can
        // have any length and content.
        hashes.status(form, |hash| {
            let verified = signer.pkcs1v15_verify_prehash::<Sha256>(hash, &sig.data);
            verified.is_ok()
        })
    }

    /// The key of the certificate in `cert-sha256`, when the image has one that it can read.
    fn signer(&self) -> Result<Option<PublicKey>> {
        let certificate = self.img.read_segment(format::SIGN256_CERT)?;
        certificate
            .map(|segment| certificate_public_key(&segment.data, format::SIGN256_CERT))
            .transpose()
    }

    /// Reads the bill of materials `name`: each different copy that the files of the image have.
    /// There is none when the segment is not a bill of materials.
    fn bills(&self, name: &str, signer: Option<&PublicKey>) -> Result<Vec<SignedBill>> {
        let mut copies = BTreeSet::new();
        if format::is_bill_of_materials(name) {
            for file in 0..self.img.file_count() {
                let copy = self.img.read_copy(file, name)?;
                copies.insert(copy.map(|(_, data)| data.into_owned()));
            }
        }
        let mut bills = Vec::new();
        for copy in copies {
            let (status, entries) = match copy {
                SegmentCopy::Absent => continue,
                SegmentCopy::NotDecrypted => (SignatureStatus::NotDecrypted, Vec::new()),
                SegmentCopy::Read(data) => match Bill::read(name, &data)? {
                    None => (SignatureStatus::Bad, Vec::new()),
                    Some(bill) if Some(&bill.signer) == signer => {
                        (SignatureStatus::Good, bill.entries)
                    }
                    Some(bill) => (SignatureStatus::OtherSigner, bill.entries),
                },
            };
            bills.push(SignedBill { status, entries });
        }
        Ok(bills)
    }
}

/// What there is to check of the segments with one name.
#[derive(Default)]
struct Subject {
    /// Whether the image stores the segment, or a signature of it.
    is_stored: bool,
    /// When the segment is a bill of materials: the status of each different copy of it.
    bills: Vec<SignatureStatus>,
    /// Why the segment could not be read as a bill of materials.
    bill_error: Option<Error>,
    /// The bills of materials that list the segment, by the index of their names, with the mode and
    /// the hash that they give for it.
    listed: BTreeSet<(usize, u32, [u8; 32])>,
}

/// One copy of a bill of materials.
struct SignedBill {
    status: SignatureStatus,
    /// What it lists, when its signature is good.
    entries: Vec<Entry>,
}

/// What the hash of a segment covers, besides its name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    /// The arg and the data of the segment.
    Stored,
    /// This arg, and the page as AFFLIB's `af_get_page` gives it. That is what the page segment
    /// holds: it has no zeros up to the page size.
    Page { arg: u32 },
}

/// For each different copy of a segment that the files of the image have: its SHA-256 hash, or that
/// the image does not decrypt the copy.
type Copies = BTreeSet<SegmentCopy<[u8; 32]>>;

/// What a signature or a bill of materials can cover of a segment. Each form is computed once, when
/// it is needed. A failure is kept like a hash: a bill of materials can list a segment any number
/// of times, and a page that does not decode is then decoded once.
struct Hashes<'a> {
    img: &'a AffImage,
    name: &'a str,
    known: BTreeMap<Form, std::result::Result<Copies, Arc<io::Error>>>,
}

impl<'a> Hashes<'a> {
    fn new(img: &'a AffImage, name: &'a str) -> Self {
        Self {
            img,
            name,
            known: BTreeMap::new(),
        }
    }

    /// What a signature of this mode covers, or `None` when the mode is unknown. In mode 1 the arg
    /// of a page is 0. AFFLIB reads mode 1 as mode 0 for a segment that is not a page.
    fn form(&self, mode: u32) -> Option<Form> {
        match mode {
            format::AF_SIGNATURE_MODE1 if format::page_number(self.name).is_some() => {
                Some(Form::Page { arg: 0 })
            }
            format::AF_SIGNATURE_MODE0 | format::AF_SIGNATURE_MODE1 => Some(Form::Stored),
            _ => None,
        }
    }

    /// The status of the segment by its hash in a bill of materials.
    fn listed_status(&mut self, mode: u32, sha256: &[u8; 32]) -> Result<SignatureStatus> {
        let Some(form) = self.form(mode) else {
            return Ok(SignatureStatus::UnsupportedMode(mode));
        };
        let status = self.status(form, |hash| hash == sha256)?;
        if status != SignatureStatus::Bad || form == Form::Stored {
            return Ok(status);
        }
        // `affcopy -k` signs a page with an arg of 0, and lists it with the arg that the page has in
        // the image that it copies. The copy can be compressed in another way. The hash covers the
        // content of the page with any of these args, so to accept them all hides no change.
        let stored = self.img.copy_args(self.name);
        for arg in stored.into_iter().chain(COMPRESSED_PAGE_ARGS) {
            let status = self.status(Form::Page { arg }, |hash| hash == sha256)?;
            if status == SignatureStatus::Good {
                return Ok(status);
            }
        }
        Ok(SignatureStatus::Bad)
    }

    /// The status of the segment when its copies have to fit what `fits` accepts.
    ///
    /// Every copy must fit. The image has the largest size that any of its files gives, and another
    /// program can read another copy than this crate does. That goes for a copy that the image
    /// cannot decrypt too: a file without `imagesize` gives the end of its last page.
    fn status(&mut self, form: Form, fits: impl Fn(&[u8; 32]) -> bool) -> Result<SignatureStatus> {
        let one_is_enough = DIFFERS_BETWEEN_FILES.contains(&self.name);
        let statuses = self.of(form)?.iter().map(|copy| match copy {
            SegmentCopy::Read(hash) if fits(hash) => SignatureStatus::Good,
            SegmentCopy::Read(_) => SignatureStatus::Bad,
            _ => SignatureStatus::NotDecrypted,
        });
        let severity = |status: &SignatureStatus| match status {
            SignatureStatus::Good => 0,
            SignatureStatus::Bad => 1,
            _ => 2,
        };
        let status = if one_is_enough {
            statuses.min_by_key(severity)
        } else {
            statuses.max_by_key(severity)
        };
        Ok(status.unwrap_or(SignatureStatus::MissingSegment))
    }

    /// The hashes of the copies of the segment in this form.
    fn of(&mut self, form: Form) -> Result<&Copies> {
        if !self.known.contains_key(&form) {
            let hashes = self.compute(form).map_err(Arc::new);
            self.known.insert(form, hashes);
        }
        match &self.known[&form] {
            Ok(hashes) => Ok(hashes),
            Err(error) => Err(io::Error::new(error.kind(), Arc::clone(error)).into()),
        }
    }

    /// AFFLIB hashes the name with the zero that ends it, the arg in network byte order, and the
    /// data.
    fn compute(&self, form: Form) -> io::Result<Copies> {
        let named = Sha256::new().chain_update(self.name).chain_update([0]);
        let mut hashes = BTreeSet::new();
        for file in 0..self.img.file_count() {
            let mut hash = named.clone();
            let copy = match form {
                Form::Stored => self.img.read_copy(file, self.name)?.map(|(arg, data)| {
                    hash.update(arg.to_be_bytes());
                    hash.update(&data);
                }),
                Form::Page { arg } => {
                    hash.update(arg.to_be_bytes());
                    let mut visit = |part: &[u8]| hash.update(part);
                    self.img.visit_page_copy(file, self.name, &mut visit)?
                }
            };
            if copy != SegmentCopy::Absent {
                hashes.insert(copy.map(|()| hash.finalize().into()));
            }
        }
        Ok(hashes)
    }
}
