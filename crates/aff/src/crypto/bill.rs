//! Reads a bill of materials: the signed list of the segments that an image had when it was signed.
//!
//! AFFLIB's `affsign` and `affcopy -k` add one to the image as the segment `affbom<N>`
//! (`tools/aff_bom.cpp`). It is a text in the form of XML, with the signature of that text after it:
//!
//! ```text
//! <affbom version="1">
//!   <date type='ISO 8601'>2026-12-25T05:42:53</date>
//!   <program>afcopy</program>
//!   <notes>...</notes>
//!   <signingcertificate>
//! -----BEGIN CERTIFICATE-----
//! ...
//! -----END CERTIFICATE-----
//!   </signingcertificate>
//!   <affsegments>
//! <segmenthash segname='page0' sigmode='1' alg='sha256'>
//! J0PLfTIUfsIegzYHS0lOiHZntOfi7JqCcSAddgpCH6Q=
//! </segmenthash>
//! </affsegments>
//! </affbom>
//! Z6wnzF0nIZKP1bc/H2jtr3K1q6g2G8Dhxp248VBRHtk9+xmCrmndpqI/R4bqI6Zw
//! ...
//! ```
//!
//! AFFLIB escapes the notes, and not the names of the segments: the text need not be valid XML.
//! It has one element to a line, so it is read line by line.

use super::pem::certificate_public_key;
use crate::{Error, Result};
use base64ct::{Base64, Encoding as _};
use rsa::PublicKey;
use sha2::Sha256;

/// The line that ends the signed text. The signature covers it too.
const END: &[u8] = b"</affbom>\n";

/// A bill of materials whose signature verified.
pub(crate) struct Bill {
    /// The key of the certificate in the bill. AFFLIB takes it from there, so it can be another
    /// one than the key that signed the segments of the image.
    pub(crate) signer: PublicKey,
    pub(crate) entries: Vec<Entry>,
}

/// What a bill of materials says about a segment.
pub(crate) struct Entry {
    pub(crate) segment: String,
    /// What the hash covers, as in the arg of a signature segment.
    pub(crate) mode: u32,
    pub(crate) sha256: [u8; 32],
}

impl Bill {
    /// Reads the content of the segment `name`. Returns `None` when it has no signature that fits
    /// its text and its certificate.
    ///
    /// Fails when the certificate has a key that this crate cannot verify with, such as one that is
    /// not RSA, and when the signature is good and the list is not in the form that AFFLIB writes:
    /// whatever is in the list was signed then, so it may not be skipped.
    pub(crate) fn read(name: &str, data: &[u8]) -> Result<Option<Self>> {
        let Some((text, signer)) = signed_text(name, data)? else {
            return Ok(None);
        };
        // Only the notes can have other bytes than UTF-8: the names of an image cannot.
        let entries = entries(&String::from_utf8_lossy(text));
        let entries = entries.ok_or_else(|| Error::InvalidData {
            message: format!("{name} does not list its segments in the form that AFFLIB writes"),
        })?;
        Ok(Some(Self { signer, entries }))
    }
}

/// Splits a bill of materials into its text and its signature, and checks the signature.
fn signed_text<'a>(name: &str, data: &'a [u8]) -> Result<Option<(&'a [u8], PublicKey)>> {
    let Some(end) = find(data, END) else {
        return Ok(None);
    };
    let (text, signature) = data.split_at(end + END.len());
    // The notes come first, and they can hold a certificate too.
    let Some(certificate) = find(text, b"<signingcertificate>") else {
        return Ok(None);
    };
    let signer = match certificate_public_key(&text[certificate..], name) {
        Ok(signer) => signer,
        Err(e @ Error::Unsupported { .. }) => return Err(e),
        Err(_) => return Ok(None),
    };

    let mut base64 = signature.to_vec();
    base64.retain(|byte| !byte.is_ascii_whitespace());
    let signature = std::str::from_utf8(&base64).ok();
    let signature = signature.and_then(|base64| Base64::decode_vec(base64).ok());
    let verified = signature.is_some_and(|signature| {
        let verified = signer.pkcs1v15_verify::<Sha256>(text, &signature);
        verified.is_ok()
    });
    Ok(verified.then_some((text, signer)))
}

fn find(data: &[u8], part: &[u8]) -> Option<usize> {
    data.windows(part.len()).position(|window| window == part)
}

/// Reads the list of a bill of materials. Returns `None` when a line of it is not one that AFFLIB
/// writes there.
fn entries(text: &str) -> Option<Vec<Entry>> {
    let (_, list) = text.split_once("\n  <affsegments>\n")?;
    let mut lines = list.split('\n');
    let mut entries = Vec::new();
    loop {
        let line = lines.next()?;
        if line == "</affsegments>" {
            // The last line ends the text.
            return lines.eq(["</affbom>", ""]).then_some(entries);
        }
        let (segment, mode) = line
            .strip_prefix("<segmenthash segname='")?
            .strip_suffix("' alg='sha256'>")?
            .rsplit_once("' sigmode='")?;
        entries.push(Entry {
            segment: segment.to_string(),
            mode: mode.parse().ok()?,
            sha256: Base64::decode_vec(lines.next()?).ok()?.try_into().ok()?,
        });
        if lines.next()? != "</segmenthash>" {
            return None;
        }
    }
}
