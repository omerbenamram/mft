//! The VMDK descriptor: the text that names a disk's extents and its parent.

use crate::error::{Error, Result};

/// Largest descriptor this crate reads, embedded or in a file of its own. Real descriptors are a
/// few hundred bytes to a few KiB; a split disk of 64 TiB in 2 GiB extents lists 32,768 lines.
pub const MAX_DESCRIPTOR_BYTES: u64 = 4 * 1024 * 1024;

/// Most extents one descriptor may list.
const MAX_EXTENTS: usize = 1 << 16;

/// A parsed VMDK descriptor.
///
/// Keys and extent types are matched without regard to case, as VMware does. Disk database
/// (`ddb.*`) entries and other keys are not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// The content ID (`CID`): changes when the disk's content changes.
    pub cid: Option<u32>,
    /// The content ID of the parent (`parentCID`), or `None` when the disk has no parent
    /// (`ffffffff`).
    pub parent_cid: Option<u32>,
    /// The disk type (`createType`), such as `monolithicSparse` or `vmfs`.
    pub create_type: String,
    /// The path of the parent as the snapshot stores it (`parentFileNameHint`).
    pub parent_file_name_hint: Option<String>,
    /// The extents, in the order they make up the disk.
    pub extents: Vec<ExtentDescriptor>,
}

/// One line of the extent description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentDescriptor {
    /// The access mode (`RW`, `RDONLY` or `NOACCESS`).
    pub access: AccessMode,
    /// Size in 512-byte sectors.
    pub sectors: u64,
    /// The extent type.
    pub kind: ExtentType,
    /// The extent's file, relative to the descriptor's directory. `None` for a `ZERO` extent.
    pub file_name: Option<String>,
    /// Where the extent starts in its file, in sectors. Only flat extents have one; it is 0 when
    /// the line does not give it.
    pub offset: u64,
}

/// The access mode of an extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    /// `RW`
    ReadWrite,
    /// `RDONLY`
    ReadOnly,
    /// `NOACCESS`: the extent's data must not be read.
    NoAccess,
}

/// The type of an extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentType {
    /// `FLAT`: a raw file (or device).
    Flat,
    /// `SPARSE`: a hosted sparse extent (`KDMV`), as in `monolithicSparse`,
    /// `twoGbMaxExtentSparse` and `streamOptimized` disks.
    Sparse,
    /// `ZERO`: reads as zeros, with no file.
    Zero,
    /// `VMFS`: a raw file on an ESXi datastore (`-flat.vmdk`). Read as a flat extent.
    Vmfs,
    /// `VMFSSPARSE`: an ESXi `COWD` sparse extent (`-delta.vmdk`). Not read by this crate.
    VmfsSparse,
    /// `VMFSRDM`: a raw device mapping. Not read by this crate.
    VmfsRdm,
    /// `VMFSRAW`: a raw device. Not read by this crate.
    VmfsRaw,
    /// `SESPARSE`: an ESXi space-efficient sparse extent (`-sesparse.vmdk`). Not read by this
    /// crate.
    SeSparse,
}

impl ExtentType {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_uppercase().as_str() {
            "FLAT" => Self::Flat,
            "SPARSE" => Self::Sparse,
            "ZERO" => Self::Zero,
            "VMFS" => Self::Vmfs,
            "VMFSSPARSE" => Self::VmfsSparse,
            "VMFSRDM" => Self::VmfsRdm,
            "VMFSRAW" => Self::VmfsRaw,
            "SESPARSE" => Self::SeSparse,
            _ => return None,
        })
    }
}

impl Descriptor {
    /// Parses descriptor text.
    ///
    /// The text ends at its first NUL byte, as an embedded descriptor is padded with them.
    /// `source` names where the text came from, for error messages.
    ///
    /// ## Example
    ///
    /// ```
    /// use vmdk::{Descriptor, ExtentType};
    ///
    /// let text = b"# Disk DescriptorFile\nCID=12345678\nparentCID=ffffffff\n\
    ///              createType=\"monolithicFlat\"\nRW 2048 FLAT \"disk-flat.vmdk\" 0\n";
    /// let d = Descriptor::parse(text, "disk.vmdk")?;
    /// assert_eq!(d.cid, Some(0x12345678));
    /// assert_eq!(d.parent_cid, None);
    /// assert_eq!(d.extents[0].kind, ExtentType::Flat);
    /// # Ok::<(), vmdk::Error>(())
    /// ```
    pub fn parse(bytes: &[u8], source: &str) -> Result<Self> {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let text = std::str::from_utf8(&bytes[..end]).map_err(|e| {
            Error::Unsupported(format!(
                "{source}: descriptor is not UTF-8 (byte {}); other encodings are not read",
                e.valid_up_to()
            ))
        })?;

        let mut d = Descriptor {
            cid: None,
            parent_cid: None,
            create_type: String::new(),
            parent_file_name_hint: None,
            extents: Vec::new(),
        };
        for (index, raw_line) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad =
                |what: &str| Error::Corrupt(format!("{source}: descriptor line {line_no}: {what}"));

            let first = line.split_whitespace().next().unwrap_or_default();
            let access = match first.to_ascii_uppercase().as_str() {
                "RW" => Some(AccessMode::ReadWrite),
                "RDONLY" => Some(AccessMode::ReadOnly),
                "NOACCESS" => Some(AccessMode::NoAccess),
                _ => None,
            };
            if let Some(access) = access {
                if d.extents.len() == MAX_EXTENTS {
                    return Err(Error::Unsupported(format!(
                        "{source}: descriptor lists more than {MAX_EXTENTS} extents"
                    )));
                }
                d.extents
                    .push(parse_extent(access, &line[first.len()..]).map_err(|e| bad(&e))?);
                continue;
            }

            let Some((key, value)) = line.split_once('=') else {
                log::debug!("{source}: descriptor line {line_no} ignored: {line}");
                continue;
            };
            let value = unquote(value.trim());
            match key.trim().to_ascii_lowercase().as_str() {
                "cid" => d.cid = Some(parse_cid(value).ok_or_else(|| bad("CID is not hex"))?),
                "parentcid" => {
                    let cid = parse_cid(value).ok_or_else(|| bad("parentCID is not hex"))?;
                    d.parent_cid = (cid != u32::MAX).then_some(cid);
                }
                "createtype" => d.create_type = value.to_string(),
                "parentfilenamehint" => d.parent_file_name_hint = Some(value.to_string()),
                _ => {}
            }
        }

        if d.extents.is_empty() {
            return Err(Error::Corrupt(format!(
                "{source}: not a VMDK descriptor (no extent lines)"
            )));
        }
        Ok(d)
    }

    /// The disk's size in bytes: the sum of its extents.
    pub fn size(&self) -> Option<u64> {
        self.extents
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(e.sectors))?
            .checked_mul(512)
    }
}

fn parse_extent(access: AccessMode, rest: &str) -> std::result::Result<ExtentDescriptor, String> {
    let tokens = tokenize(rest)?;
    let sectors = tokens
        .first()
        .ok_or("extent has no size")?
        .parse::<u64>()
        .map_err(|_| format!("extent size {:?} is not a number", tokens[0]))?;
    let kind_text = tokens.get(1).ok_or("extent has no type")?;
    let kind = ExtentType::parse(kind_text).ok_or(format!("unknown extent type {kind_text:?}"))?;
    let file_name = tokens.get(2).cloned();
    if kind != ExtentType::Zero && file_name.is_none() {
        return Err(format!("{kind_text} extent has no file name"));
    }
    let offset = match tokens.get(3) {
        Some(t) => t
            .parse::<u64>()
            .map_err(|_| format!("extent offset {t:?} is not a number"))?,
        None => 0,
    };
    Ok(ExtentDescriptor {
        access,
        sectors,
        kind,
        file_name,
        offset,
    })
}

/// Splits on whitespace, keeping a double-quoted string (which may hold spaces) as one token.
fn tokenize(s: &str) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut rest = s.trim_start();
    while !rest.is_empty() {
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"').ok_or("unterminated quoted file name")?;
            out.push(quoted[..end].to_string());
            rest = quoted[end + 1..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            out.push(rest[..end].to_string());
            rest = rest[end..].trim_start();
        }
    }
    Ok(out)
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
}

fn parse_cid(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qemu_child_descriptor() {
        let text = b"# Disk DescriptorFile\nversion=1\nCID=1a4306af\nparentCID=6428ea8a\n\
            createType=\"monolithicSparse\"\nparentFileNameHint=\"base dir/base.vmdk\"\n\
            # Extent description\nRW 12291 SPARSE \"child.vmdk\"\n\n# The Disk Data Base\n\
            #DDB\n\nddb.virtualHWVersion = \"4\"\n\0\0\0";
        let d = Descriptor::parse(text, "child.vmdk").unwrap();
        assert_eq!(d.cid, Some(0x1a4306af));
        assert_eq!(d.parent_cid, Some(0x6428ea8a));
        assert_eq!(d.create_type, "monolithicSparse");
        assert_eq!(
            d.parent_file_name_hint.as_deref(),
            Some("base dir/base.vmdk")
        );
        assert_eq!(
            d.extents,
            vec![ExtentDescriptor {
                access: AccessMode::ReadWrite,
                sectors: 12291,
                kind: ExtentType::Sparse,
                file_name: Some("child.vmdk".into()),
                offset: 0,
            }]
        );
        assert_eq!(d.size(), Some(12291 * 512));
    }

    #[test]
    fn keys_and_types_are_case_insensitive() {
        let text = b"cid=0000000A\nPARENTCID=FFFFFFFF\nrw 10 flat \"a b.vmdk\" 7\nRdOnly 5 Zero\n";
        let d = Descriptor::parse(text, "d").unwrap();
        assert_eq!(d.cid, Some(10));
        assert_eq!(d.parent_cid, None);
        assert_eq!(d.extents[0].file_name.as_deref(), Some("a b.vmdk"));
        assert_eq!(d.extents[0].offset, 7);
        assert_eq!(d.extents[1].kind, ExtentType::Zero);
        assert_eq!(d.extents[1].access, AccessMode::ReadOnly);
    }

    #[test]
    fn rejects_bad_extent_lines() {
        for text in [
            &b"RW abc FLAT \"x\"\n"[..],
            b"RW 10 BOGUS \"x\"\n",
            b"RW 10 FLAT\n",
            b"RW 10 FLAT \"x\n",
            b"RW 10 FLAT \"x\" -1\n",
            b"createType=\"monolithicFlat\"\n",
        ] {
            assert!(
                matches!(Descriptor::parse(text, "d"), Err(Error::Corrupt(_))),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn size_overflow_is_none() {
        let text = format!("RW {} ZERO\nRW {} ZERO\n", u64::MAX / 2, u64::MAX / 2);
        let d = Descriptor::parse(text.as_bytes(), "d").unwrap();
        assert_eq!(d.size(), None);
    }

    #[test]
    fn non_utf8_is_unsupported() {
        assert!(matches!(
            Descriptor::parse(b"RW 1 FLAT \"\xe9.vmdk\"\n", "d"),
            Err(Error::Unsupported(_))
        ));
    }
}
