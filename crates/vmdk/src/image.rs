use std::io;
use std::path::{Path, PathBuf};

use forensic_image::{RawImage, ReadAt, parent_candidates};

use crate::descriptor::{AccessMode, Descriptor, ExtentType, MAX_DESCRIPTOR_BYTES};
use crate::error::{Error, Result};
use crate::sparse::{Piece, SECTOR, SPARSE_MAGIC, SparseExtent};

/// Longest chain of snapshots followed to the base disk.
const MAX_CHAIN_DEPTH: usize = 32;

enum Backing {
    Flat {
        file: RawImage,
        path: PathBuf,
        offset: u64,
    },
    Sparse(Box<SparseExtent>),
    Zero,
    NoAccess,
}

struct Extent {
    /// Where the extent starts in the virtual disk, in bytes.
    start: u64,
    len: u64,
    backing: Backing,
}

/// A VMware virtual disk, read-only.
///
/// [`VmdkImage::open`] takes the disk's descriptor file or, for a disk whose descriptor is
/// embedded (`monolithicSparse`, `streamOptimized`), its one file. It reads:
///
/// - `FLAT` and `VMFS` extents (`monolithicFlat`, `twoGbMaxExtentFlat`, ESXi `vmfs` disks and
///   their `-flat.vmdk` files);
/// - `SPARSE` extents (`monolithicSparse`, `twoGbMaxExtentSparse`), with the zeroed-grain flag
///   and the redundant grain directory;
/// - compressed `SPARSE` extents (`streamOptimized`), including a grain directory found through
///   the footer;
/// - `ZERO` extents;
/// - snapshots: a disk with a `parentCID` reads its unallocated grains from the parent named by
///   `parentFileNameHint`, after checking that the parent's `CID` matches.
///
/// ESXi `VMFSSPARSE` (`COWD`) and `SESPARSE` extents and raw device mappings are refused with
/// [`Error::Unsupported`] when the disk is opened, and a `NOACCESS` extent when it is read.
///
/// ## Example
///
/// ```no_run
/// use vmdk::VmdkImage;
/// use forensic_image::ReadAt;
///
/// let disk = VmdkImage::open("Windows Server.vmdk")?;
/// let mut mbr = [0u8; 512];
/// disk.read_exact_at(0, &mut mbr)?;
/// # Ok::<(), vmdk::Error>(())
/// ```
pub struct VmdkImage {
    path: PathBuf,
    descriptor: Descriptor,
    extents: Vec<Extent>,
    len: u64,
    parent: Option<Box<VmdkImage>>,
}

impl std::fmt::Debug for VmdkImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmdkImage")
            .field("path", &self.path)
            .field("descriptor", &self.descriptor)
            .field("len", &self.len)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

impl VmdkImage {
    /// Opens a VMDK by its descriptor file or its single sparse file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_at_depth(path.as_ref(), 0)
    }

    fn open_at_depth(path: &Path, depth: usize) -> Result<Self> {
        let name = path.display().to_string();
        let file = RawImage::open(path)?;
        let mut magic = [0u8; 4];
        if file.len() >= 4 {
            file.read_exact_at(0, &mut magic)?;
        }

        let (descriptor, mut embedded) = match &magic {
            m if m == SPARSE_MAGIC => {
                let sparse = SparseExtent::open(path)?;
                let Some(text) = sparse.embedded_descriptor()? else {
                    return Err(Error::Unsupported(format!(
                        "{name} is a sparse extent with no embedded descriptor; open the \
                         descriptor .vmdk that lists it"
                    )));
                };
                let descriptor = Descriptor::parse(&text, &name)?;
                if descriptor.extents.len() != 1 || descriptor.extents[0].kind != ExtentType::Sparse
                {
                    return Err(Error::Unsupported(format!(
                        "{name}: embedded descriptor lists {} extents; only one SPARSE extent (the \
                         file itself) is read",
                        descriptor.extents.len()
                    )));
                }
                (descriptor, Some(sparse))
            }
            b"COWD" => {
                return Err(Error::Unsupported(format!(
                    "{name} is an ESX COWD (vmfsSparse) extent"
                )));
            }
            _ => {
                if file.len() > MAX_DESCRIPTOR_BYTES {
                    return Err(Error::Corrupt(format!(
                        "{name}: no sparse extent signature, and at {} bytes too large for a \
                         descriptor file",
                        file.len()
                    )));
                }
                let mut text = vec![0u8; file.len() as usize];
                file.read_exact_at(0, &mut text)?;
                (Descriptor::parse(&text, &name)?, None)
            }
        };

        let dir = path.parent().unwrap_or_else(|| Path::new(""));
        let mut extents = Vec::with_capacity(descriptor.extents.len());
        let mut start = 0u64;
        for (index, ed) in descriptor.extents.iter().enumerate() {
            let len = ed.sectors.checked_mul(SECTOR).ok_or_else(|| {
                Error::Corrupt(format!(
                    "{name}: extent {index} of {} sectors overflows",
                    ed.sectors
                ))
            })?;
            let end = start.checked_add(len).ok_or_else(|| {
                Error::Corrupt(format!("{name}: extents add up to more than 2^64 bytes"))
            })?;
            let file_path = || dir.join(ed.file_name.as_deref().unwrap_or_default());
            let backing = match (ed.access, ed.kind) {
                (AccessMode::NoAccess, _) => Backing::NoAccess,
                (_, ExtentType::Zero) => Backing::Zero,
                (_, ExtentType::Flat | ExtentType::Vmfs) => {
                    let path = file_path();
                    let offset = ed.offset.checked_mul(SECTOR).ok_or_else(|| {
                        Error::Corrupt(format!("{name}: extent {index} offset overflows"))
                    })?;
                    Backing::Flat {
                        file: RawImage::open(&path)?,
                        path,
                        offset,
                    }
                }
                (_, ExtentType::Sparse) => {
                    let sparse = match embedded.take() {
                        Some(sparse) => sparse,
                        None => SparseExtent::open(&file_path())?,
                    };
                    if sparse.capacity_bytes() < len {
                        return Err(Error::Corrupt(format!(
                            "{name}: extent {index} is {} sectors, but its sparse file holds {}",
                            ed.sectors, sparse.header.capacity
                        )));
                    }
                    Backing::Sparse(Box::new(sparse))
                }
                (_, kind) => {
                    return Err(Error::Unsupported(format!(
                        "{name}: extent {index} is of type {kind:?}"
                    )));
                }
            };
            extents.push(Extent {
                start,
                len,
                backing,
            });
            start = end;
        }

        let parent = match descriptor.parent_cid {
            None => None,
            Some(parent_cid) => Some(Box::new(Self::open_parent(
                path,
                &descriptor,
                parent_cid,
                depth,
            )?)),
        };

        Ok(VmdkImage {
            path: path.to_path_buf(),
            descriptor,
            extents,
            len: start,
            parent,
        })
    }

    fn open_parent(
        child: &Path,
        descriptor: &Descriptor,
        parent_cid: u32,
        depth: usize,
    ) -> Result<Self> {
        if depth + 1 >= MAX_CHAIN_DEPTH {
            return Err(Error::Unsupported(format!(
                "{}: snapshot chain longer than {MAX_CHAIN_DEPTH} disks",
                child.display()
            )));
        }
        let Some(hint) = &descriptor.parent_file_name_hint else {
            return Err(Error::Corrupt(format!(
                "{}: parentCID is {parent_cid:08x} but there is no parentFileNameHint",
                child.display()
            )));
        };
        let mut tried = Vec::new();
        for candidate in parent_candidates(child, hint) {
            if !candidate.is_file() {
                tried.push(format!("{} does not exist", candidate.display()));
                continue;
            }
            let parent = Self::open_at_depth(&candidate, depth + 1)?;
            if parent.descriptor.cid == Some(parent_cid) {
                return Ok(parent);
            }
            tried.push(format!(
                "{} has CID {:08x?}, not {parent_cid:08x}",
                candidate.display(),
                parent.descriptor.cid
            ));
        }
        Err(Error::MissingParent {
            child: child.to_path_buf(),
            reason: format!("parentFileNameHint {hint:?}: {}", tried.join("; ")),
        })
    }

    /// The disk's descriptor.
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// The parent of a snapshot.
    pub fn parent(&self) -> Option<&VmdkImage> {
        self.parent.as_deref()
    }

    /// The virtual disk's size in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` when the virtual disk has no bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reads exactly `buf.len()` bytes at `offset` of the virtual disk.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err(Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        let mut done = 0usize;
        let mut index = self.extents.partition_point(|e| e.start + e.len <= offset);
        while done < buf.len() {
            let extent = &self.extents[index];
            let pos = offset + done as u64;
            let within = pos - extent.start;
            let n = (extent.len - within).min((buf.len() - done) as u64) as usize;
            let out = &mut buf[done..done + n];
            match &extent.backing {
                Backing::Zero => out.fill(0),
                Backing::NoAccess => {
                    return Err(Error::Unsupported(format!(
                        "{}: extent {index} has access mode NOACCESS",
                        self.path.display()
                    )));
                }
                Backing::Flat { file, path, offset } => {
                    let at = offset + within;
                    if at.checked_add(n as u64).is_none_or(|end| end > file.len()) {
                        return Err(Error::Corrupt(format!(
                            "{}: flat extent ends at {} bytes, before offset {}",
                            path.display(),
                            file.len(),
                            at + n as u64
                        )));
                    }
                    file.read_exact_at(at, out)?;
                }
                Backing::Sparse(sparse) => {
                    for (start, len, piece) in sparse.read(within, out)? {
                        let part = &mut out[start..start + len];
                        match piece {
                            Piece::Zero => part.fill(0),
                            Piece::Parent => self.read_parent(pos + start as u64, part)?,
                        }
                    }
                }
            }
            done += n;
            index += 1;
        }
        Ok(())
    }

    /// Reads what the parent holds at `offset`. Without a parent, and past the parent's end (a
    /// snapshot larger than its parent), the data is zeros.
    fn read_parent(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let Some(parent) = &self.parent else {
            buf.fill(0);
            return Ok(());
        };
        let available = parent.len.saturating_sub(offset).min(buf.len() as u64) as usize;
        if available > 0 {
            parent.read_at(offset, &mut buf[..available])?;
        }
        buf[available..].fill(0);
        Ok(())
    }
}

impl ReadAt for VmdkImage {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_at(offset, buf).map_err(io::Error::from)
    }
}
