use std::io;
use std::path::{Path, PathBuf};

use forensic_image::linked::{
    Layer, ParentLink, open_chain, open_linked_file, parent_candidates, read_parent,
};
use forensic_image::{Error, RawImage, ReadAt, Result};

use crate::descriptor::{AccessMode, Descriptor, ExtentType, MAX_DESCRIPTOR_BYTES};
use crate::sparse::{SECTOR, SPARSE_MAGIC, SparseExtent};

enum Backing {
    Flat {
        file: RawImage,
        /// Where the extent starts in its file, in bytes.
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
/// Extent files are looked for beside the descriptor (see the crate's README for names that point
/// elsewhere), and only regular files are opened.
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
    /// Opens a VMDK by its descriptor file or its single sparse file, and the parents of a
    /// snapshot.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        open_chain(path.as_ref())
    }

    /// Tells whether `head`, the first bytes of a file, start a VMDK: a sparse extent (`KDMV`),
    /// an ESXi `COWD` extent (which [`VmdkImage::open`] refuses by name), or a descriptor that
    /// starts with its `# Disk DescriptorFile` line.
    ///
    /// A descriptor without that line is only recognised by [`VmdkImage::open`], which returns
    /// [`Error::Unrecognized`] for a file that is neither.
    pub fn probe(head: &[u8]) -> bool {
        head.starts_with(SPARSE_MAGIC)
            || head.starts_with(b"COWD")
            || String::from_utf8_lossy(&head[..head.len().min(64)])
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("# disk descriptorfile")
    }

    /// Reads the descriptor of the file at `path`, and opens the file as a sparse extent when it
    /// is one (with the descriptor embedded).
    fn read_descriptor(path: &Path) -> Result<(Descriptor, Option<SparseExtent>)> {
        let name = path.display().to_string();
        let file = RawImage::open(path)?;
        let mut head = [0u8; 64];
        let head = &mut head[..file.len().min(64) as usize];
        file.read_exact_at(0, head)?;

        if head.starts_with(SPARSE_MAGIC) {
            let sparse = SparseExtent::open(file, path)?;
            let Some(text) = sparse.embedded_descriptor()? else {
                return Err(Error::Unsupported(format!(
                    "{name} is a sparse extent with no embedded descriptor; open the descriptor \
                     .vmdk that lists it"
                )));
            };
            let descriptor = Descriptor::parse(&text, &name)?;
            if descriptor.extents.len() != 1 || descriptor.extents[0].kind != ExtentType::Sparse {
                return Err(Error::Unsupported(format!(
                    "{name}: embedded descriptor lists {} extents; only one SPARSE extent (the \
                     file itself) is read",
                    descriptor.extents.len()
                )));
            }
            return Ok((descriptor, Some(sparse)));
        }
        if head.starts_with(b"COWD") {
            return Err(Error::Unsupported(format!(
                "{name} is an ESX COWD (vmfsSparse) extent"
            )));
        }
        if file.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::Unrecognized(format!(
                "{name}: no sparse extent signature, and at {} bytes too large for a descriptor \
                 file",
                file.len()
            )));
        }
        let mut text = vec![0u8; file.len() as usize];
        file.read_exact_at(0, &mut text)?;
        match Descriptor::parse(&text, &name) {
            Err(e) if !Self::probe(&text) => Err(Error::Unrecognized(format!(
                "{name}: no sparse extent signature and not a descriptor ({e})"
            ))),
            parsed => Ok((parsed?, None)),
        }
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
                Backing::Flat { file, offset } => {
                    let at = offset
                        .checked_add(within)
                        .filter(|at| at.checked_add(n as u64).is_some_and(|e| e <= file.len()));
                    let Some(at) = at else {
                        return Err(Error::Corrupt(format!(
                            "{}: flat extent {index} starts at offset {offset} of its file and \
                             runs past the file's end ({} bytes)",
                            self.path.display(),
                            file.len()
                        )));
                    };
                    file.read_exact_at(at, out)?;
                }
                Backing::Sparse(sparse) => sparse.read(within, out, |at, part| {
                    read_parent(self.parent.as_deref(), extent.start + at, part)
                })?,
            }
            done += n;
            index += 1;
        }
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

impl Layer for VmdkImage {
    fn identity(path: &Path) -> Result<String> {
        Ok(match Self::read_descriptor(path)?.0.cid {
            Some(cid) => format!("{cid:08x}"),
            None => "(none)".to_string(),
        })
    }

    fn open_layer(path: &Path) -> Result<(Self, Option<ParentLink>)> {
        let name = path.display().to_string();
        let (descriptor, mut embedded) = Self::read_descriptor(path)?;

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
            let extent_file = || -> Result<(PathBuf, RawImage)> {
                let file_name = ed.file_name.as_deref().unwrap_or_default();
                let extent = extent_path(path, file_name).ok_or_else(|| {
                    Error::Corrupt(format!("{name}: extent {index} has no file name"))
                })?;
                let file = open_linked_file(&extent)?;
                Ok((extent, file))
            };
            let backing = match (ed.access, ed.kind) {
                (AccessMode::NoAccess, _) => Backing::NoAccess,
                (_, ExtentType::Zero) => Backing::Zero,
                (_, ExtentType::Flat | ExtentType::Vmfs) => Backing::Flat {
                    offset: ed.offset.checked_mul(SECTOR).ok_or_else(|| {
                        Error::Corrupt(format!("{name}: extent {index} offset overflows"))
                    })?,
                    file: extent_file()?.1,
                },
                (_, ExtentType::Sparse) => {
                    let sparse = match embedded.take() {
                        Some(sparse) => sparse,
                        None => {
                            let (extent, file) = extent_file()?;
                            SparseExtent::open(file, &extent)?
                        }
                    };
                    if sparse.capacity_bytes() < len {
                        return Err(Error::Corrupt(format!(
                            "{name}: extent {index} is {} sectors, but its sparse file holds {}",
                            ed.sectors,
                            sparse.capacity_bytes() / SECTOR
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

        let link = match descriptor.parent_cid {
            None => None,
            Some(parent_cid) => {
                let Some(hint) = &descriptor.parent_file_name_hint else {
                    return Err(Error::Corrupt(format!(
                        "{name}: parentCID is {parent_cid:08x} but there is no parentFileNameHint"
                    )));
                };
                Some(ParentLink {
                    candidates: parent_candidates(path, hint, false),
                    identities: vec![format!("{parent_cid:08x}")],
                    identity_name: "CID",
                })
            }
        };
        let image = VmdkImage {
            path: path.to_path_buf(),
            descriptor,
            extents,
            len: start,
            parent: None,
        };
        Ok((image, link))
    }

    fn set_parent(&mut self, parent: Self) {
        self.parent = Some(Box::new(parent));
    }
}

/// Where to find the extent file `file_name` that the descriptor at `descriptor` names; `None`
/// for an empty name.
///
/// A relative name that stays in the descriptor's directory (no `..`) is joined to it, as VMware
/// and qemu do. Any other name, absolute or with `..`, is looked for by its file name beside the
/// descriptor, as libvmdk does with every name: evidence is rarely where the virtual machine kept
/// it, and a crafted descriptor must not make the examiner's own files read as the disk. qemu
/// follows such names as they are.
fn extent_path(descriptor: &Path, file_name: &str) -> Option<PathBuf> {
    let inside = !file_name.starts_with(['/', '\\'])
        && file_name.as_bytes().get(1) != Some(&b':')
        && !file_name.split(['/', '\\']).any(|part| part == "..");
    if !inside {
        log::warn!(
            "{}: extent file {file_name:?} is outside the descriptor's directory; looking for \
             its file name beside the descriptor",
            descriptor.display()
        );
    }
    parent_candidates(descriptor, file_name, !inside)
        .into_iter()
        .next()
}
