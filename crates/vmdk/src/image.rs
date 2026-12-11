use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use forensic_image::linked::{
    Layer, ParentLink, check_linked_file, open_chain, open_linked_file, parent_candidates,
    read_parent, stays_in_directory,
};
use forensic_image::{Error, RawImage, ReadAt, Result};

use crate::descriptor::{AccessMode, Descriptor, ExtentType, MAX_DESCRIPTOR_BYTES};
use crate::extent_files::ExtentFiles;
use crate::sparse::{SECTOR, SPARSE_MAGIC, SparseLayout};

/// The first 8 bytes of an ESXi `SESPARSE` extent: the little-endian `u64` 0xcafebabe that qemu
/// calls `SESPARSE_CONST_HEADER_MAGIC` (block/vmdk.c).
const SESPARSE_MAGIC: [u8; 8] = 0xcafe_babe_u64.to_le_bytes();

/// Extent files are opened when they are first read, through the disk's [`ExtentFiles`]; the
/// disk is opened knowing only that each file exists and, for a sparse one, its header.
enum Backing {
    Flat {
        path: Arc<Path>,
        /// Where the extent starts in its file, in bytes.
        offset: u64,
    },
    Sparse {
        path: Arc<Path>,
        layout: SparseLayout,
    },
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
/// elsewhere), and only regular files are opened. Each must exist when the disk is opened, but
/// it is only opened when it is first read. At most 32 extent files of a disk and its parents
/// that no read is using are kept open; the files that reads in progress use stay open until
/// those reads end.
///
/// ESXi `VMFSSPARSE` (`COWD`) and `SESPARSE` extents, VMware change-tracking files
/// (`-ctk.vmdk`) and raw device mappings are refused with [`Error::Unsupported`] when the disk
/// is opened, and a `NOACCESS` extent when it is read.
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
    /// Shared with the parents, so that the limit on open files holds for the whole chain.
    files: Arc<ExtentFiles>,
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
    /// an ESXi `COWD` or `SESPARSE` extent (which [`VmdkImage::open`] refuses by name), or a
    /// descriptor that starts with its `# Disk DescriptorFile` line.
    ///
    /// A descriptor without that line is only recognised by [`VmdkImage::open`], which returns
    /// [`Error::Unrecognized`] for a file that is neither.
    pub fn probe(head: &[u8]) -> bool {
        head.starts_with(SPARSE_MAGIC)
            || head.starts_with(b"COWD")
            || head.starts_with(&SESPARSE_MAGIC)
            || String::from_utf8_lossy(&head[..head.len().min(64)])
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("# disk descriptorfile")
    }

    /// Reads the descriptor of the file at `path`, and the header of the file when it is a sparse
    /// extent (with the descriptor embedded).
    fn read_descriptor(path: &Path) -> Result<(Descriptor, Option<SparseLayout>)> {
        let name = path.display().to_string();
        let file = RawImage::open(path)?;
        let mut head = [0u8; 64];
        let head = &mut head[..file.len().min(64) as usize];
        file.read_exact_at(0, head)?;

        if head.starts_with(SPARSE_MAGIC) {
            let sparse = SparseLayout::read(&file, path)?;
            let Some(text) = sparse.embedded_descriptor(&file, path)? else {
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
        if head.starts_with(&SESPARSE_MAGIC) {
            return Err(Error::Unsupported(format!(
                "{name} is an ESXi SESPARSE extent"
            )));
        }
        let unrecognized = |why: String| {
            // No reference documents how a change-tracking file starts (libvmdk lists a
            // signature with a question mark), so one that is not a descriptor is told by the
            // name VMware gives it. Its bytes are not disk content.
            let file_name = path.file_name().unwrap_or_default().to_string_lossy();
            if file_name.to_ascii_lowercase().ends_with("-ctk.vmdk") {
                Error::Unsupported(format!(
                    "{name} is named as a VMware change-tracking file (-ctk.vmdk), which holds \
                     no disk data, and {why}"
                ))
            } else {
                Error::Unrecognized(format!("{name}: {why}"))
            }
        };
        if file.len() > MAX_DESCRIPTOR_BYTES {
            return Err(unrecognized(format!(
                "has no sparse extent signature, and at {} bytes is too large for a descriptor \
                 file",
                file.len()
            )));
        }
        let mut text = vec![0u8; file.len() as usize];
        file.read_exact_at(0, &mut text)?;
        match Descriptor::parse(&text, &name) {
            Err(e) if !Self::probe(&text) => Err(unrecognized(format!(
                "has no sparse extent signature and is not a descriptor ({e})"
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
            index += 1;
            // An extent of no sectors that the read only passes.
            if n == 0 {
                continue;
            }
            let out = &mut buf[done..done + n];
            match &extent.backing {
                Backing::Zero => out.fill(0),
                Backing::NoAccess => {
                    return Err(Error::Unsupported(format!(
                        "{}: extent {} has access mode NOACCESS",
                        self.path.display(),
                        index - 1
                    )));
                }
                Backing::Flat { path, offset } => {
                    let file = self.files.flat(path)?;
                    let at = offset
                        .checked_add(within)
                        .filter(|at| at.checked_add(n as u64).is_some_and(|e| e <= file.len()));
                    let Some(at) = at else {
                        return Err(Error::Corrupt(format!(
                            "{}: flat extent {} starts at offset {offset} of its file and runs \
                             past the file's end ({} bytes)",
                            self.path.display(),
                            index - 1,
                            file.len()
                        )));
                    };
                    file.read_exact_at(at, out)?;
                }
                Backing::Sparse { path, layout } => {
                    self.files
                        .sparse(path, *layout)?
                        .read(within, out, |at, part| {
                            read_parent(self.parent.as_deref(), extent.start + at, part)
                        })?
                }
            }
            done += n;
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
        // Extent files are opened by their path long after this returns, and again after they
        // are closed: a path relative to the current directory would then name another file
        // once the process changes directory.
        let path = &std::path::absolute(path)?;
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
            let extent_file = || -> Result<PathBuf> {
                let file_name = ed.file_name.as_deref().unwrap_or_default();
                extent_path(path, file_name).ok_or_else(|| {
                    Error::Corrupt(format!(
                        "{name}: extent {index} has no usable file name ({file_name:?})"
                    ))
                })
            };
            let backing = match (ed.access, ed.kind) {
                (AccessMode::NoAccess, _) => Backing::NoAccess,
                (_, ExtentType::Zero) => Backing::Zero,
                (_, ExtentType::Flat | ExtentType::Vmfs) => {
                    let offset = ed.offset.checked_mul(SECTOR).ok_or_else(|| {
                        Error::Corrupt(format!("{name}: extent {index} offset overflows"))
                    })?;
                    let extent = extent_file()?;
                    check_linked_file(&extent)?;
                    Backing::Flat {
                        path: extent.into(),
                        offset,
                    }
                }
                (_, ExtentType::Sparse) => {
                    let (extent, layout) = match embedded.take() {
                        Some(layout) => (path.to_path_buf(), layout),
                        None => {
                            let extent = extent_file()?;
                            let layout = SparseLayout::read(&open_linked_file(&extent)?, &extent)?;
                            (extent, layout)
                        }
                    };
                    if layout.unclean_shutdown() {
                        log::warn!(
                            "{}: the extent was not closed cleanly (uncleanShutdown is set)",
                            extent.display()
                        );
                    }
                    if layout.capacity_bytes() < len {
                        return Err(Error::Corrupt(format!(
                            "{name}: extent {index} is {} sectors, but its sparse file holds {}",
                            ed.sectors,
                            layout.capacity_bytes() / SECTOR
                        )));
                    }
                    Backing::Sparse {
                        path: extent.into(),
                        layout,
                    }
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
            files: Arc::default(),
        };
        Ok((image, link))
    }

    fn set_parent(&mut self, mut parent: Self) {
        // The parents read through this disk's open files, so that one limit covers the chain.
        // Nothing of a parent has been read yet, so none of its files are open.
        let mut layer = Some(&mut parent);
        while let Some(l) = layer {
            l.files = Arc::clone(&self.files);
            layer = l.parent.as_deref_mut();
        }
        self.parent = Some(Box::new(parent));
    }
}

/// Where to find the extent file `file_name` that the descriptor at `descriptor` names; `None`
/// for an empty name.
///
/// A relative name that stays in the descriptor's directory ([`stays_in_directory`]: no `..`, no
/// drive letter in any part) is joined to it, as VMware and qemu do. Any other name is looked
/// for by its file name beside the descriptor, as libvmdk does with every name: evidence is
/// rarely where the virtual machine kept it, and a crafted descriptor must not make the
/// examiner's own files read as the disk. qemu follows such names as they are.
fn extent_path(descriptor: &Path, file_name: &str) -> Option<PathBuf> {
    let inside = stays_in_directory(file_name);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent_files::MAX_OPEN_FILES;

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn disk_of_many_extent_files_keeps_few_of_them_open() {
        // 600 one-sector flat extents, each its own file: more than macOS lets a process open by
        // default. All are read, and few are open at the end.
        let dir = tempfile::tempdir().unwrap();
        let mut text = String::from("# Disk DescriptorFile\nCID=00000001\nparentCID=ffffffff\n");
        for i in 0..600u32 {
            write(dir.path(), &format!("s{i}.bin"), &[(i % 251) as u8; 512]);
            text.push_str(&format!("RW 1 FLAT \"s{i}.bin\" 0\n"));
        }
        let path = write(dir.path(), "d.vmdk", text.as_bytes());
        let image = VmdkImage::open(&path).unwrap();
        assert_eq!(image.files.open_count(), 0);
        let mut buf = vec![0u8; 600 * 512];
        image.read_at(0, &mut buf).unwrap();
        for (i, sector) in buf.chunks(512).enumerate() {
            assert!(sector.iter().all(|&b| b == (i % 251) as u8), "sector {i}");
        }
        assert_eq!(image.files.open_count(), MAX_OPEN_FILES);
    }

    #[test]
    fn disk_is_read_from_several_threads() {
        fn send_and_sync<T: Send + Sync>() {}
        send_and_sync::<VmdkImage>();
    }

    #[test]
    fn missing_extent_file_is_an_error_when_the_disk_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "d.vmdk", b"RW 1 FLAT \"missing.bin\" 0\n");
        let err = VmdkImage::open(&path).unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.kind() == io::ErrorKind::NotFound),
            "{err}"
        );
    }

    /// A sparse extent of 128 sectors in 8-sector grains: one grain directory entry, pointing at
    /// a grain table of 512 unallocated entries.
    fn small_sparse_extent() -> Vec<u8> {
        let mut f = vec![0u8; 6 * 512];
        f[0..4].copy_from_slice(b"KDMV");
        f[4..8].copy_from_slice(&1u32.to_le_bytes());
        f[12..20].copy_from_slice(&128u64.to_le_bytes());
        f[20..28].copy_from_slice(&8u64.to_le_bytes());
        f[44..48].copy_from_slice(&512u32.to_le_bytes());
        f[56..64].copy_from_slice(&1u64.to_le_bytes());
        f[512..516].copy_from_slice(&2u32.to_le_bytes());
        f
    }

    #[test]
    fn sparse_file_listed_many_times_is_held_once() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "s.vmdk", &small_sparse_extent());
        let mut text = String::from("# Disk DescriptorFile\n");
        for _ in 0..1000 {
            text.push_str("RW 128 SPARSE \"s.vmdk\"\n");
        }
        let path = write(dir.path(), "d.vmdk", text.as_bytes());
        let image = VmdkImage::open(&path).unwrap();
        let mut buf = vec![0xffu8; 1000 * 128 * 512];
        image.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(image.files.open_count(), 1);
    }

    /// A compressed sparse extent of 256 sectors in 64 KiB grains, all unallocated, with an
    /// embedded descriptor that makes it snapshot `level` of a chain (level 0 is the base).
    fn compressed_snapshot(level: u32) -> Vec<u8> {
        let mut f = vec![0u8; 8 * 512];
        f[0..4].copy_from_slice(b"KDMV");
        f[4..8].copy_from_slice(&3u32.to_le_bytes());
        f[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());
        f[12..20].copy_from_slice(&256u64.to_le_bytes());
        f[20..28].copy_from_slice(&128u64.to_le_bytes());
        f[28..36].copy_from_slice(&6u64.to_le_bytes());
        f[36..44].copy_from_slice(&2u64.to_le_bytes());
        f[44..48].copy_from_slice(&512u32.to_le_bytes());
        f[56..64].copy_from_slice(&1u64.to_le_bytes());
        f[77..79].copy_from_slice(&1u16.to_le_bytes());
        f[512..516].copy_from_slice(&2u32.to_le_bytes());
        let parent = match level {
            0 => "parentCID=ffffffff\n".to_string(),
            _ => format!(
                "parentCID={level:08x}\nparentFileNameHint=\"l{}.vmdk\"\n",
                level - 1
            ),
        };
        let text = format!(
            "# Disk DescriptorFile\nCID={:08x}\n{parent}RW 256 SPARSE \"l{level}.vmdk\"\n",
            level + 1
        );
        f[6 * 512..6 * 512 + text.len()].copy_from_slice(text.as_bytes());
        f
    }

    #[test]
    fn chain_of_compressed_snapshots_loads_each_extent_once() {
        // Each layer could cache 16 MiB of inflated grains, so 20 layers counted at that size
        // exceed the memory limit: closing some on every read loaded them again on the next.
        let dir = tempfile::tempdir().unwrap();
        for level in 0..20 {
            write(
                dir.path(),
                &format!("l{level}.vmdk"),
                &compressed_snapshot(level),
            );
        }
        let image = VmdkImage::open(dir.path().join("l19.vmdk")).unwrap();
        let before = crate::sparse::LOADS.with(|n| n.get());
        let mut buf = vec![0xffu8; 256 * 512];
        for _ in 0..5 {
            image.read_at(0, &mut buf).unwrap();
        }
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(crate::sparse::LOADS.with(|n| n.get()) - before, 20);
    }

    #[test]
    fn sparse_header_that_changed_between_two_reads_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "s.vmdk", &small_sparse_extent());
        let read = |path: &Path| SparseLayout::read(&RawImage::open(path).unwrap(), path).unwrap();
        let first = read(&path);
        let mut changed = small_sparse_extent();
        changed[12..20].copy_from_slice(&64u64.to_le_bytes());
        std::fs::write(&path, &changed).unwrap();
        let second = read(&path);
        let files = ExtentFiles::default();
        let key: Arc<Path> = path.into();
        files.sparse(&key, second).unwrap();
        let err = files.sparse(&key, first).unwrap_err();
        assert!(matches!(err, Error::Corrupt(_)), "{err}");
    }
}
