//! VHD (Microsoft "Virtual Hard Disk Image Format Specification", version 1.0, 2006).

use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use forensic_image::linked::{Layer, ParentLink, open_chain, parent_candidates, read_parent};
use forensic_image::{Error, RawImage, ReadAt, Result};
use lru::LruCache;

use crate::util::{be_u32, be_u64, bitmap_runs, cached, utf16_be, utf16_le};

const SECTOR: u64 = 512;
const DISK_FIXED: u32 = 2;
const DISK_DYNAMIC: u32 = 3;
const DISK_DIFFERENCING: u32 = 4;
const UNUSED_BLOCK: u32 = u32::MAX;
/// Largest block read. The default is 2 MiB.
const MAX_BLOCK_SIZE: u64 = 256 * 1024 * 1024;
/// Most bytes of one parent locator read.
const MAX_LOCATOR_BYTES: u64 = 64 * 1024;
const BITMAP_CACHE: usize = 64;
const LOCATOR_W2RU: u32 = u32::from_be_bytes(*b"W2ru");
const LOCATOR_W2KU: u32 = u32::from_be_bytes(*b"W2ku");

/// The hard disk footer.
#[derive(Debug)]
struct Footer {
    data_offset: u64,
    current_size: u64,
    disk_type: u32,
    unique_id: [u8; 16],
}

/// The checksum of the footer and dynamic disk header: the one's complement of the sum of their
/// bytes, with the checksum field (`at`) left out.
fn checksum(b: &[u8], at: usize) -> u32 {
    let sum = b
        .iter()
        .enumerate()
        .filter(|(i, _)| !(at..at + 4).contains(i))
        .fold(0u32, |acc, (_, &x)| acc.wrapping_add(u32::from(x)));
    !sum
}

fn parse_footer(b: &[u8; 512]) -> Option<Footer> {
    if &b[0..8] != b"conectix" || checksum(b, 64) != be_u32(b, 64) {
        return None;
    }
    let mut unique_id = [0u8; 16];
    unique_id.copy_from_slice(&b[68..84]);
    Some(Footer {
        data_offset: be_u64(b, 16),
        current_size: be_u64(b, 48),
        disk_type: be_u32(b, 60),
        unique_id,
    })
}

enum Layout {
    Fixed,
    Dynamic {
        block_size: u64,
        /// Bytes of the sector bitmap before each block's data, rounded up to a sector.
        bitmap_bytes: u64,
        bat: Vec<u32>,
    },
}

/// A Virtual PC / Hyper-V VHD virtual disk, read-only.
///
/// [`VhdImage::open`] reads fixed, dynamic and differencing disks (`.vhd`, and `.avhd`
/// checkpoints):
///
/// - the footer is the last 512 bytes of the file (or 511, as Virtual PC before 2004 wrote it).
///   When it is damaged, a dynamic disk's copy at offset 0 is used;
/// - a fixed disk's data is the file up to the footer;
/// - a dynamic disk's blocks follow the block allocation table. Within an allocated block, a
///   sector whose bit in the block's sector bitmap is clear reads as zeros, as the specification
///   defines; an unallocated block reads as zeros;
/// - a differencing disk reads those sectors and blocks from its parent instead. The parent is
///   found through the `W2ru` and `W2ku` parent locators and the parent name, then by its file
///   name next to the child, and must have the unique ID the child records.
///
/// ## Example
///
/// ```no_run
/// use vhdx::VhdImage;
/// use forensic_image::ReadAt;
///
/// let disk = VhdImage::open("disk.vhd")?;
/// let mut sector0 = [0u8; 512];
/// disk.read_exact_at(0, &mut sector0)?;
/// # Ok::<(), vhdx::Error>(())
/// ```
pub struct VhdImage {
    path: PathBuf,
    file: RawImage,
    footer: Footer,
    layout: Layout,
    parent: Option<Box<VhdImage>>,
    bitmaps: Mutex<LruCache<u32, Arc<Vec<u8>>>>,
}

impl std::fmt::Debug for VhdImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdImage")
            .field("path", &self.path)
            .field("footer", &self.footer)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

impl VhdImage {
    /// Opens a VHD file, and its parents if it is a differencing disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        open_chain(path.as_ref())
    }

    /// Tells whether `file` is a VHD: whether it has a valid footer (`conectix` signature and
    /// checksum) at its end, or the copy of a dynamic disk's footer at its start. This is the
    /// check that [`VhdImage::open`] makes.
    pub fn probe(file: &RawImage) -> io::Result<bool> {
        Ok(find_footer(file)?.is_some())
    }
}

/// Finds the footer: at the end (Virtual PC before 2004 wrote 511 bytes of it) or, when that is
/// damaged, a dynamic disk's copy at offset 0. Returns it with where the disk's data ends, which
/// is the end of the file for the copy.
fn find_footer(file: &RawImage) -> io::Result<Option<(Footer, u64)>> {
    let file_len = file.len();
    for size in [512u64, 511] {
        if file_len < size {
            continue;
        }
        let mut b = [0u8; 512];
        file.read_exact_at(file_len - size, &mut b[..size as usize])?;
        if let Some(f) = parse_footer(&b) {
            return Ok(Some((f, file_len - size)));
        }
    }
    if file_len >= 1024 {
        let mut b = [0u8; 512];
        file.read_exact_at(0, &mut b)?;
        if let Some(copy) = parse_footer(&b)
            && matches!(copy.disk_type, DISK_DYNAMIC | DISK_DIFFERENCING)
        {
            return Ok(Some((copy, file_len)));
        }
    }
    Ok(None)
}

/// Opens the file and finds its footer; [`Error::Unrecognized`] without one.
fn open_file(path: &Path) -> Result<(RawImage, Footer, u64)> {
    let name = path.display().to_string();
    let file = RawImage::open(path)?;
    let Some((footer, footer_at)) = find_footer(&file)? else {
        return Err(Error::Unrecognized(format!(
            "{name}: no valid footer (conectix signature and checksum) at the end"
        )));
    };
    if footer_at == file.len() {
        log::warn!("{name}: the footer at the end is damaged; using its copy at offset 0");
    }
    Ok((file, footer, footer_at))
}

/// A unique ID as the error messages show it.
fn hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

impl Layer for VhdImage {
    fn identity(path: &Path) -> Result<String> {
        Ok(hex(&open_file(path)?.1.unique_id))
    }

    fn open_layer(path: &Path) -> Result<(Self, Option<ParentLink>)> {
        let name = path.display().to_string();
        let (file, footer, footer_at) = open_file(path)?;
        let file_len = file.len();
        let corrupt = |what: String| Error::Corrupt(format!("{name}: {what}"));

        let mut parent_hints = Vec::new();
        let mut parent_id = [0u8; 16];
        let layout = match footer.disk_type {
            DISK_FIXED => {
                if footer.current_size > footer_at {
                    return Err(corrupt(format!(
                        "fixed disk of {} bytes in a file with {footer_at} bytes of data",
                        footer.current_size
                    )));
                }
                Layout::Fixed
            }
            DISK_DYNAMIC | DISK_DIFFERENCING => {
                let at = footer.data_offset;
                if at.checked_add(1024).is_none_or(|end| end > file_len) {
                    return Err(corrupt(format!(
                        "dynamic disk header at {at} is outside the file"
                    )));
                }
                let mut h = vec![0u8; 1024];
                file.read_exact_at(at, &mut h)?;
                if &h[0..8] != b"cxsparse" || checksum(&h, 36) != be_u32(&h, 36) {
                    return Err(corrupt(format!(
                        "no valid dynamic disk header (cxsparse signature and checksum) at {at}"
                    )));
                }
                if be_u32(&h, 24) >> 16 != 1 {
                    return Err(Error::Unsupported(format!(
                        "{name}: dynamic disk header version {:#x}",
                        be_u32(&h, 24)
                    )));
                }
                let table_offset = be_u64(&h, 16);
                let max_entries = u64::from(be_u32(&h, 28));
                let block_size = u64::from(be_u32(&h, 32));
                if !block_size.is_power_of_two() || block_size < SECTOR {
                    return Err(corrupt(format!(
                        "block size {block_size} is not a power-of-two number of sectors"
                    )));
                }
                if block_size > MAX_BLOCK_SIZE {
                    return Err(Error::Unsupported(format!(
                        "{name}: block size {block_size} (more than {MAX_BLOCK_SIZE})"
                    )));
                }
                let blocks = footer.current_size.div_ceil(block_size);
                if blocks > max_entries {
                    return Err(corrupt(format!(
                        "{blocks} blocks of {block_size} bytes are needed for {} bytes, but the \
                         table has {max_entries} entries",
                        footer.current_size
                    )));
                }
                if table_offset
                    .checked_add(blocks * 4)
                    .is_none_or(|end| end > file_len)
                {
                    return Err(corrupt(format!(
                        "block allocation table of {blocks} entries at {table_offset} is outside \
                         the file"
                    )));
                }
                let mut raw = vec![0u8; (blocks * 4) as usize];
                file.read_exact_at(table_offset, &mut raw)?;
                let bat = raw
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_be_bytes(*c))
                    .collect();

                if footer.disk_type == DISK_DIFFERENCING {
                    parent_id.copy_from_slice(&h[40..56]);
                    for code in [LOCATOR_W2RU, LOCATOR_W2KU] {
                        for i in 0..8 {
                            let e = &h[576 + 24 * i..600 + 24 * i];
                            if be_u32(e, 0) != code {
                                continue;
                            }
                            let len = u64::from(be_u32(e, 8));
                            let offset = be_u64(e, 16);
                            if len > MAX_LOCATOR_BYTES
                                || offset.checked_add(len).is_none_or(|end| end > file_len)
                            {
                                return Err(corrupt(format!(
                                    "parent locator {i} ({len} bytes at {offset}) is outside the \
                                     file"
                                )));
                            }
                            let mut data = vec![0u8; len as usize];
                            file.read_exact_at(offset, &mut data)?;
                            parent_hints.push(utf16_le(&data));
                        }
                    }
                    parent_hints.push(utf16_be(&h[64..576]));
                }

                Layout::Dynamic {
                    block_size,
                    bitmap_bytes: (block_size / SECTOR).div_ceil(8).div_ceil(SECTOR) * SECTOR,
                    bat,
                }
            }
            other => {
                return Err(Error::Unsupported(format!("{name}: disk type {other}")));
            }
        };

        let link = (footer.disk_type == DISK_DIFFERENCING).then(|| ParentLink {
            candidates: parent_hints
                .iter()
                .flat_map(|hint| parent_candidates(path, hint, false))
                .collect(),
            identities: vec![hex(&parent_id)],
            identity_name: "unique ID",
        });
        let image = VhdImage {
            path: path.to_path_buf(),
            file,
            footer,
            layout,
            parent: None,
            bitmaps: Mutex::new(LruCache::new(
                NonZeroUsize::new(BITMAP_CACHE).expect("nonzero"),
            )),
        };
        Ok((image, link))
    }

    fn set_parent(&mut self, parent: Self) {
        self.parent = Some(Box::new(parent));
    }
}

impl VhdImage {
    /// The size of the virtual disk in bytes (the footer's current size).
    pub fn len(&self) -> u64 {
        self.footer.current_size
    }

    /// Returns `true` when the virtual disk has no bytes.
    pub fn is_empty(&self) -> bool {
        self.footer.current_size == 0
    }

    /// The parent of a differencing disk.
    pub fn parent(&self) -> Option<&VhdImage> {
        self.parent.as_deref()
    }

    /// Reads exactly `buf.len()` bytes at `offset` of the virtual disk.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.footer.current_size)
        {
            return Err(Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        let Layout::Dynamic {
            block_size,
            bitmap_bytes,
            bat,
        } = &self.layout
        else {
            return Ok(self.file.read_exact_at(offset, buf)?);
        };

        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let block = pos / block_size;
            let within = pos % block_size;
            let n = (block_size - within).min((buf.len() - done) as u64) as usize;
            let out = &mut buf[done..done + n];
            let entry = bat[block as usize];
            if entry == UNUSED_BLOCK {
                read_parent(self.parent.as_deref(), pos, out)?;
            } else {
                let start = u64::from(entry) * SECTOR;
                let outside = |end: u64| {
                    Error::Corrupt(format!(
                        "{}: block {block} at sector {entry} runs to offset {end}, past the end \
                         of the file ({} bytes)",
                        self.path.display(),
                        self.file.len()
                    ))
                };
                if start + bitmap_bytes > self.file.len() {
                    return Err(outside(start + bitmap_bytes));
                }
                let bitmap = self.bitmap(entry, start, *bitmap_bytes)?;
                bitmap_runs(
                    &bitmap,
                    true,
                    SECTOR,
                    within,
                    n as u64,
                    |at, len, present| {
                        let part = &mut out[(at - within) as usize..][..len as usize];
                        if !present {
                            return read_parent(
                                self.parent.as_deref(),
                                block * block_size + at,
                                part,
                            );
                        }
                        let from = start + bitmap_bytes + at;
                        if from + len > self.file.len() {
                            return Err(outside(from + len));
                        }
                        Ok(self.file.read_exact_at(from, part)?)
                    },
                )?;
            }
            done += n;
        }
        Ok(())
    }

    fn bitmap(&self, entry: u32, start: u64, bytes: u64) -> Result<Arc<Vec<u8>>> {
        cached(&self.bitmaps, entry, || {
            let mut bitmap = vec![0u8; bytes as usize];
            self.file.read_exact_at(start, &mut bitmap)?;
            Ok(Arc::new(bitmap))
        })
    }
}

impl ReadAt for VhdImage {
    fn len(&self) -> u64 {
        self.footer.current_size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_at(offset, buf).map_err(io::Error::from)
    }
}
