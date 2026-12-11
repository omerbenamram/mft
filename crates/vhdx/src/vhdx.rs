//! VHDX ([MS-VHDX], "Virtual Hard Disk v2 (VHDX) File Format").

use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use forensic_image::linked::{Layer, ParentLink, open_chain, parent_candidates, read_parent};
use forensic_image::{Error, RawImage, ReadAt, Result};
use lru::LruCache;

use crate::log::LoggedFile;
use crate::util::{Guid, bitmap_runs, cached, crc32c_matches, le_u16, le_u32, le_u64, utf16_le};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
/// Largest virtual disk [MS-VHDX] allows (2.6.2.2).
const MAX_VIRTUAL_DISK_SIZE: u64 = 64 * 1024 * 1024 * MIB;
/// Per-block sector bitmaps kept in memory (at most 64 KiB each).
const BITMAP_CACHE: usize = 64;

const BAT_REGION: Guid = Guid::new(
    0x2DC2_7766,
    0xF623,
    0x4200,
    [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
);
const METADATA_REGION: Guid = Guid::new(
    0x8B7C_A206,
    0x4790,
    0x4B9A,
    [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E],
);
const FILE_PARAMETERS: Guid = Guid::new(
    0xCAA1_6737,
    0xFA36,
    0x4D43,
    [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B],
);
const VIRTUAL_DISK_SIZE: Guid = Guid::new(
    0x2FA5_4224,
    0xCD1B,
    0x4876,
    [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8],
);
const VIRTUAL_DISK_ID: Guid = Guid::new(
    0xBECA_12AB,
    0xB2E6,
    0x4523,
    [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46],
);
const LOGICAL_SECTOR_SIZE: Guid = Guid::new(
    0x8141_BF1D,
    0xA96F,
    0x4709,
    [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F],
);
const PHYSICAL_SECTOR_SIZE: Guid = Guid::new(
    0xCDA3_48C7,
    0x445D,
    0x4471,
    [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56],
);
const PARENT_LOCATOR: Guid = Guid::new(
    0xA8D3_5F2D,
    0xB30B,
    0x454D,
    [0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C],
);
const VHDX_PARENT_LOCATOR_TYPE: Guid = Guid::new(
    0xB04A_EFB7,
    0xD19E,
    0x4A81,
    [0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13],
);

const PAYLOAD_BLOCK_NOT_PRESENT: u64 = 0;
const PAYLOAD_BLOCK_UNDEFINED: u64 = 1;
const PAYLOAD_BLOCK_ZERO: u64 = 2;
const PAYLOAD_BLOCK_UNMAPPED: u64 = 3;
const PAYLOAD_BLOCK_FULLY_PRESENT: u64 = 6;
const PAYLOAD_BLOCK_PARTIALLY_PRESENT: u64 = 7;
const SB_BLOCK_PRESENT: u64 = 6;

/// The current header ([MS-VHDX] 2.2.2).
#[derive(Debug)]
struct Header {
    sequence_number: u64,
    data_write_guid: Guid,
    log_guid: Guid,
    log_version: u16,
    version: u16,
    log_length: u32,
    log_offset: u64,
}

/// A Hyper-V VHDX virtual disk, read-only.
///
/// [`VhdxImage::open`] reads fixed, dynamic and differencing VHDX files (`.vhdx`, and `.avhdx`
/// checkpoints):
///
/// - the current header is the valid one (signature and CRC-32C) with the higher sequence number
///   ([MS-VHDX] 2.2.2);
/// - a non-empty log is replayed in memory before anything else is read (2.3.3), so a file
///   copied from a running or crashed host reads as Hyper-V would read it after replay; the file
///   itself is not changed;
/// - payload blocks follow the BAT (2.5). `FULLY_PRESENT` blocks are read from the file;
///   `ZERO`, `UNMAPPED` and `UNDEFINED` blocks, and `NOT_PRESENT` blocks of a disk with no
///   parent, read as zeros, one of the behaviours 2.5.1.1 allows;
/// - a differencing disk reads `NOT_PRESENT` blocks, and the sectors of `PARTIALLY_PRESENT`
///   blocks that the sector bitmap marks absent, from its parent. The parent is found through
///   the parent locator (`relative_path`, `volume_path`, `absolute_win32_path`, then its file
///   name next to the child) and must have the `DataWriteGuid` the child records in
///   `parent_linkage` or `parent_linkage2` (2.6.2.6.3).
///
/// Unknown required regions or metadata items are refused with [`Error::Unsupported`], as the
/// specification requires.
///
/// ## Example
///
/// ```no_run
/// use vhdx::VhdxImage;
/// use forensic_image::ReadAt;
///
/// let disk = VhdxImage::open("Virtual Hard Disks/dc01.vhdx")?;
/// let mut sector0 = [0u8; 512];
/// disk.read_exact_at(0, &mut sector0)?;
/// # Ok::<(), vhdx::Error>(())
/// ```
pub struct VhdxImage {
    path: PathBuf,
    file: LoggedFile,
    virtual_disk_size: u64,
    block_size: u64,
    logical_sector_size: u32,
    chunk_ratio: u64,
    bat: Vec<u64>,
    parent: Option<Box<VhdxImage>>,
    bitmaps: Mutex<LruCache<u64, Arc<Vec<u8>>>>,
}

impl std::fmt::Debug for VhdxImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhdxImage")
            .field("path", &self.path)
            .field("virtual_disk_size", &self.virtual_disk_size)
            .field("block_size", &self.block_size)
            .field("logical_sector_size", &self.logical_sector_size)
            .field("log_replayed", &self.file.is_replayed())
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

struct Metadata {
    block_size: u64,
    has_parent: bool,
    virtual_disk_size: u64,
    logical_sector_size: u32,
    parent_locator: Option<Vec<u8>>,
}

impl VhdxImage {
    /// Opens a VHDX file, and its parents if it is a differencing disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        open_chain(path.as_ref())
    }

    /// Tells whether `head`, the first bytes of a file, start a VHDX (its `vhdxfile` signature).
    pub fn probe(head: &[u8]) -> bool {
        head.starts_with(b"vhdxfile")
    }

    /// Opens the file and finds its current header; [`Error::Unrecognized`] without the VHDX
    /// signature.
    fn open_file(path: &Path) -> Result<(RawImage, Header)> {
        let name = path.display().to_string();
        let raw = RawImage::open(path)?;
        let mut signature = [0u8; 8];
        let signature = &mut signature[..raw.len().min(8) as usize];
        raw.read_exact_at(0, signature)?;
        if !Self::probe(signature) {
            return Err(Error::Unrecognized(format!(
                "{name}: no vhdxfile signature"
            )));
        }
        if raw.len() < MIB {
            return Err(Error::Corrupt(format!(
                "{name}: {} bytes is shorter than the 1 MiB header section",
                raw.len()
            )));
        }
        let header = current_header(&raw, &name)?;
        Ok((raw, header))
    }

    /// What the parent locator says about the parent ([MS-VHDX] 2.6.2.6).
    fn parent_link(path: &Path, locator: &[u8]) -> Result<ParentLink> {
        let name = path.display();
        let entries = parse_parent_locator(locator)
            .map_err(|what| Error::Corrupt(format!("{name}: parent locator: {what}")))?;
        let value = |key: &str| {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        let Some(linkage) = value("parent_linkage") else {
            return Err(Error::Corrupt(format!(
                "{name}: parent locator has no parent_linkage"
            )));
        };
        let identities = [Some(linkage), value("parent_linkage2")]
            .into_iter()
            .flatten()
            .map(str::to_string)
            .collect();
        // `volume_path` (`\\?\Volume{GUID}\...`) names a volume of the machine that made the
        // disk; only its file name can be looked for here.
        let candidates = ["relative_path", "volume_path", "absolute_win32_path"]
            .into_iter()
            .filter_map(|key| Some((key, value(key)?)))
            .flat_map(|(key, hint)| parent_candidates(path, hint, key == "volume_path"))
            .collect();
        Ok(ParentLink {
            candidates,
            identities,
            identity_name: "DataWriteGuid",
        })
    }

    /// The size of the virtual disk in bytes.
    pub fn len(&self) -> u64 {
        self.virtual_disk_size
    }

    /// Returns `true` when the virtual disk has no bytes.
    pub fn is_empty(&self) -> bool {
        self.virtual_disk_size == 0
    }

    /// Whether the file's log was replayed (in memory) when it was opened.
    pub fn log_replayed(&self) -> bool {
        self.file.is_replayed()
    }

    /// The parent of a differencing disk.
    pub fn parent(&self) -> Option<&VhdxImage> {
        self.parent.as_deref()
    }

    /// Reads exactly `buf.len()` bytes at `offset` of the virtual disk.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.virtual_disk_size)
        {
            return Err(Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let block = pos / self.block_size;
            let within = pos % self.block_size;
            let mut n = (self.block_size - within).min((buf.len() - done) as u64) as usize;
            let entry = self.bat_entry(block);
            let block_offset = (entry >> 20) * MIB;
            match entry & 7 {
                PAYLOAD_BLOCK_NOT_PRESENT => {
                    read_parent(self.parent.as_deref(), pos, &mut buf[done..done + n])?;
                }
                PAYLOAD_BLOCK_UNDEFINED | PAYLOAD_BLOCK_ZERO | PAYLOAD_BLOCK_UNMAPPED => {
                    buf[done..done + n].fill(0);
                }
                PAYLOAD_BLOCK_FULLY_PRESENT => {
                    // Extend the read over the following blocks while they are fully present
                    // and stored right after this one, as they are in a file written in order.
                    let mut next = block + 1;
                    while done + n < buf.len() {
                        let e = self.bat_entry(next);
                        let follows = block_offset.checked_add((next - block) * self.block_size);
                        if e & 7 != PAYLOAD_BLOCK_FULLY_PRESENT || Some((e >> 20) * MIB) != follows
                        {
                            break;
                        }
                        n = (n as u64 + self.block_size).min((buf.len() - done) as u64) as usize;
                        next += 1;
                    }
                    self.read_block(block, block_offset, within, &mut buf[done..done + n])?;
                }
                PAYLOAD_BLOCK_PARTIALLY_PRESENT if self.parent.is_some() => {
                    let bitmap = self.block_bitmap(block)?;
                    let out = &mut buf[done..done + n];
                    bitmap_runs(
                        &bitmap,
                        false,
                        u64::from(self.logical_sector_size),
                        within,
                        n as u64,
                        |at, len, present| {
                            let part = &mut out[(at - within) as usize..][..len as usize];
                            if present {
                                self.read_block(block, block_offset, at, part)
                            } else {
                                read_parent(
                                    self.parent.as_deref(),
                                    block * self.block_size + at,
                                    part,
                                )
                            }
                        },
                    )?;
                }
                state => {
                    return Err(Error::Corrupt(format!(
                        "{}: BAT entry for payload block {block} has state {state}, which is not \
                         valid for this disk",
                        self.path.display()
                    )));
                }
            }
            done += n;
        }
        Ok(())
    }

    /// The BAT entry of payload block `block`.
    fn bat_entry(&self, block: u64) -> u64 {
        self.bat[(block + block / self.chunk_ratio) as usize]
    }

    /// Reads `out.len()` bytes at `within` of payload block `block`, stored at `block_offset`.
    fn read_block(&self, block: u64, block_offset: u64, within: u64, out: &mut [u8]) -> Result<()> {
        let at = block_offset.checked_add(within).filter(|at| {
            at.checked_add(out.len() as u64)
                .is_some_and(|end| end <= self.file.len())
        });
        match at {
            Some(at) if block_offset != 0 => Ok(self.file.read(at, out)?),
            _ => Err(Error::Corrupt(format!(
                "{}: payload block {block} at offset {block_offset} is outside the file ({} \
                 bytes)",
                self.path.display(),
                self.file.len()
            ))),
        }
    }

    /// The part of a sector bitmap block that covers payload block `block`.
    fn block_bitmap(&self, block: u64) -> Result<Arc<Vec<u8>>> {
        cached(&self.bitmaps, block, || {
            let chunk = block / self.chunk_ratio;
            let entry = self.bat[(chunk * (self.chunk_ratio + 1) + self.chunk_ratio) as usize];
            let bitmap_offset = (entry >> 20) * MIB;
            let bytes = self.block_size / u64::from(self.logical_sector_size) / 8;
            let at = bitmap_offset
                .checked_add((block % self.chunk_ratio) * bytes)
                .filter(|at| {
                    at.checked_add(bytes)
                        .is_some_and(|end| end <= self.file.len())
                });
            let (Some(at), SB_BLOCK_PRESENT, false) = (at, entry & 7, bitmap_offset == 0) else {
                return Err(Error::Corrupt(format!(
                    "{}: payload block {block} is partially present, but the sector bitmap block \
                     of chunk {chunk} (BAT entry {entry:#x}) is not in the file",
                    self.path.display()
                )));
            };
            let mut bitmap = vec![0u8; bytes as usize];
            self.file.read(at, &mut bitmap)?;
            Ok(Arc::new(bitmap))
        })
    }
}

impl ReadAt for VhdxImage {
    fn len(&self) -> u64 {
        self.virtual_disk_size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_at(offset, buf).map_err(io::Error::from)
    }
}

impl Layer for VhdxImage {
    fn identity(path: &Path) -> Result<String> {
        Ok(Self::open_file(path)?.1.data_write_guid.to_string())
    }

    fn open_layer(path: &Path) -> Result<(Self, Option<ParentLink>)> {
        let name = path.display().to_string();
        let (raw, header) = Self::open_file(path)?;
        if header.version != 1 {
            return Err(Error::Unsupported(format!(
                "{name}: VHDX version {}",
                header.version
            )));
        }
        let file = if header.log_guid.is_zero() {
            LoggedFile::plain(raw)
        } else {
            if header.log_version != 0 {
                return Err(Error::Unsupported(format!(
                    "{name}: the log needs replay and is of version {}",
                    header.log_version
                )));
            }
            LoggedFile::replay(
                raw,
                &name,
                header.log_guid,
                header.log_offset,
                u64::from(header.log_length),
            )?
        };

        let (bat_region, metadata_region) = regions(&file, &name)?;
        let meta = metadata(&file, &name, metadata_region)?;
        let block_size = meta.block_size;
        let chunk_ratio = (1u64 << 23) * u64::from(meta.logical_sector_size) / block_size;
        let payload_blocks = meta.virtual_disk_size.div_ceil(block_size);
        let entries = if meta.has_parent {
            payload_blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
        } else {
            payload_blocks + payload_blocks.saturating_sub(1) / chunk_ratio
        };
        if entries * 8 > bat_region.1 {
            return Err(Error::Corrupt(format!(
                "{name}: the BAT region is {} bytes, too small for {entries} entries",
                bat_region.1
            )));
        }
        let mut raw_bat = vec![0u8; (entries * 8) as usize];
        file.read(bat_region.0, &mut raw_bat)?;
        let bat = raw_bat
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();

        let link = if meta.has_parent {
            let locator = meta.parent_locator.ok_or_else(|| {
                Error::Corrupt(format!(
                    "{name}: a differencing disk with no parent locator"
                ))
            })?;
            Some(Self::parent_link(path, &locator)?)
        } else {
            None
        };
        let image = VhdxImage {
            path: path.to_path_buf(),
            file,
            virtual_disk_size: meta.virtual_disk_size,
            block_size,
            logical_sector_size: meta.logical_sector_size,
            chunk_ratio,
            bat,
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

/// Picks the current header of the two at 64 KiB and 128 KiB ([MS-VHDX] 2.2.2).
fn current_header(file: &RawImage, name: &str) -> Result<Header> {
    let read = |offset: u64| -> Result<Option<(Header, Vec<u8>)>> {
        let mut b = vec![0u8; 4096];
        file.read_exact_at(offset, &mut b)?;
        if &b[0..4] != b"head" || !crc32c_matches(&b, 4) {
            log::debug!("{name}: header at {offset} is not valid");
            return Ok(None);
        }
        let header = Header {
            sequence_number: le_u64(&b, 8),
            data_write_guid: Guid::read(&b, 32),
            log_guid: Guid::read(&b, 48),
            log_version: le_u16(&b, 64),
            version: le_u16(&b, 66),
            log_length: le_u32(&b, 68),
            log_offset: le_u64(&b, 72),
        };
        Ok(Some((header, b)))
    };
    match (read(64 * KIB)?, read(128 * KIB)?) {
        (None, None) => Err(Error::Corrupt(format!(
            "{name}: neither header (at 64 KiB and 128 KiB) has a valid signature and checksum"
        ))),
        (Some((only, _)), None) | (None, Some((only, _))) => Ok(only),
        (Some((first, first_bytes)), Some((second, second_bytes))) => {
            match first.sequence_number.cmp(&second.sequence_number) {
                std::cmp::Ordering::Greater => Ok(first),
                std::cmp::Ordering::Less => Ok(second),
                // Disk2vhd writes two identical headers; qemu accepts that, and so does this.
                std::cmp::Ordering::Equal if first_bytes == second_bytes => Ok(first),
                std::cmp::Ordering::Equal => Err(Error::Corrupt(format!(
                    "{name}: both headers have sequence number {} but differ",
                    first.sequence_number
                ))),
            }
        }
    }
}

/// Reads the region table and returns the BAT and metadata regions as `(offset, length)`
/// ([MS-VHDX] 2.2.3). The first table is used when it is valid, else the second.
fn regions(file: &LoggedFile, name: &str) -> Result<((u64, u64), (u64, u64))> {
    let mut table = None;
    for offset in [192 * KIB, 256 * KIB] {
        let mut b = vec![0u8; 64 * KIB as usize];
        file.read(offset, &mut b)?;
        if &b[0..4] == b"regi" && crc32c_matches(&b, 4) && le_u32(&b, 8) <= 2047 {
            table = Some(b);
            break;
        }
        log::debug!("{name}: region table at {offset} is not valid");
    }
    let Some(b) = table else {
        return Err(Error::Corrupt(format!(
            "{name}: neither region table (at 192 KiB and 256 KiB) is valid"
        )));
    };

    let (mut bat, mut metadata) = (None, None);
    for i in 0..le_u32(&b, 8) as usize {
        let e = &b[16 + 32 * i..48 + 32 * i];
        let guid = Guid::read(e, 0);
        let offset = le_u64(e, 16);
        let length = u64::from(le_u32(e, 24));
        let required = le_u32(e, 28) & 1 == 1;
        let region = if guid == BAT_REGION {
            &mut bat
        } else if guid == METADATA_REGION {
            &mut metadata
        } else if required {
            return Err(Error::Unsupported(format!(
                "{name}: required region {guid}"
            )));
        } else {
            continue;
        };
        if offset < MIB
            || offset
                .checked_add(length)
                .is_none_or(|end| end > file.len())
        {
            return Err(Error::Corrupt(format!(
                "{name}: region {guid} ({length} bytes at {offset}) is outside the file ({} \
                 bytes)",
                file.len()
            )));
        }
        *region = Some((offset, length));
    }
    match (bat, metadata) {
        (Some(bat), Some(metadata)) => Ok((bat, metadata)),
        _ => Err(Error::Corrupt(format!(
            "{name}: the region table has no BAT or no metadata region"
        ))),
    }
}

/// Reads the metadata table and its known items ([MS-VHDX] 2.6).
fn metadata(file: &LoggedFile, name: &str, (region, region_len): (u64, u64)) -> Result<Metadata> {
    if region_len < 64 * KIB {
        return Err(Error::Corrupt(format!(
            "{name}: metadata region of {region_len} bytes has no room for its table"
        )));
    }
    let mut t = vec![0u8; 64 * KIB as usize];
    file.read(region, &mut t)?;
    let count = usize::from(le_u16(&t, 10));
    if &t[0..8] != b"metadata" || count > 2047 {
        return Err(Error::Corrupt(format!(
            "{name}: no metadata table at offset {region}"
        )));
    }

    let mut items: Vec<(Guid, Vec<u8>)> = Vec::new();
    for i in 0..count {
        let e = &t[32 + 32 * i..64 + 32 * i];
        let guid = Guid::read(e, 0);
        let offset = u64::from(le_u32(e, 16));
        let length = u64::from(le_u32(e, 20));
        let required = le_u32(e, 24) & 4 != 0;
        let is_user = le_u32(e, 24) & 1 != 0;
        // The size of each known system item ([MS-VHDX] 2.6.2): only the first bytes of a longer
        // item are read. The parent locator has no fixed size. A user item (IsUser) is never one
        // of them, whatever its ID.
        let wanted = match guid {
            _ if is_user => 0,
            FILE_PARAMETERS => 8,
            VIRTUAL_DISK_SIZE => 8,
            VIRTUAL_DISK_ID => 16,
            LOGICAL_SECTOR_SIZE | PHYSICAL_SECTOR_SIZE => 4,
            PARENT_LOCATOR => MIB,
            _ => 0,
        };
        if wanted == 0 {
            if required {
                return Err(Error::Unsupported(format!(
                    "{name}: required metadata item {guid}"
                )));
            }
            continue;
        }
        if length > MIB || (length > 0 && offset < 64 * KIB) || offset + length > region_len {
            return Err(Error::Corrupt(format!(
                "{name}: metadata item {guid} ({length} bytes at {offset}) is outside the \
                 metadata region"
            )));
        }
        // [MS-VHDX] 2.6.1.2: an ItemId and IsUser pair appears once in the table.
        if items.iter().any(|(g, _)| *g == guid) {
            return Err(Error::Corrupt(format!(
                "{name}: metadata item {guid} is listed more than once"
            )));
        }
        let mut data = vec![0u8; length.min(wanted) as usize];
        file.read(region + offset, &mut data)?;
        items.push((guid, data));
    }

    let item = |guid: Guid, what: &str, size: usize| -> Result<&[u8]> {
        items
            .iter()
            .find(|(g, _)| *g == guid)
            .map(|(_, d)| d.as_slice())
            .filter(|d| d.len() >= size)
            .ok_or_else(|| Error::Corrupt(format!("{name}: no {what} metadata item")))
    };

    let params = item(FILE_PARAMETERS, "file parameters", 8)?;
    let block_size = u64::from(le_u32(params, 0));
    let has_parent = le_u32(params, 4) & 2 != 0;
    if !block_size.is_power_of_two() || !(MIB..=256 * MIB).contains(&block_size) {
        return Err(Error::Corrupt(format!(
            "{name}: block size {block_size} is not a power of two from 1 MiB to 256 MiB"
        )));
    }
    let logical_sector_size = le_u32(item(LOGICAL_SECTOR_SIZE, "logical sector size", 4)?, 0);
    if logical_sector_size != 512 && logical_sector_size != 4096 {
        return Err(Error::Corrupt(format!(
            "{name}: logical sector size {logical_sector_size}"
        )));
    }
    let virtual_disk_size = le_u64(item(VIRTUAL_DISK_SIZE, "virtual disk size", 8)?, 0);
    if !virtual_disk_size.is_multiple_of(u64::from(logical_sector_size))
        || virtual_disk_size > MAX_VIRTUAL_DISK_SIZE
    {
        return Err(Error::Corrupt(format!(
            "{name}: virtual disk size {virtual_disk_size} is not a whole number of sectors up \
             to 64 TiB"
        )));
    }
    let parent_locator = items
        .iter()
        .find(|(g, _)| *g == PARENT_LOCATOR)
        .map(|(_, d)| d.clone());
    Ok(Metadata {
        block_size,
        has_parent,
        virtual_disk_size,
        logical_sector_size,
        parent_locator,
    })
}

/// Parses a parent locator item into its key-value pairs ([MS-VHDX] 2.6.2.6).
fn parse_parent_locator(b: &[u8]) -> std::result::Result<Vec<(String, String)>, String> {
    if b.len() < 20 {
        return Err(format!("{} bytes is too short", b.len()));
    }
    let kind = Guid::read(b, 0);
    if kind != VHDX_PARENT_LOCATOR_TYPE {
        return Err(format!("unknown locator type {kind}"));
    }
    let count = usize::from(le_u16(b, 18));
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = 20 + 12 * i;
        let e = b.get(at..at + 12).ok_or("entries run past the item")?;
        let field = |offset: usize, len: usize| {
            offset
                .checked_add(len)
                .and_then(|end| b.get(offset..end))
                .map(utf16_le)
                .ok_or_else(|| format!("entry {i} points past the item"))
        };
        let key = field(le_u32(e, 0) as usize, usize::from(le_u16(e, 8)))?;
        let value = field(le_u32(e, 4) as usize, usize::from(le_u16(e, 10)))?;
        out.push((key, value));
    }
    Ok(out)
}
