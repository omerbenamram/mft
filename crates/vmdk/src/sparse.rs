//! Hosted sparse extents (`KDMV`): `monolithicSparse`, `twoGbMaxExtentSparse` and
//! `streamOptimized` disks.
//!
//! Follows VMware's "Virtual Disk Format 1.1" (and 5.0 for stream-optimized extents), section
//! "Hosted Sparse Extents", and the libvmdk notes on the same structures.

use std::hash::Hash;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::{Decompress, FlushDecompress, Status};
use forensic_image::{Error, RawImage, ReadAt, Result};
use lru::LruCache;

use crate::descriptor::MAX_DESCRIPTOR_BYTES;

pub(crate) const SECTOR: u64 = 512;
pub(crate) const SPARSE_MAGIC: &[u8; 4] = b"KDMV";

const FLAG_NEWLINE_TEST: u32 = 0x1;
const FLAG_REDUNDANT_GRAIN_TABLE: u32 = 0x2;
const FLAG_ZEROED_GRAIN_GTE: u32 = 0x4;
const FLAG_COMPRESSED: u32 = 0x1_0000;

const COMPRESSION_DEFLATE: u16 = 1;
/// `gdOffset` of a stream-optimized extent whose grain directory is found through the footer.
const GD_AT_END: u64 = u64::MAX;
const MARKER_FOOTER: u32 = 3;

/// Largest grain read: 32 MiB. VMware and qemu write 64 KiB grains.
const MAX_GRAIN_SECTORS: u64 = 1 << 16;
/// VMware's grain tables hold 512 entries; a larger table is refused.
const MAX_GTES_PER_GT: u32 = 512;
/// Most entries in a grain directory: 2^21, an 8 MiB directory. At VMware's default 512 entries
/// per grain table and 64 KiB grains, each table maps 32 MiB, so 2^21 tables map 64 TiB, more
/// than the 62 TiB that VMware allows for any disk. Without a limit, a sparse file of grain size 1
/// with 1 entry per table needs a 4-byte entry for each 512 bytes of capacity, as large as the
/// file can be.
const MAX_GD_ENTRIES: u64 = 1 << 21;
/// Grain tables kept in memory: 512 tables of 2 KiB, which map 16 GiB of 64 KiB grains.
const GRAIN_TABLE_CACHE: usize = 512;
/// Memory for decompressed grains of a compressed extent.
const GRAIN_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// The 512-byte header of a hosted sparse extent (the `SparseExtentHeader` of the spec).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SparseHeader {
    version: u32,
    flags: u32,
    capacity: u64,
    grain_size: u64,
    descriptor_offset: u64,
    descriptor_size: u64,
    num_gtes_per_gt: u32,
    rgd_offset: u64,
    gd_offset: u64,
    unclean_shutdown: bool,
    compress_algorithm: u16,
}

fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

impl SparseHeader {
    fn parse(b: &[u8; 512], where_: &str) -> Result<Self> {
        if &b[0..4] != SPARSE_MAGIC {
            return Err(Error::Corrupt(format!("{where_}: no KDMV signature")));
        }
        let h = SparseHeader {
            version: le_u32(b, 4),
            flags: le_u32(b, 8),
            capacity: le_u64(b, 12),
            grain_size: le_u64(b, 20),
            descriptor_offset: le_u64(b, 28),
            descriptor_size: le_u64(b, 36),
            num_gtes_per_gt: le_u32(b, 44),
            rgd_offset: le_u64(b, 48),
            gd_offset: le_u64(b, 56),
            unclean_shutdown: b[72] != 0,
            compress_algorithm: le_u16(b, 77),
        };
        if !(1..=3).contains(&h.version) {
            return Err(Error::Unsupported(format!(
                "{where_}: sparse extent version {}",
                h.version
            )));
        }
        if h.flags & FLAG_NEWLINE_TEST != 0 && b[73..77] != *b"\n \r\n" {
            return Err(Error::Corrupt(format!(
                "{where_}: the line-ending check bytes are {:02x?}, not 0a 20 0d 0a: the file was \
                 changed by a text-mode transfer",
                &b[73..77]
            )));
        }
        if !h.grain_size.is_power_of_two() {
            return Err(Error::Corrupt(format!(
                "{where_}: grain size {} sectors is not a power of two",
                h.grain_size
            )));
        }
        if h.grain_size > MAX_GRAIN_SECTORS {
            return Err(Error::Unsupported(format!(
                "{where_}: grain size {} sectors (more than {MAX_GRAIN_SECTORS})",
                h.grain_size
            )));
        }
        if h.num_gtes_per_gt == 0 {
            return Err(Error::Corrupt(format!(
                "{where_}: grain tables have 0 entries"
            )));
        }
        if h.num_gtes_per_gt > MAX_GTES_PER_GT {
            return Err(Error::Unsupported(format!(
                "{where_}: grain tables of {} entries (more than {MAX_GTES_PER_GT})",
                h.num_gtes_per_gt
            )));
        }
        if h.flags & FLAG_COMPRESSED != 0 && h.compress_algorithm != COMPRESSION_DEFLATE {
            return Err(Error::Unsupported(format!(
                "{where_}: compression algorithm {}",
                h.compress_algorithm
            )));
        }
        Ok(h)
    }
}

/// Where a grain's data is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grain {
    /// Not allocated: the parent's data, or zeros when there is no parent.
    Unallocated,
    /// A zeroed grain (`zeroed-grain GTE`): zeros, whatever the parent holds.
    Zero,
    /// At this byte offset in the extent file; compressed when the extent is.
    At(u64),
}

/// The grain table that the last lookup of a read used: `(index in the grain directory, table)`,
/// with no table when the directory entry is unallocated.
type CurrentTable = Option<(u64, Option<Arc<[u32]>>)>;

/// Grain tables by (from the redundant directory, index in the directory).
type GrainTableCache = LruCache<(bool, u64), Arc<[u32]>>;

/// Returns the cached value for `key`, or loads, caches and returns it.
fn cached<K: Hash + Eq, V: Clone>(
    cache: &Mutex<LruCache<K, V>>,
    key: K,
    load: impl FnOnce() -> Result<V>,
) -> Result<V> {
    if let Some(v) = cache.lock().expect("poisoned").get(&key) {
        return Ok(v.clone());
    }
    let v = load()?;
    cache.lock().expect("poisoned").put(key, v.clone());
    Ok(v)
}

/// Where `count` `u32`s at sector `sector` are, as `(byte offset, bytes)`; `None` when they are
/// not all inside a file of `file_len` bytes.
fn u32_table_range(file_len: u64, sector: u64, count: u64) -> Option<(u64, u64)> {
    sector
        .checked_mul(SECTOR)
        .and_then(|start| Some((start, count.checked_mul(4)?)))
        .filter(|(start, bytes)| start.checked_add(*bytes).is_some_and(|e| e <= file_len))
}

/// Reads `count` little-endian `u32`s at sector `sector` of `file`; `None` when they are not all
/// inside the file.
fn read_u32_table(file: &RawImage, sector: u64, count: u64) -> Result<Option<Vec<u32>>> {
    let Some((start, bytes)) = u32_table_range(file.len(), sector, count) else {
        return Ok(None);
    };
    // Read in pieces, so that the bytes are not held twice.
    let mut table = Vec::with_capacity((bytes / 4) as usize);
    let mut raw = vec![0u8; bytes.min(64 * 1024) as usize];
    let mut at = start;
    while at < start + bytes {
        let piece = &mut raw[..(start + bytes - at).min(64 * 1024) as usize];
        file.read_exact_at(at, piece)?;
        table.extend(
            piece
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c)),
        );
        at += piece.len() as u64;
    }
    Ok(Some(table))
}

/// What the header of a hosted sparse extent (or the footer of a stream-optimized one) says: all
/// that is needed to read the extent but its grain directory. Reading it takes two or three
/// sector reads, so a disk checks each of its extents with it when it is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SparseLayout {
    grain_sectors: u64,
    grain_bytes: u64,
    gtes_per_gt: u64,
    zeroed_gte: bool,
    compressed: bool,
    capacity_bytes: u64,
    /// The embedded descriptor: `(sector, sectors)`.
    descriptor: (u64, u64),
    /// The grain directory's sector.
    gd_offset: u64,
    /// The redundant grain directory's sector, when the flags say that there is one.
    rgd_offset: Option<u64>,
    /// Entries in a grain directory.
    gd_entries: u64,
    unclean_shutdown: bool,
}

impl SparseLayout {
    /// Reads the header of the extent `file`, found at `path`, and for a stream-optimized extent
    /// the footer that holds its grain directory's place.
    pub(crate) fn read(file: &RawImage, path: &Path) -> Result<Self> {
        let name = path.display().to_string();
        let file_len = file.len();
        let mut buf = [0u8; 512];
        if file_len < SECTOR {
            return Err(Error::Corrupt(format!(
                "{name}: shorter than a sparse header"
            )));
        }
        file.read_exact_at(0, &mut buf)?;
        let mut header = SparseHeader::parse(&buf, &name)?;

        if header.gd_offset == GD_AT_END {
            // Stream-optimized: the footer (a copy of the header with the real gdOffset) is the
            // second-to-last sector, after a footer marker.
            if file_len < 3 * SECTOR {
                return Err(Error::Corrupt(format!(
                    "{name}: grain directory is at the end, but the file has no room for a footer"
                )));
            }
            let mut marker = [0u8; 512];
            file.read_exact_at(file_len - 3 * SECTOR, &mut marker)?;
            if le_u32(&marker, 8) != 0 || le_u32(&marker, 12) != MARKER_FOOTER {
                return Err(Error::Corrupt(format!(
                    "{name}: no footer marker at offset {}",
                    file_len - 3 * SECTOR
                )));
            }
            file.read_exact_at(file_len - 2 * SECTOR, &mut buf)?;
            let footer = SparseHeader::parse(
                &buf,
                &format!("{name}: footer at {}", file_len - 2 * SECTOR),
            )?;
            if footer.gd_offset == GD_AT_END
                || footer.capacity != header.capacity
                || footer.grain_size != header.grain_size
                || footer.num_gtes_per_gt != header.num_gtes_per_gt
            {
                return Err(Error::Corrupt(format!(
                    "{name}: footer does not match the header or has no grain directory"
                )));
            }
            header = footer;
        }

        let grain_bytes = header.grain_size * SECTOR;
        let capacity_bytes = header.capacity.checked_mul(SECTOR).ok_or_else(|| {
            Error::Corrupt(format!(
                "{name}: capacity {} sectors overflows",
                header.capacity
            ))
        })?;
        let gtes_per_gt = u64::from(header.num_gtes_per_gt);
        let gd_entries = header.capacity.div_ceil(gtes_per_gt * header.grain_size);
        if gd_entries > MAX_GD_ENTRIES {
            return Err(Error::Unsupported(format!(
                "{name}: grain directory of {gd_entries} entries (more than {MAX_GD_ENTRIES}): \
                 {} sectors in grains of {} sectors and tables of {gtes_per_gt} entries",
                header.capacity, header.grain_size
            )));
        }
        let rgd_offset =
            (header.flags & FLAG_REDUNDANT_GRAIN_TABLE != 0).then_some(header.rgd_offset);

        // The directories are read when the extent is first read; that one of them is inside
        // the file is checked now.
        let fits =
            |sector: u64| sector != 0 && u32_table_range(file_len, sector, gd_entries).is_some();
        if !fits(header.gd_offset) && !rgd_offset.is_some_and(fits) {
            return Err(Error::Corrupt(format!(
                "{name}: grain directory of {gd_entries} entries at sector {} is outside the \
                 file ({file_len} bytes)",
                header.gd_offset
            )));
        }

        Ok(SparseLayout {
            grain_sectors: header.grain_size,
            grain_bytes,
            gtes_per_gt,
            zeroed_gte: header.flags & FLAG_ZEROED_GRAIN_GTE != 0,
            compressed: header.flags & FLAG_COMPRESSED != 0,
            capacity_bytes,
            descriptor: (header.descriptor_offset, header.descriptor_size),
            gd_offset: header.gd_offset,
            rgd_offset,
            gd_entries,
            unclean_shutdown: header.unclean_shutdown,
        })
    }

    /// The extent's size in bytes.
    pub(crate) fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    /// Whether the extent was not closed cleanly (`uncleanShutdown`).
    pub(crate) fn unclean_shutdown(&self) -> bool {
        self.unclean_shutdown
    }

    /// Reads the embedded descriptor, or `None` when the extent has none or an empty one.
    pub(crate) fn embedded_descriptor(
        &self,
        file: &RawImage,
        path: &Path,
    ) -> Result<Option<Vec<u8>>> {
        let (sector, sectors) = self.descriptor;
        if sectors == 0 {
            return Ok(None);
        }
        let start = sector.checked_mul(SECTOR);
        let len = sectors.checked_mul(SECTOR);
        match (start, len) {
            (Some(start), Some(len))
                if len <= MAX_DESCRIPTOR_BYTES
                    && start.checked_add(len).is_some_and(|end| end <= file.len()) =>
            {
                let mut buf = vec![0u8; len as usize];
                file.read_exact_at(start, &mut buf)?;
                // qemu reserves room for a descriptor in every extent of a split disk, but only
                // the descriptor file holds one.
                let text = &buf[..buf.iter().position(|&b| b == 0).unwrap_or(buf.len())];
                Ok((!text.trim_ascii().is_empty()).then_some(buf))
            }
            _ => Err(Error::Corrupt(format!(
                "{}: embedded descriptor of {sectors} sectors at sector {sector} is outside the \
                 file or larger than {MAX_DESCRIPTOR_BYTES} bytes",
                path.display(),
            ))),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread loaded a sparse extent's grain directories.
    pub(crate) static LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// An open hosted sparse extent, with its grain directory in memory.
pub(crate) struct SparseExtent {
    path: PathBuf,
    file: RawImage,
    layout: SparseLayout,
    grain_directory: Vec<u32>,
    /// The redundant grain directory, used for a table that the primary one places outside the
    /// file.
    backup_directory: Option<Vec<u32>>,
    grain_tables: Mutex<GrainTableCache>,
    /// Inflated grains of a compressed extent, for reads of part of a grain.
    grains: Mutex<LruCache<u64, Arc<Vec<u8>>>>,
}

impl std::fmt::Debug for SparseExtent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparseExtent")
            .field("path", &self.path)
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

impl SparseExtent {
    /// Opens the extent `file`, found at `path`, whose header gave `layout`: reads its grain
    /// directories.
    pub(crate) fn load(file: RawImage, path: &Path, layout: SparseLayout) -> Result<Self> {
        #[cfg(test)]
        LOADS.with(|n| n.set(n.get() + 1));
        let name = path.display().to_string();
        let file_len = file.len();
        let entries = layout.gd_entries;
        let read_directory = |sector: u64| match sector {
            0 => Ok(None),
            _ => read_u32_table(&file, sector, entries),
        };
        let primary = read_directory(layout.gd_offset)?;
        let redundant = match layout.rgd_offset {
            Some(sector) => read_directory(sector)?,
            None => None,
        };
        let (grain_directory, backup_directory) = match (primary, redundant) {
            (Some(p), r) => (p, r),
            (None, Some(r)) => {
                log::warn!(
                    "{name}: grain directory at sector {} is outside the file; using the \
                     redundant one at sector {}",
                    layout.gd_offset,
                    layout.rgd_offset.unwrap_or(0)
                );
                (r, None)
            }
            (None, None) => {
                return Err(Error::Corrupt(format!(
                    "{name}: grain directory of {entries} entries at sector {} is outside the \
                     file ({file_len} bytes)",
                    layout.gd_offset
                )));
            }
        };

        let grain_cache = (GRAIN_CACHE_BYTES / layout.grain_bytes).clamp(1, 256) as usize;
        Ok(SparseExtent {
            path: path.to_path_buf(),
            file,
            layout,
            grain_directory,
            backup_directory,
            grain_tables: Mutex::new(LruCache::new(
                NonZeroUsize::new(GRAIN_TABLE_CACHE).expect("nonzero"),
            )),
            grains: Mutex::new(LruCache::new(
                NonZeroUsize::new(grain_cache).expect("clamped to at least 1"),
            )),
        })
    }

    /// The memory that the extent holds now: its grain directories and its caches.
    pub(crate) fn memory_bytes(&self) -> u64 {
        let directories =
            self.grain_directory.len() + self.backup_directory.as_ref().map_or(0, Vec::len);
        let tables = self.grain_tables.lock().expect("poisoned").len() as u64;
        let grains = self.grains.lock().expect("poisoned").len() as u64;
        directories as u64 * 4
            + tables * self.layout.gtes_per_gt * 4
            + grains * self.layout.grain_bytes
    }

    /// What the extent's header said when it was opened.
    pub(crate) fn layout(&self) -> SparseLayout {
        self.layout
    }

    /// Loads grain table `index` of the grain directory; `None` when its entry is unallocated.
    fn grain_table(&self, index: u64) -> Result<Option<Arc<[u32]>>> {
        let load = |backup: bool, sector: u32| {
            cached(&self.grain_tables, (backup, index), || {
                read_u32_table(&self.file, u64::from(sector), self.layout.gtes_per_gt)?
                    .map(Arc::from)
                    .ok_or_else(|| {
                        Error::Corrupt(format!(
                            "{}: grain table {index} at sector {sector} is outside the file ({} \
                             bytes)",
                            self.path.display(),
                            self.file.len()
                        ))
                    })
            })
        };
        let Some(&gde) = self.grain_directory.get(index as usize) else {
            return Err(Error::Corrupt(format!(
                "{}: grain table {index} is past the grain directory of {} entries",
                self.path.display(),
                self.grain_directory.len()
            )));
        };
        match gde {
            0 => return Ok(None),
            // VMware's specification defines 1 only for a grain table entry. qemu reads it as a
            // table at sector 1, inside the header; libvmdk does not say.
            1 if self.layout.zeroed_gte => {
                return Err(Error::Corrupt(format!(
                    "{}: grain directory entry {index} is 1, which no reference defines for a \
                     directory entry",
                    self.path.display()
                )));
            }
            _ => {}
        }
        match load(false, gde) {
            Err(Error::Corrupt(why)) => {
                let Some(&backup) = self
                    .backup_directory
                    .as_ref()
                    .and_then(|b| b.get(index as usize))
                    .filter(|&&b| b > 1)
                else {
                    return Err(Error::Corrupt(why));
                };
                log::warn!("{why}; using the redundant copy at sector {backup}");
                load(true, backup).map(Some)
            }
            table => table.map(Some),
        }
    }

    /// Finds grain `grain` (counted from the start of the extent). `current` keeps the grain
    /// table of the previous lookup, so a read looks each table up once.
    fn grain(&self, grain: u64, current: &mut CurrentTable) -> Result<Grain> {
        let index = grain / self.layout.gtes_per_gt;
        if current.as_ref().is_none_or(|(i, _)| *i != index) {
            *current = Some((index, self.grain_table(index)?));
        }
        let Some((_, Some(table))) = current else {
            return Ok(Grain::Unallocated);
        };
        let entry = (grain % self.layout.gtes_per_gt) as usize;
        let Some(&gte) = table.get(entry) else {
            return Err(Error::Corrupt(format!(
                "{}: grain table {index} has no entry {entry}",
                self.path.display()
            )));
        };
        Ok(match gte {
            0 => Grain::Unallocated,
            1 if self.layout.zeroed_gte => Grain::Zero,
            sector => Grain::At(u64::from(sector) * SECTOR),
        })
    }

    /// Reads `buf.len()` bytes at `offset` in the extent's data. The grains that the extent does
    /// not hold are filled by `parent(offset, part)`, in runs of adjacent grains.
    pub(crate) fn read(
        &self,
        offset: u64,
        buf: &mut [u8],
        mut parent: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        let mut current = None;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let index = pos / self.layout.grain_bytes;
            let within = pos % self.layout.grain_bytes;
            let grain = self.grain(index, &mut current)?;
            let mut end =
                (done as u64 + self.layout.grain_bytes - within).min(buf.len() as u64) as usize;
            // Extend the run over the following grains of the same kind: unallocated, zeroed, or
            // stored next to each other, as they are in a file written in order.
            if !(self.layout.compressed && matches!(grain, Grain::At(_))) {
                let mut next = index + 1;
                while end < buf.len() {
                    let same = match (grain, self.grain(next, &mut current)?) {
                        (Grain::At(a), Grain::At(b)) => {
                            b == a + (next - index) * self.layout.grain_bytes
                        }
                        (a, b) => a == b,
                    };
                    if !same {
                        break;
                    }
                    end = (end as u64 + self.layout.grain_bytes).min(buf.len() as u64) as usize;
                    next += 1;
                }
            }
            let out = &mut buf[done..end];
            match grain {
                Grain::Unallocated => parent(pos, out)?,
                Grain::Zero => out.fill(0),
                Grain::At(at) if self.layout.compressed => {
                    self.read_compressed(index, at, within, out)?
                }
                Grain::At(at) => self.read_file(at + within, out, index)?,
            }
            done = end;
        }
        Ok(())
    }

    fn read_file(&self, at: u64, buf: &mut [u8], grain: u64) -> Result<()> {
        if at
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.file.len())
        {
            return Err(Error::Corrupt(format!(
                "{}: grain {grain} data at offset {at} runs past the end of the file ({} bytes)",
                self.path.display(),
                self.file.len()
            )));
        }
        Ok(self.file.read_exact_at(at, buf)?)
    }

    /// Reads `out.len()` bytes at `within` of compressed grain `grain`, stored at `at`. A whole
    /// grain is inflated straight into `out`; part of one goes through the grain cache.
    fn read_compressed(&self, grain: u64, at: u64, within: u64, out: &mut [u8]) -> Result<()> {
        if out.len() as u64 == self.layout.grain_bytes {
            return self.inflate(grain, at, out);
        }
        let data = cached(&self.grains, grain, || {
            let mut data = vec![0u8; self.layout.grain_bytes as usize];
            self.inflate(grain, at, &mut data)?;
            Ok(Arc::new(data))
        })?;
        out.copy_from_slice(&data[within as usize..within as usize + out.len()]);
        Ok(())
    }

    /// Inflates grain `grain`, stored at `at` as a grain marker (LBA, size, zlib data), into
    /// `out`, which is one grain long.
    fn inflate(&self, grain: u64, at: u64, out: &mut [u8]) -> Result<()> {
        let name = self.path.display();
        // The marker and the data in one read: deflated data is rarely larger than the grain.
        let first = (12 + self.layout.grain_bytes).min(self.file.len().saturating_sub(at));
        let mut stored = vec![0u8; first.max(12) as usize];
        self.read_file(at, &mut stored, grain)?;
        let lba = le_u64(&stored, 0);
        let size = u64::from(le_u32(&stored, 8));
        let expected_lba = grain * self.layout.grain_sectors;
        if lba != expected_lba {
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} is for sector {lba}, not {expected_lba}"
            )));
        }
        // Deflate can make data a little larger; anything this far past the grain size is not a
        // grain.
        if size == 0 || size > 2 * self.layout.grain_bytes + 4096 {
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} has size {size} (grain is {} bytes)",
                self.layout.grain_bytes
            )));
        }
        let have = stored.len() as u64;
        if 12 + size > have {
            stored.resize((12 + size) as usize, 0);
            self.read_file(at + have, &mut stored[have as usize..], grain)?;
        }

        let mut inflater = Decompress::new(true);
        let status = inflater
            .decompress(
                &stored[12..(12 + size) as usize],
                out,
                FlushDecompress::Finish,
            )
            .map_err(|e| {
                Error::Corrupt(format!(
                    "{name}: compressed grain at offset {at} does not inflate: {e}"
                ))
            })?;
        let inflated = inflater.total_out();
        // The last grain of an extent whose capacity is not a whole number of grains may be
        // shorter.
        let needed = self
            .layout
            .grain_bytes
            .min(self.layout.capacity_bytes - grain * self.layout.grain_bytes);
        if status != Status::StreamEnd || inflated < needed {
            let what = if inflated == self.layout.grain_bytes {
                format!("more than the grain's {} bytes", self.layout.grain_bytes)
            } else {
                format!("{inflated} bytes, expected {needed}")
            };
            return Err(Error::Corrupt(format!(
                "{name}: compressed grain at offset {at} inflates to {what}"
            )));
        }
        out[inflated as usize..].fill(0);
        Ok(())
    }
}
