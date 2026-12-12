//! Finding the `.evtx` files of an NTFS volume through its MFT: allocated ones, and deleted ones
//! whose MFT record still holds their data runs.

use std::cell::{OnceCell, RefCell};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::Arc;

use forensic_image::{ReadAt, ReadAtCursor};
use log::{debug, warn};
use mft::attribute::data_run::{DataRun, RunType};
use mft::attribute::header::ResidentialHeader;
use mft::attribute::{AttributeDataFlags, MftAttributeType};
use mft::{MftEntry, MftParser};
use ntfs::ntfs::{FileSystem, Volume};
use serde::Serialize;

/// MFT record numbers of the metafiles read here.
const MFT_RECORD: u64 = 0;
const BITMAP_RECORD: u64 = 6;

/// One `.evtx` file that an MFT names, and what was done with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileReport {
    /// The volume it is on, by index in [`RecoveryReport::volumes`](crate::RecoveryReport::volumes).
    pub volume: usize,
    /// Its MFT record number.
    pub record: u64,
    /// The sequence number of its MFT record.
    pub sequence: u16,
    /// Its path in the volume, as the MFT gives it. A file whose parent directory's record
    /// was reused is under `[Orphaned]`.
    pub path: String,
    /// Whether its MFT record is in use, and for a deleted file, whether its clusters are.
    #[serde(flatten)]
    pub state: FileState,
    /// Its size in bytes, from its `$DATA` attribute.
    pub size: u64,
    /// How NTFS stores its data.
    pub storage: Storage,
    /// How many fragments hold the file's stored clusters in file order. Two successive runs
    /// count as one only when the second starts immediately after the first on the volume.
    pub fragments: u64,
    /// How many clusters its data runs map to the volume.
    pub clusters: u64,
    /// How many of those clusters lie beyond the volume, its partition or the image.
    /// Recovery cannot read these clusters through NTFS.
    pub clusters_past_volume_end: u64,
    /// How many clusters of its data no MFT record that still belongs to it maps: the
    /// extension record that mapped them was reused by another file, or can't be read. They
    /// read as zeros. Not 0 mostly for deleted files.
    pub clusters_missing: u64,
    /// Whether it was given to the rebuild, and if not, why.
    #[serde(flatten)]
    pub read: FileRead,
}

impl FileReport {
    pub(crate) fn has_unmapped_clusters(&self) -> bool {
        self.clusters_missing > 0 || self.clusters_past_volume_end > 0
    }

    pub(crate) fn is_incomplete(&self) -> bool {
        self.has_unmapped_clusters()
            || match self.read {
                FileRead::NotRead { .. } => true,
                FileRead::Input {
                    cut_short,
                    file_header,
                    ..
                } => cut_short.is_some() || file_header == FileHeader::Unreadable,
            }
    }
}

/// Whether a file is allocated or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FileState {
    /// Its MFT record is in use.
    Allocated,
    /// Its MFT record is free, but still names its data runs. Its clusters are free too, and
    /// may hold another file's data since: the rebuild keeps only what reads as EVTX chunks.
    Deleted {
        /// How many of its clusters `$Bitmap` marks in use now, which another file has taken
        /// since. `None` when `$Bitmap` can't be read.
        clusters_now_in_use: Option<u64>,
        /// How many of its clusters were not looked up in `$Bitmap`: past its end, past the end
        /// of the volume or of the image, past the first 256 MiB of it (2^31 clusters), or in
        /// a part of it that can't be read.
        clusters_not_checked: u64,
    },
}

/// How NTFS stores a file's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    /// As it is, in its clusters.
    Plain,
    /// As it is, with runs of zeros that have no clusters (the sparse flag).
    Sparse,
    /// In LZNT1 compression units. Whether the file is also flagged sparse is not told: a
    /// compressed file's units leave out clusters either way.
    Compressed,
}

/// Whether a file was given to the rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "read", rename_all = "snake_case")]
pub enum FileRead {
    /// It was: its records are counted in the rebuild report's input `input`.
    Input {
        /// Its number among the rebuild's inputs, as `RebuildReport::inputs` and
        /// `RebuiltFile::from_inputs` count them.
        input: usize,
        /// What its first 8 bytes are.
        file_header: FileHeader,
        /// How many of its bytes the rebuild was given. Fewer than its size only when
        /// `cut_short` says why.
        bytes: u64,
        /// Why it was given in part, if it was.
        cut_short: Option<CutShort>,
    },
    /// It was not.
    NotRead {
        /// Why.
        #[serde(flatten)]
        reason: NotRead,
    },
}

/// What a file read through NTFS starts with. The rebuild reads its chunks either way: they
/// are at fixed offsets, and a file header holds no records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileHeader {
    /// The EVTX file header magic, `ElfFile\0`.
    Evtx,
    /// Something else: the start of the file was overwritten, or it is no EVTX file.
    NotEvtx,
    /// Its first bytes can't be read.
    Unreadable,
}

/// Why a file was given to the rebuild in part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CutShort {
    /// It is larger than an EVTX file can be: a file header and 65,535 chunks.
    LargerThanEvtx,
    /// The limit on the bytes read from all files together was reached
    /// ([`RecoverOptions::max_file_bytes`](crate::RecoverOptions::max_file_bytes)).
    ByteLimit,
}

/// Why a file was not given to the rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum NotRead {
    /// Its MFT record has no unnamed `$DATA` attribute (any more).
    NoData,
    /// Its data is resident in its MFT record: too small to hold a chunk.
    ResidentData,
    /// It is no larger than an EVTX file header, so it holds no chunk.
    TooSmall,
    /// It is EFS-encrypted, which is not decrypted.
    EfsEncrypted,
    /// NTFS could not open its data.
    CannotOpen {
        /// The error, as text.
        error: String,
    },
    /// The limit on the bytes read from all files together had been reached
    /// ([`RecoverOptions::max_file_bytes`](crate::RecoverOptions::max_file_bytes)).
    ByteLimit,
}

impl std::fmt::Display for NotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotRead::NoData => f.write_str("its MFT record has no $DATA attribute"),
            NotRead::ResidentData => {
                f.write_str("its data is resident in its MFT record: too small to hold a chunk")
            }
            NotRead::TooSmall => f.write_str("it is too small to hold a chunk"),
            NotRead::EfsEncrypted => f.write_str("it is EFS-encrypted, which is not decrypted"),
            NotRead::CannotOpen { error } => write!(f, "its data can't be opened: {error}"),
            NotRead::ByteLimit => {
                f.write_str("the limit on the bytes read from all files had been reached")
            }
        }
    }
}

/// The readable prefix of a stream, limited by the volume boundary, mapped records or file budget.
pub(crate) struct FilePrefix {
    pub stream: Arc<dyn ReadAt>,
    pub len: u64,
}

impl ReadAt for FilePrefix {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if offset > self.len || buf.len() as u64 > self.len - offset {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.stream.read_exact_at(offset, buf)
    }
}

/// A `.evtx` file found, with what is needed to read it.
pub(crate) struct FoundFile {
    pub report: FileReport,
    /// Its default `$DATA` stream, as NTFS presents it, or why it can't be read.
    pub stream: Result<Arc<dyn ReadAt>, NotRead>,
    /// The bytes of the image its clusters are at.
    pub extents: Vec<Range<u64>>,
}

/// What a scan of one volume's MFT gave.
pub(crate) struct Scan {
    pub files: Vec<FoundFile>,
    pub records_scanned: u64,
    /// Records that the size of `$MFT` states past what its data runs map, or past the end of
    /// the image, which were not looked at.
    pub records_not_scanned: u64,
    pub unreadable_records: u64,
    /// `.evtx` files past the limit on files, which were not looked at.
    pub files_over_limit: u64,
}

/// Lists the `.evtx` files of `volume` (index `volume_index` in the report). At most
/// `max_files` are kept; the count of the rest is returned.
pub(crate) fn scan(
    volume_index: usize,
    volume: &Volume,
    max_files: usize,
) -> Result<Scan, ntfs::ntfs::Error> {
    let fs = FileSystem::new(volume.clone());
    let entry_size = u64::from(volume.header.mft_entry_size);
    let mut capacity = volume.mft_record_capacity();
    let mft_stream = match fs.open_file_default_stream_read_at(MFT_RECORD) {
        Ok(stream) => stream,
        Err(err) => {
            // The attribute list may have been readable when the volume opened. Bound
            // this fallback by the runs in record 0, even if the volume mapped more.
            let base = volume.read_mft_entry(MFT_RECORD)?;
            if base.is_dir() {
                return Err(err);
            }
            let stream = fs.open_data_stream_from_records(&[base], "")?;
            let clusters = stream
                .runs
                .iter()
                .fold(0u64, |n, run| n.saturating_add(run.lcn_length));
            let bytes = clusters.saturating_mul(u64::from(volume.header.cluster_size));
            capacity = capacity.min(bytes / entry_size);
            warn!(
                "volume {volume_index}: cannot open the full $MFT ({err}). Scanning only the runs in record 0"
            );
            stream.reader
        }
    };
    // The size that the `$MFT` record states is an on-disk field: read no more records than its
    // runs map and the image holds.
    let stated_records = mft_stream.len() / entry_size;
    let records = stated_records.min(capacity);
    let prefix = FilePrefix {
        stream: mft_stream,
        len: records * entry_size,
    };
    let mut parser = MftParser::from_read_seek(MftReader::new(prefix), None)?;
    // The parser takes its record size from record 0, and the file system from the boot
    // sector; if they differed, record N of the parser would be another record of the file
    // system. The parser's is a power of two, so when the boot sector's is too, the record
    // counts differ exactly when the sizes do.
    if !entry_size.is_power_of_two() || parser.get_entry_count() != records {
        let record_0 = match volume.read_mft_entry(MFT_RECORD) {
            Ok(entry) => format!("{} bytes", entry.header.total_entry_size),
            Err(_) => "another size".to_string(),
        };
        return Err(ntfs::ntfs::Error::InvalidData {
            message: format!(
                "MFT record 0 says MFT records are {record_0}, the boot sector says \
                 {entry_size} bytes: the MFT would be read as other records than NTFS has"
            ),
        });
    }
    let cluster_bitmap = OnceCell::new();

    let mut scan = Scan {
        files: Vec::new(),
        records_scanned: 0,
        records_not_scanned: stated_records - records,
        unreadable_records: 0,
        files_over_limit: 0,
    };
    for number in 0..records {
        scan.records_scanned += 1;
        let entry = match parser.get_entry(number) {
            Ok(entry) => entry,
            Err(err) => {
                debug!("volume {volume_index}: MFT record {number} can't be read: {err}");
                scan.unreadable_records += 1;
                continue;
            }
        };
        if &entry.header.signature == mft::entry::BAAD_HEADER {
            scan.unreadable_records += 1;
            continue;
        }
        if !entry.header.is_valid() || entry.header.base_reference.entry != 0 || entry.is_dir() {
            continue;
        }
        let Some(name) = entry.find_best_name_attribute() else {
            continue;
        };
        if !is_evtx_name(&name.name.to_utf8_string()) {
            continue;
        }
        if scan.files.len() >= max_files {
            scan.files_over_limit += 1;
            continue;
        }
        let path = parser
            .get_full_path_for_name(&entry, &name)
            .to_string_lossy()
            .into_owned();
        // Only the extension records that still point back at this record, with its sequence
        // number and allocation state: those its attribute list names may have been reused.
        let extensions = parser.get_extension_entries(&entry);
        scan.files.push(read_file(
            volume_index,
            volume,
            &fs,
            &cluster_bitmap,
            entry,
            extensions,
            path,
        ));
    }
    Ok(scan)
}

/// How many bytes of `$MFT` [`MftReader`] reads at once.
const MFT_READ_SIZE: usize = 256 * 1024;

/// Reads `$MFT` for the parser in large pieces. When a piece can't be read (a bad sector in
/// it), it reads only what the parser asked for, so that one unreadable spot costs only the
/// records in it.
struct MftReader {
    cursor: ReadAtCursor<FilePrefix>,
    window: Range<u64>,
    // Empty after a failed read. Read individual records until we leave that window.
    buffer: Vec<u8>,
}

impl MftReader {
    fn new(inner: FilePrefix) -> Self {
        MftReader {
            cursor: ReadAtCursor::new(inner),
            window: 0..0,
            buffer: Vec::new(),
        }
    }
}

impl Read for MftReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let position = self.cursor.stream_position()?;
        let stream = self.cursor.get_ref();
        if out.is_empty() || position >= stream.len() {
            return Ok(0);
        }
        if !self.window.contains(&position) {
            let size = (stream.len() - position).min(MFT_READ_SIZE as u64);
            self.window = position..position + size;
            self.buffer.resize(size as usize, 0);
            if stream.read_exact_at(position, &mut self.buffer).is_err() {
                self.buffer.clear();
            }
        }
        if self.buffer.is_empty() {
            return self.cursor.read(out);
        }
        let at = (position - self.window.start) as usize;
        let n = (self.buffer.len() - at).min(out.len());
        out[..n].copy_from_slice(&self.buffer[at..at + n]);
        self.cursor.seek_relative(n as i64)?;
        Ok(n)
    }
}

impl Seek for MftReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.cursor.seek(to)
    }
}

/// Whether a file name ends in `.evtx`, in any case.
fn is_evtx_name(name: &str) -> bool {
    name.len() > 5
        && name
            .get(name.len() - 5..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".evtx"))
}

fn read_file(
    volume_index: usize,
    volume: &Volume,
    fs: &FileSystem,
    bitmap: &OnceCell<Option<ClusterBitmap>>,
    entry: MftEntry,
    extensions: Vec<MftEntry>,
    path: String,
) -> FoundFile {
    let record = entry.header.record_number;
    let sequence = entry.header.sequence;
    let allocated = entry.is_allocated();
    let records: Vec<MftEntry> = std::iter::once(entry).chain(extensions).collect();
    let layout = DataLayout::of(&records);

    // The stream and the clusters reported come from the same records.
    let mut clusters_missing = 0;
    let stream = if !layout.has_data {
        Err(NotRead::NoData)
    } else if layout.resident {
        Err(NotRead::ResidentData)
    } else if fs.is_entry_efs_encrypted(record).unwrap_or(false) {
        Err(NotRead::EfsEncrypted)
    } else {
        match fs.open_data_stream_from_records(&records, "") {
            Ok(stream) => {
                clusters_missing = stream.missing_clusters;
                Ok(stream.reader)
            }
            Err(err) => Err(NotRead::CannotOpen {
                error: err.to_string(),
            }),
        }
    };

    let state = if allocated {
        FileState::Allocated
    } else {
        let bitmap = bitmap.get_or_init(|| {
            let stream = fs
                .open_file_default_stream_read_at(BITMAP_RECORD)
                .inspect_err(|err| warn!("volume {volume_index}: $Bitmap can't be read: {err}"))
                .ok()?;
            Some(ClusterBitmap::read(stream, readable_clusters(volume)))
        });
        let (clusters_now_in_use, clusters_not_checked) = match bitmap {
            Some(bitmap) => {
                let (in_use, unchecked) = bitmap.clusters_in_use(&layout.runs);
                (Some(in_use), unchecked)
            }
            None => (None, layout.clusters()),
        };
        FileState::Deleted {
            clusters_now_in_use,
            clusters_not_checked,
        }
    };

    let cluster_size = u64::from(volume.header.cluster_size);
    let volume_clusters = readable_clusters(volume);
    let base = volume.volume_offset();
    let mut clusters_past_volume_end = 0u64;
    let mut extents = Vec::new();
    for run in &layout.runs {
        clusters_past_volume_end = clusters_past_volume_end
            .saturating_add(run.end.saturating_sub(run.start.max(volume_clusters)));
        let end = run.end.min(volume_clusters);
        if run.start < end {
            extents.push(base + run.start * cluster_size..base + end * cluster_size);
        }
    }

    let report = FileReport {
        volume: volume_index,
        record,
        sequence,
        path,
        state,
        size: layout.size,
        storage: layout.storage(),
        fragments: layout.fragments(),
        clusters: layout.clusters(),
        clusters_past_volume_end,
        clusters_missing,
        // Set once the files given to the rebuild are known.
        read: FileRead::NotRead {
            reason: stream.as_ref().err().cloned().unwrap_or(NotRead::ByteLimit),
        },
    };
    FoundFile {
        report,
        stream,
        extents,
    }
}

/// Complete clusters within both the NTFS volume and the available image.
fn readable_clusters(volume: &Volume) -> u64 {
    volume.header.volume_size_bytes().min(volume.image_len())
        / u64::from(volume.header.cluster_size).max(1)
}

/// The stored clusters of `runs`, as LCN ranges.
fn lcn_ranges(runs: &[DataRun]) -> Vec<Range<u64>> {
    runs.iter()
        .filter(|run| run.run_type == RunType::Standard)
        .filter_map(|run| Some(run.lcn_offset..run.lcn_offset.checked_add(run.lcn_length)?))
        .collect()
}

/// What the unnamed `$DATA` attribute of a file says about how it is stored.
#[derive(Debug, Default)]
struct DataLayout {
    has_data: bool,
    resident: bool,
    size: u64,
    compressed: bool,
    sparse: bool,
    /// Runs of stored clusters, as LCN ranges in file order.
    runs: Vec<Range<u64>>,
}

impl DataLayout {
    /// The layout that `records`, a base record and its extension records, give.
    fn of(records: &[MftEntry]) -> Self {
        let mut layout = DataLayout::default();
        let mut extensions = Vec::new();
        for record in records {
            for attr in record
                .iter_attributes_matching(Some(vec![MftAttributeType::DATA]))
                .filter_map(Result::ok)
                .filter(|a| a.header.name.is_empty())
            {
                layout.has_data = true;
                match &attr.header.residential_header {
                    ResidentialHeader::Resident(resident) => {
                        layout.resident = true;
                        layout.size = u64::from(resident.data_size);
                    }
                    ResidentialHeader::NonResident(nr) => {
                        // The sizes are only valid in the extent that starts at VCN 0.
                        if nr.vnc_first == 0 {
                            layout.size = nr.file_size;
                            let flags = &attr.header.data_flags;
                            layout.compressed = flags.contains(AttributeDataFlags::IS_COMPRESSED)
                                || nr.unit_compression_size > 0;
                            layout.sparse = flags.contains(AttributeDataFlags::SPARSE);
                        }
                        if let Some(runs) = attr.data.as_data_runs() {
                            let ranges = lcn_ranges(&runs.data_runs);
                            if nr.vnc_first == 0 {
                                layout.runs.extend(ranges);
                            } else {
                                extensions.push((nr.vnc_first, ranges));
                            }
                        }
                    }
                }
            }
        }
        // Match the stream's file order even if the stream cannot be opened.
        // Holes carry no physical clusters and never appear in these ranges.
        extensions.sort_by_key(|(vcn, _)| *vcn);
        for (_, ranges) in extensions {
            layout.runs.extend(ranges);
        }
        layout
    }

    fn storage(&self) -> Storage {
        if self.compressed {
            Storage::Compressed
        } else if self.sparse {
            Storage::Sparse
        } else {
            Storage::Plain
        }
    }

    fn fragments(&self) -> u64 {
        self.runs
            .chunk_by(|left, right| left.end == right.start)
            .count() as u64
    }

    fn clusters(&self) -> u64 {
        self.runs
            .iter()
            .fold(0u64, |n, r| n.saturating_add(r.end - r.start))
    }
}

/// The largest prefix of `$Bitmap` indexed is 256 MiB, covering 2^31 clusters (8 TiB with 4 KiB
/// clusters). Clusters past it count as not checked.
const MAX_BITMAP_BYTES: u64 = 256 << 20;
/// `$Bitmap` is counted, and read when a larger read fails, in blocks of this many bytes.
const BITMAP_BLOCK: usize = 4096;
const BITMAP_BLOCK_BITS: u64 = BITMAP_BLOCK as u64 * 8;
/// The largest sequential read while counting set bits.
const BITMAP_READ_SIZE: usize = 1 << 20;

#[derive(Default)]
struct BitmapBlock {
    number: Option<usize>,
    bytes: Vec<u8>,
}

/// Running counts for 4 KiB blocks keep even an 8 TiB volume's bitmap index at about 1 MiB.
/// Only the two partial blocks of a run can require another read.
struct ClusterBitmap {
    stream: Arc<dyn ReadAt>,
    clusters: u64,
    /// For each block and one past the last, set and unreadable bits before that block.
    before: Vec<(u64, u64)>,
    /// Nearby fragments and files share up to 16 KiB of mixed blocks.
    cache: [RefCell<BitmapBlock>; 4],
}

impl ClusterBitmap {
    fn read(stream: Arc<dyn ReadAt>, clusters: u64) -> Self {
        let len = stream.len().min(clusters.div_ceil(8)).min(MAX_BITMAP_BYTES) as usize;
        let mut before = Vec::with_capacity(len.div_ceil(BITMAP_BLOCK) + 1);
        let mut buffer = vec![0; len.min(BITMAP_READ_SIZE)];
        let (mut ones, mut unreadable) = (0, 0);
        for start in (0..len).step_by(BITMAP_READ_SIZE) {
            let piece = &mut buffer[..(len - start).min(BITMAP_READ_SIZE)];
            let ok = stream.read_exact_at(start as u64, piece).is_ok();
            for (index, block) in piece.chunks_mut(BITMAP_BLOCK).enumerate() {
                before.push((ones, unreadable));
                let offset = (start + index * BITMAP_BLOCK) as u64;
                if ok || stream.read_exact_at(offset, block).is_ok() {
                    ones += count_ones(block);
                } else {
                    unreadable += block.len() as u64 * 8;
                }
            }
        }
        before.push((ones, unreadable));
        if unreadable > 0 {
            warn!("parts of $Bitmap can't be read: the clusters they cover are not checked");
        }
        Self {
            stream,
            clusters: clusters.min(len as u64 * 8),
            before,
            cache: Default::default(),
        }
    }

    /// Bits read, including padding in the final byte.
    fn bits(&self) -> u64 {
        self.clusters.next_multiple_of(8)
    }

    /// Count a range within one block. A failed reread leaves just that range unchecked.
    fn partial(&self, block: usize, range: Range<u64>) -> Option<u64> {
        let (ones, unreadable) = self.before[block];
        let (next_ones, next_unreadable) = self.before[block + 1];
        if unreadable != next_unreadable {
            return None;
        }
        let base = block as u64 * BITMAP_BLOCK_BITS;
        let bits = (self.bits() - base).min(BITMAP_BLOCK_BITS);
        match next_ones - ones {
            0 => return Some(0),
            n if n == bits => return Some(range.end - range.start),
            _ => {}
        }
        let mut slot = self.cache[block % self.cache.len()].borrow_mut();
        if slot.number != Some(block) {
            // A failed read can still overwrite bytes from the previous block.
            slot.number = None;
            slot.bytes.resize(BITMAP_BLOCK, 0);
            self.stream
                .read_exact_at(base / 8, &mut slot.bytes[..(bits / 8) as usize])
                .ok()?;
            slot.number = Some(block);
        }
        let bytes = &slot.bytes;
        let first = ((range.start - base) / 8) as usize;
        let count = |bit: u64| {
            let whole = ((bit - base) / 8) as usize;
            let mut ones = count_ones(&bytes[first..whole]);
            if !bit.is_multiple_of(8) {
                let mask = (1u8 << (bit % 8)) - 1;
                ones += u64::from((bytes[whole] & mask).count_ones());
            }
            ones
        };
        Some(count(range.end) - count(range.start))
    }

    /// Count full blocks by subtraction and inspect only the first and last partial blocks.
    fn clusters_in_use(&self, runs: &[Range<u64>]) -> (u64, u64) {
        let (mut in_use, mut unchecked) = (0u64, 0u64);
        for run in runs {
            let end = run.end.min(self.clusters);
            let mut start = run.start.min(end);
            unchecked = unchecked.saturating_add((run.end - run.start) - (end - start));
            while start < end {
                let block = (start / BITMAP_BLOCK_BITS) as usize;
                if start.is_multiple_of(BITMAP_BLOCK_BITS) && end - start >= BITMAP_BLOCK_BITS {
                    let next = (end / BITMAP_BLOCK_BITS) as usize;
                    in_use = in_use.saturating_add(self.before[next].0 - self.before[block].0);
                    unchecked =
                        unchecked.saturating_add(self.before[next].1 - self.before[block].1);
                    start = next as u64 * BITMAP_BLOCK_BITS;
                } else {
                    let next = end.min((block as u64 + 1) * BITMAP_BLOCK_BITS);
                    match self.partial(block, start..next) {
                        Some(ones) => in_use = in_use.saturating_add(ones),
                        None => unchecked = unchecked.saturating_add(next - start),
                    }
                    start = next;
                }
            }
        }
        (in_use, unchecked)
    }
}

/// The set bits of `bytes`.
fn count_ones(bytes: &[u8]) -> u64 {
    let (words, rest) = bytes.as_chunks::<8>();
    let ones: u64 = words
        .iter()
        .map(|w| u64::from(u64::from_le_bytes(*w).count_ones()))
        .sum();
    ones + rest.iter().map(|b| u64::from(b.count_ones())).sum::<u64>()
}

#[cfg(test)]
// The runs of a file are a list of ranges, and the tests give lists of one.
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use crate::synth::{
        ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME, CLUSTER_SIZE, MFT_LCN, MFT_RECORD_SIZE,
        MemImage, NonResident, Record, Run, SynthVolume, attribute_list_entry, file_name_value,
        pad_to_cluster, resident_attr, text,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// A record named `name` in the root directory, in use or deleted.
    fn named(name: &str, in_use: bool) -> Record {
        Record {
            flags: u16::from(in_use),
            ..Record::file()
        }
        .attr(resident_attr(
            ATTR_FILE_NAME,
            "",
            0,
            &file_name_value(5, name),
        ))
    }

    fn scan_image(image: Arc<dyn ReadAt>) -> Result<Scan, ntfs::ntfs::Error> {
        let volume = Volume::open(image, 0)?;
        scan(0, &volume, usize::MAX)
    }

    fn read_all(stream: &Result<Arc<dyn ReadAt>, NotRead>) -> Vec<u8> {
        let stream = stream.as_ref().expect("the file is read");
        let mut out = vec![0u8; stream.len() as usize];
        stream.read_exact_at(0, &mut out).unwrap();
        out
    }

    #[test]
    fn mft_records_that_the_mft_size_states_past_its_runs_are_reported_as_not_scanned() {
        let mut volume = SynthVolume::new(256, 32);
        // Record 0 says the MFT holds 64 records; its runs map 32.
        volume.set_record(
            0,
            Record::file().attr(
                NonResident::data(
                    1,
                    64 * MFT_RECORD_SIZE as u64,
                    &[Run::Data {
                        lcn: MFT_LCN as i64,
                        len: 64,
                    }],
                )
                .build(),
            ),
        );
        let scan = scan_image(Arc::new(MemImage(volume.into_image()))).unwrap();
        assert_eq!(scan.records_scanned, 32);
        assert_eq!(scan.records_not_scanned, 32);
    }

    fn split_mft(second_extent_record: u64) -> SynthVolume {
        // `$MFT` in two extents, the second named by its attribute list, as on a volume whose
        // MFT grew in pieces.
        let mut volume = SynthVolume::new(400, 64);
        volume.set_record(
            10,
            named("Near.evtx", true).attr(resident_attr(ATTR_DATA, "", 1, b"x")),
        );
        let mut list = Vec::new();
        list.extend(attribute_list_entry(ATTR_DATA, "", 0, 0, 1));
        list.extend(attribute_list_entry(
            ATTR_DATA,
            "",
            32,
            second_extent_record,
            1,
        ));
        volume.set_record(
            0,
            Record::file()
                .attr(resident_attr(ATTR_ATTRIBUTE_LIST, "", 2, &list))
                .attr(
                    NonResident {
                        allocated_size: 64 * MFT_RECORD_SIZE as u64,
                        ..NonResident::data(
                            1,
                            64 * MFT_RECORD_SIZE as u64,
                            &[Run::Data {
                                lcn: MFT_LCN as i64,
                                len: 32,
                            }],
                        )
                    }
                    .build(),
                ),
        );
        volume.set_record(
            1,
            Record::extension_of(0).attr(
                NonResident {
                    vcn_first: 32,
                    vcn_last: 127,
                    ..NonResident::data(
                        1,
                        0,
                        &[Run::Data {
                            lcn: (MFT_LCN + 32) as i64,
                            len: 96,
                        }],
                    )
                }
                .build(),
            ),
        );
        volume.set_record(
            40,
            named("Far.evtx", true).attr(resident_attr(ATTR_DATA, "", 1, b"x")),
        );
        volume
    }

    #[test]
    fn files_in_mft_records_past_the_first_mft_extent_are_found() {
        let scan = scan_image(Arc::new(MemImage(split_mft(1).into_image()))).unwrap();
        assert_eq!(scan.records_scanned, 64);
        assert_eq!(scan.records_not_scanned, 0);
        let records: Vec<_> = scan.files.iter().map(|file| file.report.record).collect();
        assert_eq!(records, [10, 40]);
    }

    #[test]
    fn a_broken_mft_attribute_list_keeps_files_in_the_first_extent() {
        // The second extent is in record 1, but the attribute list points to empty record 2.
        let scan = scan_image(Arc::new(MemImage(split_mft(2).into_image()))).unwrap();
        assert_first_mft_extent_only(scan);
    }

    fn assert_first_mft_extent_only(scan: Scan) {
        assert_eq!(scan.records_scanned, 16);
        assert_eq!(scan.records_not_scanned, 48);
        assert_eq!(scan.unreadable_records, 0);
        assert_eq!(scan.files.len(), 1);
        assert_eq!(scan.files[0].report.record, 10);
    }

    #[test]
    fn mft_extension_that_becomes_unreadable_after_open_is_not_counted_as_scanned() {
        struct FailingExtension {
            image: MemImage,
            reads: AtomicUsize,
        }
        impl ReadAt for FailingExtension {
            fn len(&self) -> u64 {
                self.image.len()
            }

            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
                // Volume::open reads the extension in record 1. Fail only the next read,
                // when the scanner opens the stream by following the attribute list again.
                let extension = MFT_LCN * CLUSTER_SIZE as u64 + MFT_RECORD_SIZE as u64;
                if offset == extension && self.reads.fetch_add(1, Ordering::Relaxed) == 1 {
                    return Err(io::Error::other("lost extension record"));
                }
                self.image.read_exact_at(offset, buf)
            }
        }

        let image = Arc::new(FailingExtension {
            image: MemImage(split_mft(1).into_image()),
            reads: AtomicUsize::default(),
        });
        let volume = Volume::open(image, 0).unwrap();
        assert_eq!(volume.mft_record_capacity(), 64);
        assert_first_mft_extent_only(scan(0, &volume, usize::MAX).unwrap());
    }

    #[test]
    fn extents_stop_at_the_volume_end() {
        check_extent_end(350 * CLUSTER_SIZE, 255);
    }

    #[test]
    fn extents_stop_at_the_last_complete_cluster_in_a_truncated_image() {
        // The volume starts one cluster into the image and has 200 complete clusters left.
        check_extent_end(201 * CLUSTER_SIZE + CLUSTER_SIZE / 2, 199);
    }

    fn check_extent_end(image_size: usize, last_lcn: i64) {
        let mut volume = SynthVolume::new(256, 32);
        volume.set_record(
            10,
            named("Crossing.evtx", true).attr(
                NonResident::data(
                    1,
                    4 * CLUSTER_SIZE as u64,
                    &[
                        Run::Data {
                            lcn: last_lcn,
                            len: 2,
                        },
                        Run::Data { lcn: 300, len: 2 },
                    ],
                )
                .build(),
            ),
        );
        let mut image = vec![0; CLUSTER_SIZE];
        image.extend(volume.into_image());
        image.resize(image_size, 0);
        let cluster = CLUSTER_SIZE as u64;
        let volume = Volume::open(Arc::new(MemImage(image)), cluster).unwrap();
        let scan = scan(0, &volume, usize::MAX).unwrap();
        let file = &scan.files[0];
        assert_eq!(file.report.clusters_past_volume_end, 3);
        assert!(file.report.has_unmapped_clusters());
        let start = cluster + last_lcn as u64 * cluster;
        assert_eq!(file.extents, [start..start + cluster]);
    }

    #[test]
    fn deleted_file_does_not_take_the_clusters_of_a_reused_extension_record() {
        const BASE: u64 = 20;
        const REUSED: u64 = 21;
        let mut volume = SynthVolume::new(256, 32);
        let free = volume.first_free_lcn();
        let content = text(8 * CLUSTER_SIZE - 100, "deleted-log");
        let stored = pad_to_cluster(content.clone());
        volume.write_clusters(free + 10, &stored[..4 * CLUSTER_SIZE]);
        let other = text(4 * CLUSTER_SIZE, "OTHER FILE");
        volume.write_clusters(free + 60, &other);

        // The deleted log's attribute list still names record 21 for VCNs 4-7, but record 21
        // now belongs to another file, whose `$DATA` has the instance the list names.
        let mut list = Vec::new();
        list.extend(attribute_list_entry(ATTR_DATA, "", 0, BASE, 1));
        list.extend(attribute_list_entry(ATTR_DATA, "", 4, REUSED, 1));
        volume.set_record(
            BASE,
            named("Old.evtx", false)
                .attr(resident_attr(ATTR_ATTRIBUTE_LIST, "", 2, &list))
                .attr(
                    NonResident {
                        vcn_last: 3,
                        allocated_size: stored.len() as u64,
                        ..NonResident::data(
                            1,
                            content.len() as u64,
                            &[Run::Data {
                                lcn: (free + 10) as i64,
                                len: 4,
                            }],
                        )
                    }
                    .build(),
                ),
        );
        volume.set_record(
            REUSED,
            named("other.txt", true).attr(
                NonResident::data(
                    1,
                    other.len() as u64,
                    &[Run::Data {
                        lcn: (free + 60) as i64,
                        len: 4,
                    }],
                )
                .build(),
            ),
        );

        let scan = scan_image(Arc::new(MemImage(volume.into_image()))).unwrap();
        assert_eq!(scan.files.len(), 1);
        let file = &scan.files[0];
        let read = read_all(&file.stream);
        assert_eq!(read.len(), content.len());
        assert_eq!(read[..4 * CLUSTER_SIZE], content[..4 * CLUSTER_SIZE]);
        assert!(
            read[4 * CLUSTER_SIZE..].iter().all(|&b| b == 0),
            "the other file's clusters were read as part of the log"
        );
        assert_eq!(file.report.clusters, 4);
        assert_eq!(file.report.clusters_missing, 4);
        assert_eq!(file.extents.len(), 1);
    }

    /// Fails every read that touches `bad`.
    struct BadSpot {
        inner: MemImage,
        bad: Range<u64>,
        failed_large_reads: AtomicUsize,
    }

    impl ReadAt for BadSpot {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            if offset < self.bad.end && self.bad.start < offset + buf.len() as u64 {
                if buf.len() > MFT_RECORD_SIZE {
                    self.failed_large_reads.fetch_add(1, Ordering::Relaxed);
                }
                return Err(std::io::Error::other("bad sector"));
            }
            self.inner.read_exact_at(offset, buf)
        }
    }

    #[test]
    fn a_bad_mft_record_does_not_count_as_an_unused_slot() {
        let mut disk = SynthVolume::new(256, 32);
        disk.set_record(20, named("lost.evtx", true));
        let mut image = disk.into_image();
        let offset = MFT_LCN as usize * CLUSTER_SIZE + 20 * MFT_RECORD_SIZE;
        image[offset..offset + 4].copy_from_slice(b"BAAD");
        let scan = scan_image(Arc::new(MemImage(image))).unwrap();
        assert_eq!(scan.records_scanned, 32);
        assert_eq!(scan.unreadable_records, 1);
        assert!(scan.files.is_empty());
    }

    #[test]
    fn skipped_file_json_states_its_reason_once() {
        let skipped = FileRead::NotRead {
            reason: NotRead::CannotOpen {
                error: "read error".into(),
            },
        };
        assert_eq!(
            serde_json::to_value(skipped).unwrap(),
            serde_json::json!({"read":"not_read", "reason":"cannot_open", "error":"read error"})
        );
    }

    #[test]
    fn one_unreadable_sector_in_the_mft_makes_one_record_unreadable() {
        let mut volume = SynthVolume::new(256, 32);
        for record in 20..31 {
            volume.set_record(
                record,
                named(&format!("{record}.evtx"), true).attr(resident_attr(ATTR_DATA, "", 1, b"x")),
            );
        }
        // The second sector of record 25.
        let bad = MFT_LCN * CLUSTER_SIZE as u64 + 25 * MFT_RECORD_SIZE as u64 + 512;
        let image = Arc::new(BadSpot {
            inner: MemImage(volume.into_image()),
            bad: bad..bad + 512,
            failed_large_reads: AtomicUsize::default(),
        });
        let scan = scan_image(image.clone()).unwrap();
        assert_eq!(image.failed_large_reads.load(Ordering::Relaxed), 1);
        assert_eq!(scan.unreadable_records, 1);
        let records: Vec<u64> = scan.files.iter().map(|f| f.report.record).collect();
        assert_eq!(records, [20, 21, 22, 23, 24, 26, 27, 28, 29, 30]);
    }

    #[test]
    fn mft_record_size_that_differs_from_the_boot_sector_fails_the_volume() {
        let mut image = SynthVolume::new(256, 32).into_image();
        // Record 0 says records are 4096 bytes; the boot sector says 1024.
        let at = MFT_LCN as usize * CLUSTER_SIZE + 0x1c;
        image[at..at + 4].copy_from_slice(&4096u32.to_le_bytes());
        let err = scan_image(Arc::new(MemImage(image)))
            .err()
            .expect("the scan fails");
        let message = err.to_string();
        assert!(
            message.contains("4096") && message.contains("1024"),
            "{message}"
        );
    }

    #[test]
    fn many_deleted_files_over_a_huge_bitmap_are_checked_fast() {
        const FILES: u64 = 200;
        let mut volume = SynthVolume::new(1024, 256);
        // `$Bitmap` states 2^61 bytes, all sparse.
        volume.set_record(
            BITMAP_RECORD,
            named("$Bitmap", true).attr(
                NonResident {
                    allocated_size: 1 << 61,
                    ..NonResident::data(1, 1 << 61, &[Run::Sparse { len: 1 << 52 }])
                }
                .build(),
            ),
        );
        // Each deleted file says it spans nearly 2^27 clusters: 16 MiB of `$Bitmap`.
        const CLUSTERS: u64 = (1 << 27) - 16;
        for record in 20..20 + FILES {
            volume.set_record(
                record,
                named(&format!("{record}.evtx"), false).attr(
                    NonResident::data(
                        1,
                        1 << 36,
                        &[Run::Data {
                            lcn: 1,
                            len: CLUSTERS,
                        }],
                    )
                    .build(),
                ),
            );
        }
        let started = Instant::now();
        let scan = scan_image(Arc::new(MemImage(volume.into_image()))).unwrap();
        let took = started.elapsed();
        assert_eq!(scan.files.len() as u64, FILES);
        assert!(took < Duration::from_secs(10), "took {took:?}");
        for file in &scan.files {
            let FileState::Deleted {
                clusters_now_in_use,
                clusters_not_checked,
            } = file.report.state
            else {
                panic!("not deleted");
            };
            assert_eq!(clusters_now_in_use, Some(0));
            // The bitmap only needs to cover the clusters in the image: 1023 of them, from
            // cluster 1.
            assert_eq!(clusters_not_checked, CLUSTERS - 1023);
        }
    }

    #[test]
    fn evtx_names_match_in_any_case_only_at_the_end() {
        assert!(is_evtx_name("Security.evtx"));
        assert!(is_evtx_name("Microsoft-Windows-Foo%4Operational.EVTX"));
        assert!(!is_evtx_name(".evtx"));
        assert!(!is_evtx_name("Security.evtx.bak"));
        assert!(!is_evtx_name("Sécurité.evt"));
        assert!(!is_evtx_name("ééé"));
    }

    #[test]
    fn fragments_count_runs_that_do_not_follow_each_other() {
        let layout = DataLayout {
            runs: vec![10..12, 12..15, 20..21, 5..6],
            ..Default::default()
        };
        assert_eq!(layout.fragments(), 3);
        assert_eq!(layout.clusters(), 7);
    }

    #[test]
    fn layout_before_opening_a_stream_uses_file_order_for_extension_records() {
        let mut disk = SynthVolume::new(256, 32);
        for (record, vcn) in [(20, 0), (21, 2), (22, 1)] {
            let entry = if vcn == 0 {
                Record::file()
            } else {
                Record::extension_of(20)
            };
            let data = NonResident {
                vcn_first: vcn,
                vcn_last: vcn,
                ..NonResident::data(
                    1,
                    3 * CLUSTER_SIZE as u64,
                    &[Run::Data {
                        lcn: 100 + vcn as i64,
                        len: 1,
                    }],
                )
            };
            disk.set_record(record, entry.attr(data.build()));
        }
        let volume = Volume::open(Arc::new(MemImage(disk.into_image())), 0).unwrap();
        let records = [20, 21, 22].map(|n| volume.read_mft_entry(n).unwrap());
        let layout = DataLayout::of(&records);
        assert_eq!(layout.clusters(), 3);
        assert_eq!(layout.fragments(), 1);
    }

    #[test]
    fn adjacent_runs_in_reverse_file_order_are_two_fragments() {
        let layout = DataLayout {
            runs: vec![20..22, 10..20],
            ..Default::default()
        };
        assert_eq!(layout.fragments(), 2);
    }

    /// A `$Bitmap` that states `len` bytes, all zero.
    struct Zeros(u64);

    impl ReadAt for Zeros {
        fn len(&self) -> u64 {
            self.0
        }

        fn read_exact_at(&self, _offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            buf.fill(0);
            Ok(())
        }
    }

    #[test]
    fn run_that_ends_near_the_largest_cluster_number_does_not_overflow() {
        let bitmap = ClusterBitmap::read(Arc::new(Zeros(1 << 62)), u64::MAX);
        assert_eq!(bitmap.bits(), MAX_BITMAP_BYTES * 8);
        assert_eq!(bitmap.clusters_in_use(&[u64::MAX - 16..u64::MAX]), (0, 16));
    }

    #[test]
    fn clusters_in_use_counts_set_bits_and_what_is_past_the_bitmap() {
        // Clusters 3, 8 and 9 are in use; the bitmap covers 16 clusters.
        let bitmap = ClusterBitmap::read(Arc::new(MemImage(vec![0b0000_1000, 0b0000_0011])), 1000);
        assert_eq!(bitmap.clusters_in_use(&[0..10, 10..10]), (3, 0));
        assert_eq!(bitmap.clusters_in_use(&[4..8, 14..20]), (0, 4));
        assert_eq!(bitmap.clusters_in_use(&[9..9, 3..4, 8..9]), (2, 0));
        assert_eq!(
            bitmap.clusters_in_use(&[100..u64::MAX, 0..0]),
            (0, u64::MAX - 100)
        );
        // Only the clusters asked for are read.
        let bitmap = ClusterBitmap::read(Arc::new(MemImage(vec![0xff, 0xff])), 12);
        assert_eq!(bitmap.bits(), 16);
        // Padding bits in the last byte do not describe clusters on the volume.
        assert_eq!(bitmap.clusters_in_use(&[0..16]), (12, 4));
        let bitmap = ClusterBitmap::read(Arc::new(MemImage(vec![0xff, 0xff])), 8);
        assert_eq!(bitmap.clusters_in_use(&[0..16]), (8, 8));
    }

    #[test]
    fn bitmap_block_counts_match_individual_bits_across_run_boundaries() {
        let bytes: Vec<_> = (0..3 * BITMAP_BLOCK + 5)
            .map(|i| (i * 13 + 7) as u8)
            .collect();
        let clusters = bytes.len() as u64 * 8 - 3;
        let bitmap = ClusterBitmap::read(Arc::new(MemImage(bytes.clone())), clusters);
        let block = BITMAP_BLOCK_BITS;
        let edges = [
            0,
            1,
            7,
            8,
            block - 1,
            block,
            block + 1,
            2 * block,
            clusters - 1,
            clusters,
            clusters + 12,
        ];
        for &start in &edges {
            for &end in edges.iter().filter(|&&end| end >= start) {
                let ones = (start..end.min(clusters))
                    .filter(|&bit| bytes[(bit / 8) as usize] & (1 << (bit % 8)) != 0)
                    .count() as u64;
                let unchecked = end.saturating_sub(start.max(clusters));
                assert_eq!(
                    bitmap.clusters_in_use(&[start..end]),
                    (ones, unchecked),
                    "{start}..{end}"
                );
            }
        }
    }

    #[test]
    fn fragmented_files_reuse_mixed_bitmap_blocks_across_runs_and_files() {
        struct CountingBitmap(AtomicUsize);

        impl ReadAt for CountingBitmap {
            fn len(&self) -> u64 {
                5 * BITMAP_BLOCK as u64
            }

            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                if offset == 4 * BITMAP_BLOCK as u64 {
                    buf.fill(0);
                    return Err(io::Error::other("failed after overwriting the buffer"));
                }
                buf.fill(0x55);
                Ok(())
            }
        }

        let stream = Arc::new(CountingBitmap(AtomicUsize::default()));
        let bitmap = ClusterBitmap::read(stream.clone(), u64::MAX);
        let block = BITMAP_BLOCK_BITS;
        let runs: Vec<_> = (0..1024)
            .map(|i| {
                let start = (i % 2) * block + 8 * i;
                start..start + 3
            })
            .collect();
        for _ in 0..2 {
            assert_eq!(bitmap.clusters_in_use(&runs), (2048, 0));
        }
        // One sequential read and one reread for each of the two mixed blocks.
        assert_eq!(stream.0.load(Ordering::Relaxed), 3);
        // A failed read into the same cache slot must not taint the earlier block.
        assert_eq!(bitmap.clusters_in_use(&[4 * block..4 * block + 3]), (0, 3));
        assert_eq!(bitmap.clusters_in_use(&[0..3]), (2, 0));
    }

    #[test]
    fn a_failed_bitmap_reread_only_loses_the_partial_blocks() {
        struct BulkOnly;
        impl ReadAt for BulkOnly {
            fn len(&self) -> u64 {
                3 * BITMAP_BLOCK as u64
            }

            fn read_exact_at(&self, _: u64, buf: &mut [u8]) -> io::Result<()> {
                if buf.len() <= BITMAP_BLOCK {
                    return Err(io::Error::other("bad sector"));
                }
                buf.fill(0x55);
                Ok(())
            }
        }
        let bitmap = ClusterBitmap::read(Arc::new(BulkOnly), u64::MAX);
        let block = BITMAP_BLOCK_BITS;
        assert_eq!(
            bitmap.clusters_in_use(&[block - 7..2 * block + 5]),
            (block / 2, 12)
        );
    }

    #[test]
    fn clusters_in_use_counts_across_blocks_and_skips_unreadable_ones() {
        // Three blocks: all set, unreadable, every other bit set.
        let mut bytes = vec![0xffu8; BITMAP_BLOCK];
        bytes.extend(vec![0xffu8; BITMAP_BLOCK]);
        bytes.extend(vec![0x55u8; BITMAP_BLOCK]);
        let block = BITMAP_BLOCK_BITS;
        let image = BadSpot {
            inner: MemImage(bytes),
            bad: BITMAP_BLOCK as u64..BITMAP_BLOCK as u64 + 1,
            failed_large_reads: AtomicUsize::default(),
        };
        let bitmap = ClusterBitmap::read(Arc::new(image), u64::MAX);
        assert_eq!(
            bitmap.clusters_in_use(&[0..3 * block]),
            (block + block / 2, block)
        );
        assert_eq!(
            bitmap.clusters_in_use(&[block - 3..2 * block + 5]),
            (3 + 3, block)
        );
        assert_eq!(
            bitmap.clusters_in_use(&[2 * block + 1..2 * block + 2]),
            (0, 0)
        );
    }
}
