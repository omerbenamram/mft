//! Finding the `.evtx` files of an NTFS volume through its MFT: allocated ones, and deleted ones
//! whose MFT record still holds their data runs.

use std::io::BufReader;
use std::ops::Range;
use std::sync::Arc;

use forensic_image::{ReadAt, ReadAtCursor};
use log::{debug, warn};
use mft::attribute::data_run::RunType;
use mft::attribute::header::ResidentialHeader;
use mft::attribute::{AttributeDataFlags, MftAttributeType};
use mft::{MftEntry, MftParser};
use ntfs::ntfs::{FileSystem, Volume};
use serde::Serialize;

/// MFT record numbers of the metafiles read here.
const MFT_RECORD: u64 = 0;
const BITMAP_RECORD: u64 = 6;
/// How many bytes of `$Bitmap` are read to check one deleted file's clusters: 16 MiB, which
/// covers 2^27 clusters (512 GiB with 4 KiB clusters). The rest is reported as not checked.
const MAX_BITMAP_BYTES_PER_FILE: u64 = 16 << 20;

/// One `.evtx` file that an MFT names, and what reading it gave.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    /// The volume it is on, by index in [`Report::volumes`](crate::Report::volumes).
    pub volume: usize,
    /// Its MFT record number.
    pub record: u64,
    /// The sequence number of its MFT record.
    pub sequence: u16,
    /// Its path in the volume, as the MFT gives it. A file whose parent directory's record
    /// was reused is under `[Orphaned]`.
    pub path: String,
    /// Whether its MFT record is in use. `false` for a deleted file.
    pub allocated: bool,
    /// Its size in bytes, from its `$DATA` attribute.
    pub size: u64,
    /// Whether NTFS compressed it.
    pub compressed: bool,
    /// Whether it is sparse.
    pub sparse: bool,
    /// How many runs of stored clusters its data runs have: more than 1 for a fragmented file.
    pub fragments: u64,
    /// How many clusters its data runs map to the volume.
    pub clusters: u64,
    /// For a deleted file: how many of its clusters `$Bitmap` now marks in use, which belong to
    /// another file since. `None` for an allocated file, or when `$Bitmap` can't be read.
    pub clusters_now_in_use: Option<u64>,
    /// Whether it starts with the EVTX file header magic (`ElfFile\0`).
    pub header_magic: bool,
    /// How many of its 64 KiB chunk slots start with the chunk magic (`ElfChnk\0`). Only these
    /// are read as chunks.
    pub chunks: u64,
    /// How many records were read from its chunks, slack included when records are recovered.
    pub records: u64,
    /// Why it was not read, if it was not.
    pub skipped: Option<String>,
    /// What else a reader of the report should know about it.
    pub notes: Vec<String>,
}

impl FileReport {
    /// Whether its content parsed as EVTX: some of its chunks gave records.
    pub fn parsed_as_evtx(&self) -> bool {
        self.records > 0
    }
}

/// A `.evtx` file found, with what is needed to read it.
pub(crate) struct FoundFile {
    pub report: FileReport,
    /// Its default `$DATA` stream, as NTFS presents it. `None` when it is not read.
    pub stream: Option<Arc<dyn ReadAt>>,
    /// The bytes of the image its clusters are at.
    pub extents: Vec<Range<u64>>,
}

/// What a scan of one volume's MFT gave.
pub(crate) struct Scan {
    pub files: Vec<FoundFile>,
    pub records_scanned: u64,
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
    let mft_stream = fs.open_file_default_stream_read_at(MFT_RECORD)?;
    // The size that the `$MFT` record states is an on-disk field: read no more records than the
    // image can hold.
    let entry_size = u64::from(volume.header.mft_entry_size);
    let mft_len = mft_stream
        .len()
        .min(volume.mft_record_capacity().saturating_mul(entry_size));
    let mut parser = MftParser::from_read_seek(
        BufReader::with_capacity(256 * 1024, ReadAtCursor::new(mft_stream)),
        Some(mft_len),
    )?;
    let bitmap = match fs.open_file_default_stream_read_at(BITMAP_RECORD) {
        Ok(bitmap) => Some(bitmap),
        Err(err) => {
            warn!("volume {volume_index}: $Bitmap can't be read: {err}");
            None
        }
    };

    let mut scan = Scan {
        files: Vec::new(),
        records_scanned: 0,
        unreadable_records: 0,
        files_over_limit: 0,
    };
    for number in 0..parser.get_entry_count() {
        scan.records_scanned += 1;
        let entry = match parser.get_entry(number) {
            Ok(entry) => entry,
            Err(err) => {
                debug!("volume {volume_index}: MFT record {number} can't be read: {err}");
                scan.unreadable_records += 1;
                continue;
            }
        };
        if &entry.header.signature != b"FILE"
            || entry.header.base_reference.entry != 0
            || entry.is_dir()
        {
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
        let extensions = parser.get_extension_entries(&entry);
        scan.files.push(read_file(
            volume_index,
            volume,
            &fs,
            bitmap.as_deref(),
            &entry,
            &extensions,
            path,
        ));
    }
    Ok(scan)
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
    bitmap: Option<&dyn ReadAt>,
    entry: &MftEntry,
    extensions: &[MftEntry],
    path: String,
) -> FoundFile {
    let record = entry.header.record_number;
    let allocated = entry.is_allocated();
    let layout = DataLayout::of(entry, extensions);
    let mut report = FileReport {
        volume: volume_index,
        record,
        sequence: entry.header.sequence,
        path,
        allocated,
        size: layout.size,
        compressed: layout.compressed,
        sparse: layout.sparse,
        fragments: layout.fragments(),
        clusters: layout.clusters(),
        clusters_now_in_use: None,
        header_magic: false,
        chunks: 0,
        records: 0,
        skipped: None,
        notes: Vec::new(),
    };

    let cluster_size = u64::from(volume.header.cluster_size);
    let volume_clusters = volume.header.volume_size_bytes() / cluster_size.max(1);
    if layout.runs.iter().any(|run| run.end > volume_clusters) {
        report
            .notes
            .push("some of its data runs point past the end of the volume".to_string());
    }
    let extents = layout
        .runs
        .iter()
        .filter_map(|run| {
            let start = run.start.checked_mul(cluster_size)?;
            let end = run.end.checked_mul(cluster_size)?;
            let base = volume.volume_offset();
            Some(base.checked_add(start)?..base.checked_add(end)?)
        })
        .collect();

    if !allocated {
        report.notes.push(
            "deleted: its clusters are free and may hold another file's data since; only what \
             parses as EVTX is kept"
                .to_string(),
        );
        if let Some(bitmap) = bitmap {
            let (in_use, unchecked) = clusters_in_use(bitmap, &layout.runs);
            report.clusters_now_in_use = Some(in_use);
            if unchecked > 0 {
                report.notes.push(format!(
                    "{unchecked} of its clusters were not checked against $Bitmap"
                ));
            }
        }
    }

    let stream = if !layout.has_data {
        report.skipped = Some(if allocated {
            "its MFT record has no $DATA attribute".to_string()
        } else {
            "its MFT record no longer has a $DATA attribute".to_string()
        });
        None
    } else if layout.resident {
        report.skipped =
            Some("its data is resident in its MFT record: too small to hold a chunk".to_string());
        None
    } else if fs.is_entry_efs_encrypted(record).unwrap_or(false) {
        report.skipped = Some("it is EFS-encrypted, which is not decrypted".to_string());
        None
    } else {
        match fs.open_file_default_stream_read_at(record) {
            Ok(stream) => Some(stream),
            Err(err) => {
                report.skipped = Some(format!("its data can't be opened: {err}"));
                None
            }
        }
    };
    FoundFile {
        report,
        stream,
        extents,
    }
}

/// What the unnamed `$DATA` attribute of a file says about how it is stored.
#[derive(Debug, Default)]
struct DataLayout {
    has_data: bool,
    resident: bool,
    size: u64,
    compressed: bool,
    sparse: bool,
    /// Runs of stored clusters, as LCN ranges.
    runs: Vec<Range<u64>>,
}

impl DataLayout {
    fn of(entry: &MftEntry, extensions: &[MftEntry]) -> Self {
        let mut layout = DataLayout::default();
        for record in std::iter::once(entry).chain(extensions) {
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
                        let runs = attr.data.as_data_runs().map(|r| r.data_runs.as_slice());
                        for run in runs.unwrap_or_default() {
                            if run.run_type == RunType::Standard
                                && let Some(end) = run.lcn_offset.checked_add(run.lcn_length)
                            {
                                layout.runs.push(run.lcn_offset..end);
                            }
                        }
                    }
                }
            }
        }
        layout
    }

    fn fragments(&self) -> u64 {
        let mut sorted: Vec<_> = self.runs.iter().collect();
        sorted.sort_by_key(|r| r.start);
        let mut fragments = 0u64;
        let mut end = None;
        for run in sorted {
            if end != Some(run.start) {
                fragments += 1;
            }
            end = Some(run.end);
        }
        fragments
    }

    fn clusters(&self) -> u64 {
        self.runs
            .iter()
            .fold(0u64, |n, r| n.saturating_add(r.end - r.start))
    }
}

/// How many clusters of `runs` `$Bitmap` marks in use, and how many were not checked (past the
/// end of `$Bitmap`, or past what is read for one file).
fn clusters_in_use(bitmap: &dyn ReadAt, runs: &[Range<u64>]) -> (u64, u64) {
    let mut in_use = 0u64;
    let mut unchecked = 0u64;
    let mut budget = MAX_BITMAP_BYTES_PER_FILE;
    let mut bytes = Vec::new();
    for run in runs {
        let first_byte = run.start / 8;
        let end_byte = run.end.div_ceil(8).min(bitmap.len());
        let len = end_byte.saturating_sub(first_byte);
        if len == 0 || len > budget {
            unchecked = unchecked.saturating_add(run.end - run.start);
            continue;
        }
        budget -= len;
        bytes.resize(len as usize, 0);
        if bitmap.read_exact_at(first_byte, &mut bytes).is_err() {
            unchecked = unchecked.saturating_add(run.end - run.start);
            continue;
        }
        let checked_end = run.end.min(end_byte * 8);
        for cluster in run.start..checked_end {
            let byte = bytes[(cluster / 8 - first_byte) as usize];
            if byte & (1 << (cluster % 8)) != 0 {
                in_use += 1;
            }
        }
        unchecked = unchecked.saturating_add(run.end - checked_end);
    }
    (in_use, unchecked)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    struct Mem(Vec<u8>);

    impl ReadAt for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let start = offset as usize;
            let src = self
                .0
                .get(start..start + buf.len())
                .ok_or(std::io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn clusters_in_use_counts_set_bits_and_what_is_past_the_bitmap() {
        // Clusters 3, 8 and 9 are in use; the bitmap covers 16 clusters.
        let bitmap = Mem(vec![0b0000_1000, 0b0000_0011]);
        assert_eq!(clusters_in_use(&bitmap, &[0..10, 10..10]), (3, 0));
        assert_eq!(clusters_in_use(&bitmap, &[4..8, 14..20]), (0, 4));
        assert_eq!(
            clusters_in_use(&bitmap, &[100..u64::MAX, 0..0]),
            (0, u64::MAX - 100)
        );
    }
}
