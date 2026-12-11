//! Recovers Windows event logs (EVTX) from a disk image, in one step, from both what its NTFS
//! volumes say and what is left on the disk.
//!
//! [`recover`] takes an image in any format that `disk-image` opens (raw, EWF, AFF, VMDK, VHD,
//! VHDX), and:
//!
//! 1. finds its NTFS volumes: the image itself, or the partitions of its MBR (with extended
//!    partitions) or GPT;
//! 2. finds each `.evtx` file that a volume's MFT names, allocated or deleted. A deleted file is
//!    read when its MFT record still holds its data runs;
//! 3. carves the whole image for EVTX chunks, records outside any chunk and template manifests,
//!    with `evtx::carve`, which also covers slack, unallocated space, non-NTFS areas and the
//!    unpartitioned parts of the disk;
//! 4. gives each file, read through NTFS as the rebuild asks for it (so a fragmented or
//!    NTFS-compressed log comes out whole), and the carve to `evtx::rebuild` as inputs of their
//!    own. The rebuild writes each record once, into a set of EVTX files for each log (computer
//!    and channel), and reports, for each file written, how many of its records came from each
//!    input.
//!
//! The image is read in place: nothing is converted or copied.
//!
//! ## Example
//!
//! ```no_run
//! use evtx_recover::{RecoverOptions, recover_path};
//!
//! let report = recover_path("evidence/disk.E01", "recovered", &RecoverOptions::new())?;
//! for log in report.logs() {
//!     println!(
//!         "{:?}: {} records, {} from files read through NTFS, {} from the carve",
//!         log.log, log.records, log.from_files, log.from_carve
//!     );
//! }
//! # Ok::<(), evtx_recover::Error>(())
//! ```
#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod files;
mod logs;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../ntfs/tests/common/synth.rs"]
mod synth;
mod volumes;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use forensic_image::ReadAt;
use log::{info, warn};
use ntfs::ntfs::Volume;
use serde::Serialize;

pub use evtx::carve::Scan;
pub use evtx::rebuild::{
    ExistingFiles, InputReport, LogName, REPORT_FILE_NAME as REBUILD_REPORT, RebuildFailure,
    RebuildReport, RebuiltFile,
};
pub use files::{CutShort, FileHeader, FileRead, FileReport, FileState, NotRead, Storage};
pub use logs::PlaceCounts;
pub use volumes::{GptFault, PartitionTableNote, PartitionTableProblem, VolumeLocation};

/// The name of this tool's own report, which [`recover`] writes into the output directory next
/// to the rebuild's ([`REBUILD_REPORT`]).
pub const RECOVER_REPORT: &str = "recover-report.json";

/// The most `.evtx` files that are read: the rebuild takes 65,536 inputs, and the carve is one.
pub const MAX_FILES: usize = logs::MAX_FILE_INPUTS;

/// Whether [`recover`] carves the image, and what for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carving {
    /// The image is not carved: only the `.evtx` files of its NTFS volumes are read.
    Off,
    /// The whole image is carved, for what the [`Scan`] says.
    Scan(Scan),
}

impl Default for Carving {
    /// Carving for chunks, lone records and template manifests.
    fn default() -> Self {
        Carving::Scan(Scan::LoneRecordsAndManifests)
    }
}

/// Whether the rebuild takes the old records in the slack of each chunk, past its last record:
/// records of a chunk that was written again, which the chunk no longer counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SlackRecords {
    /// They are taken, where they still read as records.
    #[default]
    Recover,
    /// They are left out.
    Ignore,
}

/// What [`recover`] reads, and how it writes.
#[derive(Debug, Clone)]
pub struct RecoverOptions {
    carving: Carving,
    slack_records: SlackRecords,
    max_files: usize,
    max_file_bytes: Option<u64>,
    existing_files: ExistingFiles,
}

impl Default for RecoverOptions {
    fn default() -> Self {
        RecoverOptions {
            carving: Carving::default(),
            slack_records: SlackRecords::Recover,
            max_files: MAX_FILES,
            max_file_bytes: None,
            existing_files: ExistingFiles::Refuse,
        }
    }
}

impl RecoverOptions {
    /// The defaults: carve for chunks, lone records and template manifests; take the records
    /// in the slack of each chunk too; read up to [`MAX_FILES`] files and the default byte limit
    /// (see [`max_file_bytes`](Self::max_file_bytes)); refuse to replace files.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to carve the image, and what for.
    pub fn carving(mut self, carving: Carving) -> Self {
        self.carving = carving;
        self
    }

    /// Whether to take the old records in the slack of each chunk, past its last record.
    /// [`SlackRecords::Recover`] by default.
    pub fn slack_records(mut self, slack_records: SlackRecords) -> Self {
        self.slack_records = slack_records;
        self
    }

    /// The most `.evtx` files read from all volumes, at most [`MAX_FILES`] (a larger number
    /// counts as that). The rest are counted in [`Report::files_over_limit`].
    pub fn max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files.min(MAX_FILES);
        self
    }

    /// The most bytes read from all `.evtx` files together, which bounds the work that a
    /// crafted MFT can make. By default 16 times the image's size, plus 4 GiB: NTFS compression
    /// stores a log in a sixteenth of its size at best. A file past the limit is read in part
    /// or not at all, and its [`FileReport::read`] says so.
    pub fn max_file_bytes(mut self, bytes: u64) -> Self {
        self.max_file_bytes = Some(bytes);
        self
    }

    /// What to do with a file in the output directory that has the name of one written:
    /// [`ExistingFiles::Refuse`] (the default) fails before anything is read if a report is
    /// there, and when the rebuild comes to a log file that is there.
    pub fn existing_files(mut self, existing: ExistingFiles) -> Self {
        self.existing_files = existing;
        self
    }
}

/// Why [`recover`] stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The image could not be opened.
    #[error("failed to open the image {path}")]
    OpenImage {
        /// The image's path.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A report could not be written into the output directory, or one is there already and
    /// may not be replaced.
    #[error("can't write {path}")]
    Output {
        /// The report's path.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// Nothing of the image could be read to carve it.
    #[error("failed to carve the image")]
    Carve(#[source] io::Error),
    /// The rebuild stopped. The log files that it had completed are whole, and listed.
    #[error(transparent)]
    Rebuild(#[from] RebuildFailure),
}

/// What a run found and wrote.
///
/// [`recover`] writes it into the output directory as [`RECOVER_REPORT`], all but
/// [`rebuild`](Self::rebuild), which it writes as [`REBUILD_REPORT`]. The rebuild report counts
/// the inputs of the rebuild by number: [`FileRead::Input`] and [`CarveReport::input`] say
/// which input is which.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Report {
    /// A volume, file or record was skipped or could not be read in full, or the rebuild
    /// reported losses. Gaps in record IDs alone do not imply an incomplete recovery.
    pub incomplete: bool,
    /// The image's size in bytes.
    pub image_size: u64,
    /// Each place where a volume was looked for, and what was found there.
    pub volumes: Vec<VolumeReport>,
    /// What was wrong with the image's partition tables.
    pub partition_table_notes: Vec<PartitionTableNote>,
    /// Each `.evtx` file found through NTFS, read or not, in the order of the volumes and of
    /// their MFT records.
    pub files: Vec<FileReport>,
    /// `.evtx` files found past [`RecoverOptions::max_files`], which were not looked at.
    pub files_over_limit: u64,
    /// What carving found. `None` when the image was not carved.
    pub carve: Option<CarveReport>,
    /// What the rebuild wrote and lost, for each input.
    #[serde(skip)]
    pub rebuild: RebuildReport,
}

/// A place in the image where a volume was looked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct VolumeReport {
    /// Where it was found.
    pub location: VolumeLocation,
    /// Its offset in the image, in bytes.
    pub offset: u64,
    /// Its size in bytes, as the partition table gives it. `None` for the whole image.
    pub size: Option<u64>,
    /// What was there, and what reading it gave.
    #[serde(flatten)]
    pub status: VolumeStatus,
}

/// What reading a volume gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VolumeStatus {
    /// An NTFS volume whose MFT was read.
    Read {
        /// MFT records looked at.
        mft_records: u64,
        /// MFT records that the size of `$MFT` states past what its data runs map, or past the
        /// end of the image, which were not looked at. Not 0 only for a damaged or cut-short
        /// volume or image.
        mft_records_not_scanned: u64,
        /// MFT records that could not be read.
        unreadable_mft_records: u64,
        /// `.evtx` files found on it, including those past the limit on files.
        evtx_files: u64,
    },
    /// An NTFS boot sector, but the volume could not be opened or its MFT read: only carving
    /// covers it.
    Failed {
        /// The error and its causes, as text.
        error: String,
    },
    /// A BitLocker-encrypted volume, which is not decrypted: carving finds nothing in it.
    BitLocker,
    /// Not an NTFS volume: another file system, or nothing. Only carving covers it.
    NotNtfs,
    /// Its first sector could not be read.
    Unreadable,
}

/// A missing volume or MFT record can hide an allocated log. A valid backup GPT or a
/// readable image with no partition table does not by itself mean anything was skipped.
fn volume_scan_incomplete(volumes: &[VolumeReport], notes: &[PartitionTableNote]) -> bool {
    volumes.iter().any(|volume| {
        !matches!(
            volume.status,
            VolumeStatus::NotNtfs
                | VolumeStatus::Read {
                    mft_records_not_scanned: 0,
                    unreadable_mft_records: 0,
                    ..
                }
        )
    }) || notes.iter().any(|note| {
        matches!(
            note.problem,
            PartitionTableProblem::FirstSectorUnreadable
                | PartitionTableProblem::ProtectiveMbrWithoutGpt
                | PartitionTableProblem::ExtendedChainLoops
                | PartitionTableProblem::ExtendedBootRecordUnreadable
                | PartitionTableProblem::ExtendedBootRecordUnsigned
                | PartitionTableProblem::TooManyLogicalPartitions
        )
    })
}

/// What carving the image found. What the carve lost (bytes that could not be read, lone
/// records left out) is in the rebuild report's input [`input`](Self::input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct CarveReport {
    /// The carve's number among the rebuild's inputs: the last one.
    pub input: usize,
    /// Chunks carved: found as they are, decoded from NTFS-compressed data, or put together
    /// from pieces.
    pub chunks: u64,
    /// Of them, those decoded from NTFS-compressed data.
    pub compressed_chunks: u64,
    /// Of them, those put together from pieces in more than one place of the image, as a
    /// fragmented file leaves a chunk.
    pub reassembled_chunks: u64,
    /// Where the chunks are, compared with the clusters of the allocated `.evtx` files.
    /// `None` if the allocation map is incomplete.
    pub chunks_by_place: Option<PlaceCounts>,
    /// Records found outside every carved chunk.
    pub lone_records: u64,
    /// Of them, those for which no template was found: they come out with a template made up
    /// from their values, which names none of them.
    pub lone_records_with_synthetic_templates: u64,
    /// Where the lone records are, compared with the clusters of the allocated `.evtx` files.
    /// `None` if the allocation map is incomplete.
    pub lone_records_by_place: Option<PlaceCounts>,
    /// Template manifests of event providers found in the image.
    pub template_manifests: u64,
}

/// One log (a channel of one computer), and where the records written for it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct LogSummary {
    /// The log, or `None` for records that name none.
    pub log: Option<LogName>,
    /// The files written for it, by name: one for each generation and part.
    pub files: Vec<String>,
    /// Records written into those files.
    pub records: u64,
    /// Of them, those written from an `.evtx` file read through NTFS. The rebuild writes a
    /// record from a file whenever a file holds it in a chunk, so these include records that
    /// carving found too.
    pub from_files: u64,
    /// Of them, those written from the carve: found in no file, or found in a file only in a
    /// chunk's slack while the carve found it in a chunk.
    pub from_carve: u64,
}

impl Report {
    /// The rebuild's report on `file`'s input, or `None` when the file was not read.
    pub fn input_report(&self, file: &FileReport) -> Option<&InputReport> {
        match file.read {
            FileRead::Input { input, .. } => self.rebuild.inputs.get(input),
            FileRead::NotRead { .. } => None,
        }
    }

    /// Each log that files were written for, with the unknown log last, and where its records
    /// came from.
    pub fn logs(&self) -> Vec<LogSummary> {
        let carve = self.carve.as_ref().map(|carve| carve.input);
        let mut logs: BTreeMap<(bool, Option<(String, String)>), LogSummary> = BTreeMap::new();
        for file in &self.rebuild.files {
            let key = file
                .log
                .as_ref()
                .map(|log| (log.computer.clone(), log.channel.clone()));
            let summary = logs
                .entry((key.is_none(), key))
                .or_insert_with(|| LogSummary {
                    log: file.log.clone(),
                    files: Vec::new(),
                    records: 0,
                    from_files: 0,
                    from_carve: 0,
                });
            summary.files.push(file.file_name.clone());
            summary.records += file.records;
            for input in &file.inputs {
                if Some(input.input) == carve {
                    summary.from_carve += input.records;
                } else {
                    summary.from_files += input.records;
                }
            }
        }
        logs.into_values().collect()
    }
}

/// Opens the image at `image` and runs [`recover`] on it. The image's own file is never
/// replaced, even when it is in `out_dir` under the name of a file written.
pub fn recover_path(
    image: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    let path = image.as_ref();
    let opened = disk_image::Image::open(path).map_err(|source| Error::OpenImage {
        path: path.to_path_buf(),
        source,
    })?;
    run(Arc::new(opened), out_dir.as_ref(), Some(path), options)
}

/// Recovers the event logs of `image` into `out_dir`, which is created if it is not there:
/// one EVTX file for each generation of each log, [`REBUILD_REPORT`] and [`RECOVER_REPORT`].
/// Returns the report.
///
/// An image without an NTFS volume is no error: it is carved only. A volume or a file that
/// can't be read is reported, not an error.
pub fn recover(
    image: Arc<dyn ReadAt>,
    out_dir: &Path,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    run(image, out_dir, None, options)
}

fn run(
    image: Arc<dyn ReadAt>,
    out_dir: &Path,
    image_path: Option<&Path>,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    let output_error = |name: &str| {
        let path = out_dir.join(name);
        move |source| Error::Output { path, source }
    };
    if options.existing_files == ExistingFiles::Refuse {
        for name in [RECOVER_REPORT, REBUILD_REPORT] {
            let path = out_dir.join(name);
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(output_error(name)(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a file is there already",
                )));
            }
        }
    }
    let mut dir = evtx::rebuild::OutputDir::new(out_dir).existing_files(options.existing_files);
    if let Some(path) = image_path {
        // The rebuild never replaces the image; nor may this tool's report.
        if is_same_file(path, &out_dir.join(RECOVER_REPORT)) {
            return Err(output_error(RECOVER_REPORT)(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "it is the image",
            )));
        }
        dir = dir.protect(path);
    }

    // 1. Volumes, and the `.evtx` files of each.
    let started = Instant::now();
    let found = volumes::find(image.as_ref());
    let mut volume_reports = Vec::new();
    let mut found_files = Vec::new();
    let mut files_over_limit = 0;
    for candidate in found.candidates {
        let index = volume_reports.len();
        let status = match candidate.content {
            volumes::Content::Ntfs => {
                let max_files = options.max_files.saturating_sub(found_files.len());
                match Volume::open(Arc::clone(&image), candidate.offset)
                    .and_then(|volume| files::scan(index, &volume, max_files))
                {
                    Ok(scan) => {
                        files_over_limit += scan.files_over_limit;
                        let evtx_files = scan.files.len() as u64 + scan.files_over_limit;
                        found_files.extend(scan.files);
                        VolumeStatus::Read {
                            mft_records: scan.records_scanned,
                            mft_records_not_scanned: scan.records_not_scanned,
                            unreadable_mft_records: scan.unreadable_records,
                            evtx_files,
                        }
                    }
                    Err(err) => {
                        warn!("the volume at {} can't be read: {err}", candidate.offset);
                        VolumeStatus::Failed {
                            error: error_chain(&err),
                        }
                    }
                }
            }
            volumes::Content::BitLocker => VolumeStatus::BitLocker,
            volumes::Content::Other => VolumeStatus::NotNtfs,
            volumes::Content::Unreadable => VolumeStatus::Unreadable,
        };
        volume_reports.push(VolumeReport {
            location: candidate.location,
            offset: candidate.offset,
            size: candidate.size,
            status,
        });
    }
    info!(
        "{} volumes looked at, {} .evtx files found, in {:.1?}",
        volume_reports.len(),
        found_files.len(),
        started.elapsed()
    );

    // 2. The carve.
    let started = Instant::now();
    let mut carve = match options.carving {
        Carving::Off => None,
        Carving::Scan(scan) => Some(logs::carve(Arc::clone(&image), scan).map_err(Error::Carve)?),
    };
    let scan_incomplete =
        files_over_limit > 0 || volume_scan_incomplete(&volume_reports, &found.notes);
    let carve_counts = carve.as_ref().map(|carve| {
        let mapped = !scan_incomplete
            && found_files.iter().all(|f| {
                f.report.state != FileState::Allocated
                    || (!f.report.has_unmapped_clusters()
                        && matches!(f.stream, Ok(_) | Err(NotRead::ResidentData)))
            });
        logs::carve_counts(carve, mapped.then_some(found_files.as_slice()))
    });
    if carve.is_some() {
        info!("the image was carved in {:.1?}", started.elapsed());
    }

    // 3. The rebuild: the files, then the carve.
    let started = Instant::now();
    let budget = options
        .max_file_bytes
        .unwrap_or_else(|| image.len().saturating_mul(16).saturating_add(4 << 30));
    let mut rebuild = logs::add_files(evtx::rebuild::Rebuild::new(), &mut found_files, budget);
    let file_inputs = found_files
        .iter()
        .filter(|f| matches!(f.report.read, FileRead::Input { .. }))
        .count();
    if let Some(carve) = carve.as_mut() {
        rebuild = rebuild.carve(carve);
    }
    let rebuild_options = evtx::rebuild::RebuildOptions::new()
        .recover_records(options.slack_records == SlackRecords::Recover);
    let rebuild_report = rebuild.options(rebuild_options).write_to(&dir)?;
    info!("the logs were rebuilt in {:.1?}", started.elapsed());

    let report = Report {
        incomplete: scan_incomplete
            || rebuild_report.is_incomplete()
            || found_files.iter().any(|f| f.report.is_incomplete()),
        image_size: image.len(),
        volumes: volume_reports,
        partition_table_notes: found.notes,
        files: found_files.into_iter().map(|f| f.report).collect(),
        files_over_limit,
        carve: carve_counts.map(|c| CarveReport {
            input: file_inputs,
            chunks: c.chunks,
            compressed_chunks: c.compressed_chunks,
            reassembled_chunks: c.reassembled_chunks,
            chunks_by_place: c.chunks_by_place,
            lone_records: c.lone_records,
            lone_records_with_synthetic_templates: c.lone_records_with_synthetic_templates,
            lone_records_by_place: c.lone_records_by_place,
            template_manifests: c.template_manifests,
        }),
        rebuild: rebuild_report,
    };

    dir.write_report(&report.rebuild)
        .map_err(output_error(REBUILD_REPORT))?;
    write_report(out_dir, options.existing_files, &report).map_err(output_error(RECOVER_REPORT))?;
    Ok(report)
}

/// Writes `report` as [`RECOVER_REPORT`] into `dir`: under a temporary name first, then under
/// its own, which replaces a file of that name only with [`ExistingFiles::Replace`].
fn write_report(dir: &Path, existing: ExistingFiles, report: &Report) -> io::Result<()> {
    let target = dir.join(RECOVER_REPORT);
    let temporary = dir.join(format!("{RECOVER_REPORT}.{}.partial", std::process::id()));
    // A file of that name that is there already is not this run's: leave it.
    let mut file = std::fs::File::create_new(&temporary)?;
    let written = (|| {
        serde_json::to_writer_pretty(&mut file, report)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        match existing {
            ExistingFiles::Refuse => keep_new(&temporary, &target),
            _ => std::fs::rename(&temporary, &target),
        }
    })();
    // Gone already after a rename.
    let _ = std::fs::remove_file(&temporary);
    written
}

/// Gives `temporary` the name `target` only if no file has it: in one step with a hard link,
/// which fails when `target` exists, or, on a file system without hard links, by copying it
/// into a file of that name made with `create_new`, which fails the same way. A copy that fails
/// halfway is removed: that file is this run's.
fn keep_new(temporary: &Path, target: &Path) -> io::Result<()> {
    match std::fs::hard_link(temporary, target) {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => {
            let mut new = std::fs::File::create_new(target)?;
            let copied = io::copy(&mut std::fs::File::open(temporary)?, &mut new)
                .and_then(|_| new.sync_all());
            if copied.is_err() {
                let _ = std::fs::remove_file(target);
            }
            copied
        }
        linked => linked,
    }
}

/// Whether `a` and `b` name the same file that exists.
fn is_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// `err` and its sources, joined by `: `.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(err) = source {
        out.push_str(": ");
        out.push_str(&err.to_string());
        source = err.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_report() -> Report {
        Report {
            incomplete: false,
            image_size: 0,
            volumes: Vec::new(),
            partition_table_notes: Vec::new(),
            files: Vec::new(),
            files_over_limit: 0,
            carve: None,
            rebuild: RebuildReport::default(),
        }
    }

    #[test]
    fn write_report_leaves_a_temporary_file_that_it_did_not_create() {
        let dir = tempfile::tempdir().unwrap();
        let temporary = dir
            .path()
            .join(format!("{RECOVER_REPORT}.{}.partial", std::process::id()));
        std::fs::write(&temporary, b"someone else's").unwrap();

        let result = write_report(dir.path(), ExistingFiles::Refuse, &empty_report());

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&temporary).unwrap(), b"someone else's");
        assert!(!dir.path().join(RECOVER_REPORT).exists());
    }

    fn temporary_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".partial"))
            .collect()
    }

    #[test]
    fn write_report_refuses_to_replace_a_report_and_removes_its_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(RECOVER_REPORT);
        std::fs::write(&target, b"earlier").unwrap();

        let result = write_report(dir.path(), ExistingFiles::Refuse, &empty_report());

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).unwrap(), b"earlier");
        assert!(temporary_files(dir.path()).is_empty());
    }

    #[test]
    fn write_report_writes_a_new_report_or_replaces_one_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(RECOVER_REPORT);

        write_report(dir.path(), ExistingFiles::Refuse, &empty_report()).unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        assert_eq!(written["image_size"], 0);
        assert!(temporary_files(dir.path()).is_empty());

        std::fs::write(&target, b"earlier").unwrap();
        write_report(dir.path(), ExistingFiles::Replace, &empty_report()).unwrap();
        assert_ne!(std::fs::read(&target).unwrap(), b"earlier");
        assert!(temporary_files(dir.path()).is_empty());
    }
}
