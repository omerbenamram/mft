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
//! for log in &report.rebuild.logs {
//!     println!("{:?} has {} records found both ways", log.name, log.found_in().both);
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

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use evtx::rebuild::{CarveInput, OutputDir, Rebuild, RebuildErrorKind};
use forensic_image::ReadAt;
use log::{info, warn};
use ntfs::ntfs::Volume;
use serde::Serialize;

pub use evtx::rebuild::{InputKind, InputReport, OnExisting, RebuildReport, RebuiltLog};
pub use files::{CutShort, FileHeader, FileRead, FileReport, FileState, NotRead, Storage};
pub use logs::PlaceCounts;
pub use volumes::{GptFault, PartitionTableNote, PartitionTableProblem, VolumeLocation};

/// The JSON file containing the complete [`Report`], including the rebuild.
pub const RECOVER_REPORT: &str = "recover-report.json";

/// The most `.evtx` files that are read: the rebuild takes 65,536 inputs, and the carve is one.
pub const MAX_FILES: usize = logs::MAX_FILE_INPUTS;

/// What [`recover`] reads, and how it writes.
#[derive(Debug, Clone)]
pub struct RecoverOptions {
    carve: bool,
    recover_records: bool,
    max_files: usize,
    max_file_bytes: Option<u64>,
    on_existing: OnExisting,
}

impl Default for RecoverOptions {
    fn default() -> Self {
        RecoverOptions {
            carve: true,
            recover_records: true,
            max_files: MAX_FILES,
            max_file_bytes: None,
            on_existing: OnExisting::Fail,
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

    /// Search the whole image for chunks, lone records and their templates (on by default).
    /// Disable this to read only files found through NTFS.
    pub fn carve(mut self, enabled: bool) -> Self {
        self.carve = enabled;
        self
    }

    /// Include old records in chunk slack, even when reading only NTFS files (on by default).
    pub fn recover_records(mut self, enabled: bool) -> Self {
        self.recover_records = enabled;
        self
    }

    /// The most `.evtx` files read from all volumes, at most [`MAX_FILES`] (a larger number
    /// counts as that). The rest are counted in [`RecoveryReport::files_over_limit`].
    pub fn max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files.min(MAX_FILES);
        self
    }

    /// The most bytes of `.evtx` input given to the rebuild across all files. Each file may be
    /// read more than once. By default 16 times the image's size, plus 4 GiB: NTFS compression
    /// stores a log in a sixteenth of its size at best. A file past the limit is read in part
    /// or not at all, and its [`FileReport::read`] says so.
    pub fn max_file_bytes(mut self, bytes: u64) -> Self {
        self.max_file_bytes = Some(bytes);
        self
    }

    /// What to do with a file in the output directory that has the name of one written:
    /// [`OnExisting::Fail`] (the default) fails before anything is read if a report is
    /// there, and when the rebuild comes to a log file that is there.
    pub fn on_existing(mut self, existing: OnExisting) -> Self {
        self.on_existing = existing;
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
        /// The completed scan if only the final report write failed.
        report: Option<Box<Report>>,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// Nothing of the image could be read to carve it.
    #[error("failed to carve the image")]
    Carve(#[source] io::Error),
    /// The rebuild stopped. Only completed files appear in the report.
    #[error("the rebuild stopped after writing {} file{}", report.rebuild.files().count(), if report.rebuild.files().count() == 1 { "" } else { "s" })]
    Rebuild {
        /// The underlying failure.
        #[source]
        source: RebuildErrorKind,
        /// What the image scan and rebuild completed.
        report: Box<Report>,
    },
}

impl Error {
    /// The partial report, if the recovery reached the rebuild.
    pub fn report(&self) -> Option<&Report> {
        match self {
            Self::Rebuild { report, .. } => Some(report),
            Self::Output { report, .. } => report.as_deref(),
            _ => None,
        }
    }
}

/// What a run found and wrote, serialized as [`RECOVER_REPORT`] and by `--json`.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Report {
    /// The image scan and status of the whole recovery.
    pub recover: RecoveryReport,
    /// The logs written, their origins and losses in the inputs passed to the rebuild.
    pub rebuild: RebuildReport,
}

/// What the image scan found. [`FileRead::Input`] and [`CarveReport::input`] identify
/// the corresponding entries in [`RebuildReport::inputs`].
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct RecoveryReport {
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
    /// Why this report could not be saved, when returning it on an error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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

impl Report {
    /// The rebuild's report on `file`'s input, or `None` when the file was not read.
    pub fn input_report(&self, file: &FileReport) -> Option<&InputReport> {
        match file.read {
            FileRead::Input { input, .. } => self.rebuild.inputs.get(input),
            FileRead::NotRead { .. } => None,
        }
    }
}

fn output_dir(
    path: &Path,
    image: Option<&Path>,
    options: &RecoverOptions,
) -> Result<OutputDir, Error> {
    let dir = OutputDir::new(path)
        .on_existing(options.on_existing)
        .protect(image);
    dir.check_destination(RECOVER_REPORT)
        .map_err(|source| Error::Output {
            path: dir.path().join(RECOVER_REPORT),
            source,
            report: None,
        })?;
    Ok(dir)
}

/// Opens the image at `image` and runs [`recover`] on it. The image's own file is never
/// replaced, even when it is in `out_dir` under the name of a file written.
pub fn recover_path(
    image: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    let path = image.as_ref();
    let dir = output_dir(out_dir.as_ref(), Some(path), options)?;
    let opened = disk_image::Image::open(path).map_err(|source| Error::OpenImage {
        path: path.to_path_buf(),
        source,
    })?;
    run(Arc::new(opened), &dir, options)
}

/// Recovers the event logs of `image` into `out_dir`, which is created if it is not there:
/// the EVTX files of each log and [`RECOVER_REPORT`].
/// Returns the report.
///
/// An image without an NTFS volume is no error: it is carved only. A volume or a file that
/// can't be read is reported, not an error.
pub fn recover(
    image: Arc<dyn ReadAt>,
    out_dir: &Path,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    run(image, &output_dir(out_dir, None, options)?, options)
}

fn run(image: Arc<dyn ReadAt>, dir: &OutputDir, options: &RecoverOptions) -> Result<Report, Error> {
    // 1. Volumes, and the `.evtx` files of each.
    let started = Instant::now();
    let found = volumes::find(image.as_ref());
    let mut volume_reports = Vec::new();
    let mut found_files = Vec::new();
    let mut files_over_limit = 0;
    for candidate in found.candidates {
        let index = volume_reports.len();
        let status = match candidate.content {
            volumes::Content::Ntfs(volume_size) => {
                // Keep the original image offsets for locating carved records. NTFS may
                // read only as far as the partition, volume and actual image all allow.
                let size = candidate
                    .size
                    .into_iter()
                    .chain(volume_size)
                    .min()
                    .unwrap_or(image.len());
                let bounded = files::FilePrefix {
                    stream: Arc::clone(&image),
                    len: image.len().min(candidate.offset.saturating_add(size)),
                };
                let max_files = options.max_files.saturating_sub(found_files.len());
                match Volume::open(Arc::new(bounded), candidate.offset)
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
    let mut carve = options
        .carve
        .then(|| logs::carve(Arc::clone(&image)))
        .transpose()
        .map_err(Error::Carve)?;
    let scan_incomplete =
        files_over_limit > 0 || volume_scan_incomplete(&volume_reports, &found.notes);
    if carve.is_some() {
        info!("the image was carved in {:.1?}", started.elapsed());
    }

    // 3. The rebuild: the files, then the carve.
    let started = Instant::now();
    let budget = options
        .max_file_bytes
        .unwrap_or_else(|| image.len().saturating_mul(16).saturating_add(4 << 30));
    let (mut rebuild, file_inputs) = logs::add_files(
        Rebuild::new().recover_records(options.recover_records),
        &mut found_files,
        budget,
    );
    if let Some(carve) = carve.as_mut() {
        rebuild = rebuild.carve(CarveInput::new("whole image", carve));
    }
    let (rebuild, failure) = match rebuild.write_logs_to(dir) {
        Ok(report) => (report, None),
        Err(err) => (*err.report, Some(err.kind)),
    };
    info!("the rebuild took {:.1?}", started.elapsed());

    let carve = carve.as_ref().map(|carve| {
        let mapped = !scan_incomplete
            && found_files.iter().all(|f| {
                f.report.state != FileState::Allocated
                    || (!f.report.has_unmapped_clusters()
                        && matches!(f.stream, Ok(_) | Err(NotRead::ResidentData)))
            });
        logs::carve_report(carve, file_inputs, mapped.then_some(found_files.as_slice()))
    });
    let recover = RecoveryReport {
        incomplete: scan_incomplete
            || rebuild.is_incomplete()
            || found_files.iter().any(|f| f.report.is_incomplete()),
        image_size: image.len(),
        volumes: volume_reports,
        partition_table_notes: found.notes,
        files: found_files.into_iter().map(|f| f.report).collect(),
        files_over_limit,
        carve,
        error: None,
    };
    let mut report = Report { recover, rebuild };
    let saved = dir.write_json(RECOVER_REPORT, &report);
    if let Err(err) = &saved {
        report.recover.incomplete = true;
        report.recover.error = Some(format!("could not write {RECOVER_REPORT}: {err}"));
    }
    // Preserve the typed rebuild failure even when its partial report could not be saved.
    if let Some(source) = failure {
        return Err(Error::Rebuild {
            source,
            report: Box::new(report),
        });
    }
    if let Err(source) = saved {
        return Err(Error::Output {
            path: dir.path().join(RECOVER_REPORT),
            source,
            report: Some(Box::new(report)),
        });
    }
    Ok(report)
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
    use crate::synth::MemImage;

    #[test]
    fn a_report_created_during_the_scan_survives_and_the_caller_gets_the_result() {
        struct Race(PathBuf);
        impl ReadAt for Race {
            fn len(&self) -> u64 {
                4096
            }

            fn read_exact_at(&self, _: u64, buf: &mut [u8]) -> io::Result<()> {
                std::fs::write(&self.0, b"other report")?;
                buf.fill(0);
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RECOVER_REPORT);
        let image = Arc::new(Race(path.clone()));
        let err = recover(image, dir.path(), &RecoverOptions::new().carve(false)).unwrap_err();
        let report = err.report().unwrap();
        assert!(report.recover.incomplete);
        assert!(
            report
                .recover
                .error
                .as_ref()
                .unwrap()
                .contains(RECOVER_REPORT)
        );
        assert!(!report.rebuild.is_incomplete());
        assert_eq!(std::fs::read(path).unwrap(), b"other report");
    }

    #[test]
    fn a_report_never_touches_an_unrelated_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let temporary = dir
            .path()
            .join(format!("{RECOVER_REPORT}.{}.partial", std::process::id()));
        std::fs::write(&temporary, b"someone else's").unwrap();
        let image = Arc::new(MemImage(vec![]));
        recover(image, dir.path(), &RecoverOptions::new()).unwrap();
        assert_eq!(std::fs::read(&temporary).unwrap(), b"someone else's");
        assert!(dir.path().join(RECOVER_REPORT).is_file());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn only_a_requested_replacement_changes_an_existing_report() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(RECOVER_REPORT);
        std::fs::write(&target, b"earlier").unwrap();
        let options = RecoverOptions::new();
        let image = || Arc::new(MemImage(vec![]));
        let err = recover(image(), dir.path(), &options).unwrap_err();
        assert!(
            matches!(&err, Error::Output { source, .. } if source.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(err.report().is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"earlier");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let replaced = recover(
            image(),
            dir.path(),
            &options.on_existing(OnExisting::Replace),
        )
        .unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        assert_eq!(written["recover"]["image_size"], 0);
        assert_eq!(written, serde_json::to_value(replaced).unwrap());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
