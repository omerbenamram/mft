//! Recovers Windows event logs (EVTX) from a disk image, in one step, from both what its NTFS
//! volumes say and what is left on the disk.
//!
//! [`recover`] takes an image in any format that `disk-image` opens (raw, EWF, AFF, VMDK, VHD,
//! VHDX), and:
//!
//! 1. finds its NTFS volumes: the image itself, or the partitions of its MBR (with extended
//!    partitions) or GPT;
//! 2. reads each `.evtx` file that a volume's MFT names, allocated or deleted, through NTFS:
//!    its data runs are followed, so a fragmented or NTFS-compressed log comes out whole. A
//!    deleted file is read when its MFT record still holds its data runs;
//! 3. carves the whole image for EVTX chunks and for records outside any chunk, with
//!    `evtx::carve`, which also covers slack, unallocated space, non-NTFS areas and the
//!    unpartitioned parts of the disk;
//! 4. writes the records of both, without copies, as one EVTX file for each log (computer and
//!    channel), with `evtx::rebuild`;
//! 5. tells, for each log, how many records were found only through the file system, only by
//!    carving, and by both.
//!
//! The image is read in place: nothing is converted or copied.
//!
//! ## Example
//!
//! ```no_run
//! use evtx_recover::{RecoverOptions, recover_path};
//!
//! let report = recover_path("evidence/disk.E01", "recovered", &RecoverOptions::default())?;
//! for log in &report.logs {
//!     println!(
//!         "{:?}: {} through the file system only, {} carved only, {} both",
//!         log.channel, log.sources.file_system_only, log.sources.carved_only, log.sources.both
//!     );
//! }
//! # Ok::<(), evtx_recover::Error>(())
//! ```
#![forbid(unsafe_code)]
// Makes the Rust examples of README.md doc tests of this crate.
#![cfg_attr(doctest, doc = include_str!("../README.md"))]

mod files;
mod logs;
mod volumes;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use evtx::ParserSettings;
use evtx::rebuild::DirectorySink;
use forensic_image::ReadAt;
use log::{info, warn};
use ntfs::ntfs::Volume;
use serde::Serialize;

pub use files::FileReport;
pub use volumes::{PartitionTableNote, VolumeLocation};

/// The name of the report of a run, written into the output directory.
pub const RECOVER_REPORT: &str = "recover-report.json";
/// The name of `evtx::rebuild`'s report, written into the output directory: for each file
/// written, its records and the record IDs missing from it.
pub const REBUILD_REPORT: &str = "rebuild-report.json";

/// What [`recover`] reads, and how.
#[derive(Debug, Clone)]
pub struct RecoverOptions {
    /// Carve the whole image for chunks and records. On by default.
    pub carve: bool,
    /// When carving, also look for records outside every chunk (`evtx::carve`'s lone records).
    /// On by default.
    pub lone_records: bool,
    /// Also take the old records in the slack of each chunk, past its last record
    /// (`ParserSettings::recover_records`). On by default.
    pub recover_records: bool,
    /// The most `.evtx` files read from all volumes. The rest are counted in
    /// [`Report::files_over_limit`]. 65,536 by default.
    pub max_files: usize,
    /// The most bytes read from all `.evtx` files together, which bounds the work that a
    /// crafted MFT can make. By default 16 times the image's size, plus 4 GiB: NTFS compression
    /// stores a log in a sixteenth of its size at best.
    pub max_file_bytes: Option<u64>,
    /// Replace files of the same name in the output directory. Off by default: then such a
    /// file is an error, before anything is read.
    pub overwrite: bool,
}

impl Default for RecoverOptions {
    fn default() -> Self {
        RecoverOptions {
            carve: true,
            lone_records: true,
            recover_records: true,
            max_files: 65_536,
            max_file_bytes: None,
            overwrite: false,
        }
    }
}

/// Why [`recover`] stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The image could not be opened.
    #[error("failed to open the image {path}")]
    OpenImage {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The output directory could not be created, or holds a file that would be replaced.
    #[error("can't write into the output directory {path}")]
    Output {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Nothing of the image could be read to carve it.
    #[error("failed to carve the image")]
    Carve(#[source] std::io::Error),
    /// The chunks found could not be read as EVTX.
    #[error("failed to read the chunks found")]
    Read(#[from] evtx::err::EvtxError),
    /// The logs could not be rebuilt or written.
    #[error("failed to rebuild the logs")]
    Rebuild(#[from] evtx::rebuild::RebuildError),
}

/// What a run found and wrote. [`recover`] also writes it as JSON, as [`RECOVER_REPORT`].
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The image's size in bytes.
    pub image_size: u64,
    /// Each place where a volume was looked for, and what was found there.
    pub volumes: Vec<VolumeReport>,
    /// What was wrong with the image's partition tables.
    pub partition_table_notes: Vec<PartitionTableNote>,
    /// Each `.evtx` file found through NTFS, read or not.
    pub files: Vec<FileReport>,
    /// `.evtx` files found past [`RecoverOptions::max_files`], which were not read.
    pub files_over_limit: u64,
    /// What carving found. `None` when the image was not carved.
    pub carve: Option<CarveReport>,
    /// Records by where they were found, over all logs.
    pub records: SourceCounts,
    /// Each log (computer and channel) that records were found for.
    pub logs: Vec<LogReport>,
    /// What the rebuild wrote and left out.
    pub rebuild: RebuildSummary,
    /// Chunks found (in files or carved) that could not be read as chunks.
    pub unreadable_chunks: u64,
    /// Records in readable chunks that could not be read or rendered.
    pub unreadable_records: u64,
}

/// A place in the image where a volume was looked for.
#[derive(Debug, Clone, Serialize)]
pub struct VolumeReport {
    /// Where it was found.
    pub location: VolumeLocation,
    /// Its offset in the image, in bytes.
    pub offset: u64,
    /// Its size in bytes, as the partition table gives it. `None` for the whole image.
    pub size: Option<u64>,
    /// What was there, and what reading it gave.
    pub status: VolumeStatus,
}

/// What reading a volume gave.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VolumeStatus {
    /// An NTFS volume whose MFT was read.
    Read {
        /// MFT records looked at.
        mft_records: u64,
        /// MFT records that could not be read.
        unreadable_mft_records: u64,
        /// `.evtx` files found on it.
        evtx_files: u64,
    },
    /// An NTFS boot sector, but the volume could not be opened or its MFT read: only carving
    /// covers it.
    Failed {
        /// Why.
        error: String,
    },
    /// A BitLocker-encrypted volume, which is not decrypted: carving finds nothing in it.
    BitLocker,
    /// Not an NTFS volume: another file system, or nothing. Only carving covers it.
    NotNtfs,
    /// Its first sector could not be read.
    Unreadable,
}

/// What carving the image found.
#[derive(Debug, Clone, Serialize)]
pub struct CarveReport {
    /// Chunks carved, raw and decoded from NTFS-compressed data.
    pub chunks: u64,
    /// Of them, those decoded from NTFS-compressed data.
    pub compressed_chunks: u64,
    /// Records found outside every carved chunk.
    pub lone_records: u64,
    /// Of them, those that come out with a template made up from their values, which names
    /// none of them.
    pub lone_records_with_made_up_templates: u64,
    /// Of them, those left out: too large for a chunk, or not readable again.
    pub lone_records_left_out: u64,
    /// Template manifests of event providers found in the image.
    pub template_manifests: u64,
    /// Bytes of the image that could not be read, and so were not searched.
    pub unreadable_bytes: u64,
}

/// Records, each counted once however many copies were found, by where they were found.
///
/// A record is one record of a log: the same log, record ID, timestamp and rendering. Records
/// in a chunk's slack count as found where their chunk was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SourceCounts {
    /// Records found in all.
    pub found: u64,
    /// Found only in `.evtx` files read through NTFS.
    pub file_system_only: u64,
    /// Found only by carving.
    pub carved_only: u64,
    /// Found both ways.
    pub both: u64,
    /// Of the records found only by carving, those carved only outside the clusters of
    /// allocated `.evtx` files: in unallocated space, deleted files, slack, other files or
    /// areas outside any volume.
    pub carved_only_outside_evtx_files: u64,
}

/// One log: a channel of one computer.
#[derive(Debug, Clone, Serialize)]
pub struct LogReport {
    /// The `Computer` of its records. `None` (with `channel`) for records that do not name
    /// both as text: their log is not known.
    pub computer: Option<String>,
    /// The `Channel` of its records.
    pub channel: Option<String>,
    /// The files written for it, in the output directory: one for each generation of the log
    /// (see `evtx::rebuild`).
    pub files: Vec<String>,
    /// Records written into those files.
    pub records_written: u64,
    /// Records found, by where.
    #[serde(flatten)]
    pub sources: SourceCounts,
}

/// What `evtx::rebuild` wrote and left out (all of it is in [`REBUILD_REPORT`]).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RebuildSummary {
    /// Files written.
    pub files_written: u64,
    /// Records written into them.
    pub records_written: u64,
    /// Copies of a record that were dropped: in files and carved, or found twice.
    pub duplicates: u64,
    /// Records found but not written: unreadable, too large to rewrite, or over its limits.
    pub records_left_out: u64,
    /// Record IDs missing between the first and last of each file, summed.
    pub missing_records: u64,
}

/// Opens the image at `image` and runs [`recover`] on it.
pub fn recover_path(
    image: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    let path = image.as_ref();
    let image = disk_image::Image::open(path).map_err(|source| Error::OpenImage {
        path: path.to_path_buf(),
        source,
    })?;
    recover(Arc::new(image), out_dir.as_ref(), options)
}

/// Recovers the event logs of `image` into `out_dir` (created if it is not there): one EVTX
/// file for each log, [`REBUILD_REPORT`] and [`RECOVER_REPORT`]. Returns the report.
///
/// An image without an NTFS volume is no error: it is carved only. A volume that can't be read
/// is reported, not an error; so is a file that can't be read.
pub fn recover(
    image: Arc<dyn ReadAt>,
    out_dir: &Path,
    options: &RecoverOptions,
) -> Result<Report, Error> {
    let output_error = |source| Error::Output {
        path: out_dir.to_path_buf(),
        source,
    };
    let mut sink = DirectorySink::new(out_dir)
        .map_err(output_error)?
        .overwrite(options.overwrite);
    if !options.overwrite {
        for name in [RECOVER_REPORT, REBUILD_REPORT] {
            let path = out_dir.join(name);
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(output_error(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} is there already", path.display()),
                )));
            }
        }
    }

    // 1. Volumes, and the `.evtx` files of each.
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
        "{} volumes looked at, {} .evtx files found",
        volume_reports.len(),
        found_files.len()
    );

    // 2. The chunks of the files.
    let budget = options
        .max_file_bytes
        .unwrap_or_else(|| image.len().saturating_mul(16).saturating_add(4 << 30));
    let file_slots = logs::file_slots(&mut found_files, budget);

    // 3. The carve.
    let mut carve = if options.carve {
        Some(logs::carve(Arc::clone(&image), options.lone_records).map_err(Error::Carve)?)
    } else {
        None
    };
    let origins = carve
        .as_ref()
        .map(|carve| logs::CarveOrigins::new(carve, &found_files));
    let carve_counts = carve.as_ref().map(|carve| {
        let lone = carve.lone_records();
        (
            carve.chunk_offsets().len() as u64,
            carve.chunks().filter(|c| c.compressed.is_some()).count() as u64,
            lone.len() as u64,
            lone.iter().filter(|r| r.has_made_up_template()).count() as u64,
            lone.iter().filter(|r| !r.is_rendered()).count() as u64,
            carve.template_manifests().len() as u64,
            carve.unreadable_bytes(),
        )
    });

    // 4. Which source found each record, and the rebuild.
    let settings = ParserSettings::new().recover_records(options.recover_records);
    let mut combined = logs::Combined::new(&found_files, file_slots, carve.as_mut())
        .map_err(|err| Error::Read(err.into()))?;
    let (attribution, rebuild_report) = if combined.chunk_count() == 0 {
        (logs::Attribution::default(), None)
    } else {
        let attribution = logs::attribute(
            &mut combined,
            &settings,
            origins.as_ref(),
            found_files.len(),
        )?;
        let report = logs::rebuild(&mut combined, &settings, &mut sink)?;
        (attribution, Some(report))
    };
    drop(combined);

    for (file, records) in found_files.iter_mut().zip(&attribution.file_records) {
        file.report.records = *records;
    }

    let carve = carve_counts.map(
        |(chunks, compressed_chunks, lone, made_up, too_large, manifests, unreadable)| {
            CarveReport {
                chunks,
                compressed_chunks,
                lone_records: lone,
                lone_records_with_made_up_templates: made_up,
                lone_records_left_out: too_large
                    + carve.as_ref().map_or(0, |c| c.lone_records_left_out()),
                template_manifests: manifests,
                unreadable_bytes: unreadable,
            }
        },
    );

    // 5. The reports.
    let (records, logs) = log_reports(&attribution, rebuild_report.as_ref());
    let rebuild = rebuild_report
        .as_ref()
        .map(|r| RebuildSummary {
            files_written: r.logs.len() as u64,
            records_written: r.logs.iter().map(|l| l.records).sum(),
            duplicates: r.duplicates,
            records_left_out: r.records_left_out(),
            missing_records: r.logs.iter().map(|l| l.missing_records()).sum(),
        })
        .unwrap_or_default();
    let report = Report {
        image_size: image.len(),
        volumes: volume_reports,
        partition_table_notes: found.notes,
        files: found_files.into_iter().map(|f| f.report).collect(),
        files_over_limit,
        carve,
        records,
        logs,
        rebuild,
        unreadable_chunks: attribution.unreadable_chunks,
        unreadable_records: attribution.unreadable_records,
    };

    let rebuild_json = match &rebuild_report {
        Some(r) => logs::rebuild_report_json(r),
        None => logs::rebuild_report_json(&Default::default()),
    };
    write_json(&out_dir.join(REBUILD_REPORT), &rebuild_json).map_err(output_error)?;
    let report_json = serde_json::to_value(&report).expect("the report serializes");
    write_json(&out_dir.join(RECOVER_REPORT), &report_json).map_err(output_error)?;
    Ok(report)
}

fn write_json(path: &Path, value: &serde_json::Value) -> std::io::Result<()> {
    let mut text = serde_json::to_string_pretty(value).expect("JSON serializes");
    text.push('\n');
    std::fs::write(path, text)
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

/// The counts over all logs, and for each log.
fn log_reports(
    attribution: &logs::Attribution,
    rebuild: Option<&evtx::rebuild::RebuildReport>,
) -> (SourceCounts, Vec<LogReport>) {
    let mut totals = SourceCounts::default();
    let mut by_log: Vec<SourceCounts> = vec![SourceCounts::default(); attribution.logs.len()];
    for (key, &bits) in &attribution.records {
        for counts in [&mut totals, &mut by_log[key.log as usize]] {
            counts.found += 1;
            let in_file = bits & logs::IN_FILE != 0;
            let carved = bits & (logs::CARVED_IN_FILE | logs::CARVED_OUTSIDE) != 0;
            match (in_file, carved) {
                (true, true) => counts.both += 1,
                (true, false) => counts.file_system_only += 1,
                (false, _) => {
                    counts.carved_only += 1;
                    if bits & logs::CARVED_IN_FILE == 0 {
                        counts.carved_only_outside_evtx_files += 1;
                    }
                }
            }
        }
    }

    // The files that the rebuild wrote for each log.
    let mut written: HashMap<logs::LogKey, (Vec<String>, u64)> = HashMap::new();
    for log in rebuild.map(|r| r.logs.as_slice()).unwrap_or_default() {
        let key = log
            .log
            .as_ref()
            .map(|l| (l.computer.clone(), l.channel.clone()));
        let entry = written.entry(key).or_default();
        entry.0.push(log.file_name.clone());
        entry.1 += log.records;
    }

    let mut out: BTreeMap<(bool, logs::LogKey), LogReport> = BTreeMap::new();
    for (key, sources) in attribution.logs.iter().zip(by_log) {
        let (files, records_written) = written.remove(key).unwrap_or_default();
        out.insert(
            (key.is_none(), key.clone()),
            LogReport {
                computer: key.as_ref().map(|k| k.0.clone()),
                channel: key.as_ref().map(|k| k.1.clone()),
                files,
                records_written,
                sources,
            },
        );
    }
    // A log that the rebuild named but whose records were not told apart here.
    for (key, (files, records_written)) in written {
        out.insert(
            (key.is_none(), key.clone()),
            LogReport {
                computer: key.as_ref().map(|k| k.0.clone()),
                channel: key.as_ref().map(|k| k.1.clone()),
                files,
                records_written,
                sources: SourceCounts::default(),
            },
        );
    }
    (totals, out.into_values().collect())
}
