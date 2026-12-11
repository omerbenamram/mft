//! `evtx-recover`: recovers the Windows event logs of a disk image into a directory.
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Parser;
use evtx_recover::{
    REBUILD_REPORT, RECOVER_REPORT, RecoverOptions, Report, VolumeLocation, VolumeStatus,
};
use simplelog::{ColorChoice, ConfigBuilder, LevelFilter, TermLogger, TerminalMode};

/// Recovers Windows event logs (EVTX) from a disk image: the .evtx files of its NTFS volumes,
/// allocated and deleted, read through the file system, and the chunks and records carved from
/// the whole image. Writes one rebuilt .evtx file for each log, without duplicate records, and
/// a report of where each record was found.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// The disk image: raw, E01 (EWF), AFF, VMDK, VHD or VHDX. A split image is opened by its
    /// first file.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,

    /// The directory to write the logs and reports into. Created if it is not there.
    #[arg(short, long, value_name = "DIR")]
    output: PathBuf,

    /// Print the report as JSON instead of a summary.
    #[arg(long)]
    json: bool,

    /// Don't carve the image: read only the .evtx files of its NTFS volumes.
    #[arg(long)]
    no_carve: bool,

    /// When carving, don't look for records outside the chunks carved.
    #[arg(long)]
    no_lone_records: bool,

    /// Don't take the old records in the slack of each chunk.
    #[arg(long)]
    no_recover_records: bool,

    /// The most .evtx files to read from all volumes.
    #[arg(long, value_name = "N", default_value_t = RecoverOptions::default().max_files)]
    max_files: usize,

    /// Replace files of the same name in the output directory.
    #[arg(long)]
    overwrite: bool,

    /// Log more: -v for progress, -vv for each file and chunk problem.
    #[arg(short, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        _ => LevelFilter::Debug,
    };
    // Logging is diagnostics only; a terminal that can't take it changes nothing else.
    let _ = TermLogger::init(
        level,
        ConfigBuilder::new()
            .add_filter_ignore_str("evtx::")
            .add_filter_ignore_str("mft::")
            .build(),
        TerminalMode::Stderr,
        ColorChoice::Auto,
    );
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("evtx-recover: error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> anyhow::Result<()> {
    let options = RecoverOptions {
        carve: !cli.no_carve,
        lone_records: !cli.no_lone_records,
        recover_records: !cli.no_recover_records,
        max_files: cli.max_files,
        overwrite: cli.overwrite,
        ..RecoverOptions::default()
    };
    let report = evtx_recover::recover_path(&cli.image, &cli.output, &options)
        .with_context(|| format!("failed to recover the logs of {}", cli.image.display()))?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", summary(cli, &report));
    }
    Ok(())
}

/// The report, short, for a person.
fn summary(cli: &Cli, report: &Report) -> String {
    let mut out = String::new();
    let w = &mut out;
    let _ = writeln!(
        w,
        "Image: {} ({} bytes)",
        cli.image.display(),
        report.image_size
    );

    let read = report
        .volumes
        .iter()
        .filter(|v| matches!(v.status, VolumeStatus::Read { .. }))
        .count();
    let _ = writeln!(
        w,
        "Volumes: {} NTFS volumes read, of {} places looked at",
        read,
        report.volumes.len()
    );
    if report.volumes.is_empty() {
        let _ = writeln!(w, "  no NTFS volume found: the image is carved only");
    }
    for volume in &report.volumes {
        let place = match &volume.location {
            VolumeLocation::WholeImage => "the whole image".to_string(),
            VolumeLocation::MbrPartition { index, .. } => format!("MBR partition {index}"),
            VolumeLocation::LogicalPartition { number, .. } => {
                format!("logical partition {number}")
            }
            VolumeLocation::GptPartition { index, name } => {
                format!("GPT partition {index} ({name})")
            }
        };
        let status = match &volume.status {
            VolumeStatus::Read { evtx_files, .. } => format!("NTFS, {evtx_files} .evtx files"),
            VolumeStatus::Failed { error } => format!("NTFS, not read: {error}"),
            VolumeStatus::BitLocker => "BitLocker, not decrypted".to_string(),
            VolumeStatus::NotNtfs => "not NTFS".to_string(),
            VolumeStatus::Unreadable => "its first sector can't be read".to_string(),
        };
        let _ = writeln!(w, "  {place} at offset {}: {status}", volume.offset);
    }
    for note in &report.partition_table_notes {
        let _ = writeln!(w, "  at offset {}: {}", note.offset, note.message);
    }

    let allocated = report.files.iter().filter(|f| f.allocated).count();
    let deleted = report.files.len() - allocated;
    let parsed = report.files.iter().filter(|f| f.parsed_as_evtx()).count();
    let skipped = report.files.iter().filter(|f| f.skipped.is_some()).count();
    let _ = writeln!(
        w,
        "Files: {} .evtx files ({allocated} allocated, {deleted} deleted); {parsed} gave \
         records, {skipped} not read",
        report.files.len()
    );
    if report.files_over_limit > 0 {
        let _ = writeln!(
            w,
            "  {} more .evtx files were not read: --max-files was reached",
            report.files_over_limit
        );
    }
    for file in report.files.iter().filter(|f| f.skipped.is_some()) {
        let _ = writeln!(
            w,
            "  not read: {} (record {}): {}",
            file.path,
            file.record,
            file.skipped.as_deref().unwrap_or_default()
        );
    }

    match &report.carve {
        Some(carve) => {
            let _ = writeln!(
                w,
                "Carving: {} chunks ({} decoded from NTFS-compressed data), {} records outside \
                 them ({} with a made-up template, {} left out), {} template manifests",
                carve.chunks,
                carve.compressed_chunks,
                carve.lone_records,
                carve.lone_records_with_made_up_templates,
                carve.lone_records_left_out,
                carve.template_manifests
            );
            if carve.unreadable_bytes > 0 {
                let _ = writeln!(
                    w,
                    "  {} bytes of the image can't be read and were not searched",
                    carve.unreadable_bytes
                );
            }
        }
        None => {
            let _ = writeln!(w, "Carving: not done (--no-carve)");
        }
    }

    let r = &report.records;
    let _ = writeln!(
        w,
        "Records: {} found: {} through the file system only, {} carved only ({} of them only \
         outside allocated .evtx files), {} both",
        r.found, r.file_system_only, r.carved_only, r.carved_only_outside_evtx_files, r.both
    );
    if report.unreadable_chunks + report.unreadable_records > 0 {
        let _ = writeln!(
            w,
            "  {} chunks and {} records could not be read",
            report.unreadable_chunks, report.unreadable_records
        );
    }
    let b = &report.rebuild;
    let _ = writeln!(
        w,
        "Written: {} files with {} records into {} ({} copies dropped, {} records left out, \
         {} record IDs missing between those found)",
        b.files_written,
        b.records_written,
        cli.output.display(),
        b.duplicates,
        b.records_left_out,
        b.missing_records
    );
    for log in &report.logs {
        let name = match (&log.channel, &log.computer) {
            (Some(channel), Some(computer)) => format!("{channel} on {computer}"),
            _ => "records of no known log".to_string(),
        };
        let s = &log.sources;
        let _ = writeln!(
            w,
            "  {name}: {} written in {} files; found {}: {} file system only, {} carved only, \
             {} both",
            log.records_written,
            log.files.len(),
            s.found,
            s.file_system_only,
            s.carved_only,
            s.both
        );
    }
    let _ = writeln!(
        w,
        "Reports: {}, {}",
        cli.output.join(RECOVER_REPORT).display(),
        cli.output.join(REBUILD_REPORT).display()
    );
    out
}
