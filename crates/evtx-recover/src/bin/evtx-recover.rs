//! `evtx-recover`: recovers the Windows event logs of a disk image into a directory.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context as _;
use clap::{Parser, ValueEnum};
use evtx_recover::{
    Carving, ExistingFiles, FileRead, FileState, MAX_FILES, REBUILD_REPORT, RECOVER_REPORT,
    RecoverOptions, Report, Scan, SlackRecords, VolumeLocation, VolumeStatus,
};
use simplelog::{ColorChoice, ConfigBuilder, LevelFilter, TermLogger, TerminalMode};

/// Recovers Windows event logs (EVTX) from a disk image: the .evtx files of its NTFS volumes,
/// allocated and deleted, read through the file system, and the chunks and records carved from
/// the whole image. Writes the logs as rebuilt .evtx files, each record once, and reports where
/// the records came from.
///
/// Exits with status 3 after writing partial results if inputs were skipped or data was lost.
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

    /// Print both reports as one JSON object, `{"recover": ..., "rebuild": ...}`, instead of a
    /// summary.
    #[arg(long)]
    json: bool,

    /// What to carve the whole image for.
    #[arg(long, value_enum, value_name = "WHAT", default_value_t = CarveArg::LoneRecordsAndManifests)]
    carve: CarveArg,

    /// Leave out the old records in the slack of each chunk.
    #[arg(long)]
    no_slack_records: bool,

    /// The most .evtx files to read from all volumes.
    #[arg(long, value_name = "N", default_value_t = MAX_FILES)]
    max_files: usize,

    /// Replace files of the same name. Other logs stay in the output directory.
    #[arg(long)]
    overwrite: bool,

    /// Log more: -v for each step and its time, -vv for each file and chunk problem.
    #[arg(short, action = clap::ArgAction::Count)]
    verbose: u8,
}

/// What `--carve` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CarveArg {
    /// Don't carve: read only the .evtx files of the NTFS volumes.
    Off,
    /// Chunks only. Skipping lone records can prevent reassembly of fragmented chunks.
    Chunks,
    /// Chunks, and records outside them.
    LoneRecords,
    /// Chunks, records outside them, and template manifests to find those records' templates.
    LoneRecordsAndManifests,
}

impl From<CarveArg> for Carving {
    fn from(arg: CarveArg) -> Self {
        match arg {
            CarveArg::Off => Carving::Off,
            CarveArg::Chunks => Carving::Scan(Scan::ChunksOnly),
            CarveArg::LoneRecords => Carving::Scan(Scan::LoneRecords),
            CarveArg::LoneRecordsAndManifests => Carving::Scan(Scan::LoneRecordsAndManifests),
        }
    }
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
        Ok(status) => status,
        Err(err) => {
            eprintln!("evtx-recover: error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> anyhow::Result<ExitCode> {
    let options = RecoverOptions::new()
        .carving(cli.carve.into())
        .slack_records(if cli.no_slack_records {
            SlackRecords::Ignore
        } else {
            SlackRecords::Recover
        })
        .max_files(cli.max_files)
        .existing_files(if cli.overwrite {
            ExistingFiles::Replace
        } else {
            ExistingFiles::Refuse
        });
    let report = evtx_recover::recover_path(&cli.image, &cli.output, &options)
        .with_context(|| format!("failed to recover the logs of {}", cli.image.display()))?;
    if cli.json {
        let json = serde_json::json!({ "recover": &report, "rebuild": &report.rebuild });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        print!("{}", summary(cli, &report));
    }
    match other_logs(&cli.output, &report) {
        Ok(0) => {}
        Ok(count) => eprintln!(
            "warning: {} contains {count} other .evtx {} left untouched by this run",
            cli.output.display(),
            if count == 1 { "file" } else { "files" },
        ),
        Err(err) => eprintln!("warning: could not check for other .evtx files: {err}"),
    }
    if report.incomplete {
        eprintln!(
            "evtx-recover: incomplete recovery. See {RECOVER_REPORT} and {REBUILD_REPORT} for details."
        );
        return Ok(ExitCode::from(3));
    }
    Ok(ExitCode::SUCCESS)
}

/// Count logs left over from another run without changing the output directory.
fn other_logs(dir: &Path, report: &Report) -> io::Result<usize> {
    let written: HashSet<_> = report
        .rebuild
        .files
        .iter()
        .map(|file| OsStr::new(&file.file_name))
        .collect();
    let mut count = 0;
    for entry in dir.read_dir()? {
        let entry = entry?;
        let name = entry.file_name();
        if Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
            && !written.contains(name.as_os_str())
            && !entry.file_type()?.is_dir()
        {
            count += 1;
        }
    }
    Ok(count)
}

/// `text`, from the image, with the characters that a terminal would act on written out as
/// escapes: control characters (a crafted name can hold an escape sequence) and the Unicode
/// characters that change the direction of the text after them.
fn shown(text: &str) -> Cow<'_, str> {
    fn acts_on_terminal(c: char) -> bool {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }
    if !text.chars().any(acts_on_terminal) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if acts_on_terminal(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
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
    for volume in &report.volumes {
        let place = match &volume.location {
            VolumeLocation::WholeImage => "the whole image".to_string(),
            VolumeLocation::MbrPartition { index, .. } => format!("MBR partition {index}"),
            VolumeLocation::LogicalPartition { number, .. } => {
                format!("logical partition {number}")
            }
            VolumeLocation::GptPartition { index, name } => {
                format!("GPT partition {index} ({})", shown(name))
            }
        };
        let status = match &volume.status {
            VolumeStatus::Read {
                evtx_files,
                mft_records_not_scanned: 0,
                unreadable_mft_records: 0,
                ..
            } => format!("NTFS, {evtx_files} .evtx files"),
            VolumeStatus::Read {
                evtx_files,
                mft_records_not_scanned,
                unreadable_mft_records,
                ..
            } => format!(
                "NTFS, {evtx_files} .evtx files. MFT records: {unreadable_mft_records} unreadable, \
                 {mft_records_not_scanned} beyond the mapped range"
            ),
            VolumeStatus::Failed { error } => format!("NTFS, not read: {}", shown(error)),
            VolumeStatus::BitLocker => "BitLocker, not decrypted".to_string(),
            VolumeStatus::NotNtfs => "not NTFS".to_string(),
            VolumeStatus::Unreadable => "its first sector can't be read".to_string(),
        };
        let _ = writeln!(w, "  {place} at offset {}: {status}", volume.offset);
    }
    for note in &report.partition_table_notes {
        let _ = writeln!(
            w,
            "  at offset {}: {}",
            note.offset,
            shown(&note.problem.to_string())
        );
    }

    let allocated = report
        .files
        .iter()
        .filter(|f| f.state == FileState::Allocated)
        .count();
    let deleted = report.files.len() - allocated;
    let given = report
        .files
        .iter()
        .filter(|f| matches!(f.read, FileRead::Input { .. }))
        .count();
    let file_inputs = report.files.iter().filter_map(|f| report.input_report(f));
    let (records, unreadable_chunks, unreadable_records) =
        file_inputs.fold((0, 0, 0), |(r, c, u), input| {
            (
                r + input.records,
                c + input.unreadable_chunks,
                u + input.unreadable_records,
            )
        });
    let _ = writeln!(
        w,
        "Files: {} .evtx files ({allocated} allocated, {deleted} deleted); {given} read, \
         {} not read; {records} records read from them, {unreadable_chunks} chunks and \
         {unreadable_records} records could not be read",
        report.files.len(),
        report.files.len() - given,
    );
    if report.files_over_limit > 0 {
        let _ = writeln!(
            w,
            "  {} more .evtx files were not looked at: --max-files was reached",
            report.files_over_limit
        );
    }
    for file in &report.files {
        if let FileRead::NotRead { reason } = &file.read {
            let _ = writeln!(
                w,
                "  not read: {} (MFT record {}): {}",
                shown(&file.path),
                file.record,
                shown(&reason.to_string())
            );
        }
    }

    match &report.carve {
        Some(carve) => {
            let _ = writeln!(
                w,
                "Carving: {} chunks ({} decoded from NTFS-compressed data, {} put together from \
                 pieces), {} records outside them ({} with a synthetic template), {} template \
                 manifests",
                carve.chunks,
                carve.compressed_chunks,
                carve.reassembled_chunks,
                carve.lone_records,
                carve.lone_records_with_synthetic_templates,
                carve.template_manifests
            );
            if let (Some(chunks), Some(records)) =
                (carve.chunks_by_place, carve.lone_records_by_place)
            {
                let _ = writeln!(
                    w,
                    "  outside the clusters of allocated .evtx files: {} chunks ({} more partly), \
                     {} records outside chunks ({} more partly)",
                    chunks.outside_allocated_evtx_files,
                    chunks.partly_inside,
                    records.outside_allocated_evtx_files,
                    records.partly_inside,
                );
            } else {
                let _ = writeln!(
                    w,
                    "  Locations relative to allocated .evtx files are unknown because the allocation map is incomplete."
                );
            }
            if let Some(input) = report.rebuild.inputs.get(carve.input) {
                let losses = input.carve.unwrap_or_default();
                let _ = writeln!(
                    w,
                    "  {} records read from the carve; {} chunks and {} records could not be \
                     read, {} records outside chunks were left out, {} bytes of the image could \
                     not be read",
                    input.records,
                    input.unreadable_chunks,
                    input.unreadable_records,
                    losses.lone_records.total(),
                    losses.unreadable_bytes
                );
            }
        }
        None => {
            let _ = writeln!(w, "Carving: not done (--carve off)");
        }
    }

    let rebuild = &report.rebuild;
    let logs = report.logs();
    let written: u64 = logs.iter().map(|l| l.records).sum();
    let from_files: u64 = logs.iter().map(|l| l.from_files).sum();
    let from_carve: u64 = logs.iter().map(|l| l.from_carve).sum();
    let missing: u64 = rebuild.files.iter().map(|f| f.missing_records()).sum();
    let _ = writeln!(
        w,
        "Written: {written} records ({from_files} from files, {from_carve} from the carve) in {} \
         files for {} logs into {}; {} copies dropped, {} records left out, {missing} record \
         IDs missing between those found",
        rebuild.files.len(),
        logs.len(),
        cli.output.display(),
        rebuild.duplicates,
        rebuild.records_left_out(),
    );
    for log in &logs {
        let name = match &log.log {
            Some(log) if log.channel.is_empty() => {
                format!("unknown channel on {}", shown(&log.computer))
            }
            Some(log) => format!("{} on {}", shown(&log.channel), shown(&log.computer)),
            None => "records of no known log".to_string(),
        };
        let _ = writeln!(
            w,
            "  {name}: {} records in {} files, {} from files, {} from the carve",
            log.records,
            log.files.len(),
            log.from_files,
            log.from_carve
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_escapes_control_and_direction_characters_only() {
        assert_eq!(shown("Sécurité.evtx"), "Sécurité.evtx");
        assert_eq!(shown("a\u{1b}[2Jb\nc\u{7f}"), "a\\u{1b}[2Jb\\u{a}c\\u{7f}");
        assert_eq!(
            shown("x\u{202e}y\u{2066}z\u{200f}"),
            "x\\u{202e}y\\u{2066}z\\u{200f}"
        );
    }
}
