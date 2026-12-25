//! `evtx-recover`: recovers the Windows event logs of a disk image into a directory.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Parser;
use evtx_recover::{
    FileRead, FileState, MAX_FILES, OnExisting, RECOVER_REPORT, RecoverOptions, Report,
    VolumeLocation, VolumeStatus,
};
use log::{Level, LevelFilter};

/// Recover Windows event logs from a disk image into .evtx files and recover-report.json.
///
/// Reads allocated and deleted NTFS logs and scans the whole image for fragmented chunks,
/// lone records and their templates. Both sources include old records in chunk slack.
///
/// Exit status is 0 on success, 1 on failure, 2 for invalid arguments and 3 for partial results.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// A raw, E01, AFF, VMDK, VHD or VHDX image. For a split image, give its first file.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,

    /// Write logs and the report here. Create the directory if needed.
    #[arg(short, long, value_name = "DIR")]
    output: PathBuf,

    /// Print the same JSON as recover-report.json in place of the summary.
    #[arg(long)]
    json: bool,

    /// Read only files found through NTFS. Skip the whole-image search for chunks and lone records.
    #[arg(long)]
    no_carve: bool,

    /// Skip old records in the unused space of each chunk.
    #[arg(long)]
    no_recover_records: bool,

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

/// Writes the log lines of the recovery to stderr: the time (UTC) and the level, then the target
/// for debug lines. The parsers below it, `evtx` and `mft`, log each damaged structure they meet,
/// so theirs are left out.
struct StderrLogger;

impl log::Log for StderrLogger {
    /// The `log` macros compare the level with `log::max_level()` before they call the logger.
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        !["evtx::", "mft::"]
            .iter()
            .any(|parser| metadata.target().starts_with(parser))
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let time = mft::Timestamp::now().strftime("%H:%M:%S");
            let mut line = format!("{time} [{}] ", record.level());
            if record.level() >= Level::Debug {
                line += &format!("{}: ", record.target());
            }
            line += &format!("{}\n", record.args());
            // One write for each line, so that the lines of several threads don't mix.
            let _ = io::stderr().write_all(line.as_bytes());
        }
    }

    fn flush(&self) {}
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let level = match cli.verbose {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        _ => LevelFilter::Debug,
    };
    log::set_logger(&StderrLogger).expect("no other logger is set");
    log::set_max_level(level);
    match run(&cli) {
        Ok(status) => status,
        Err(err) => {
            eprintln!("evtx-recover: error: {}", shown(&format!("{err:#}")));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> anyhow::Result<ExitCode> {
    let options = RecoverOptions::new()
        .carve(!cli.no_carve)
        .recover_records(!cli.no_recover_records)
        .max_files(cli.max_files)
        .on_existing(if cli.overwrite {
            OnExisting::Replace
        } else {
            OnExisting::Fail
        });
    let result = evtx_recover::recover_path(&cli.image, &cli.output, &options);
    let report = match &result {
        Ok(report) => Some(report),
        Err(err) => err.report(),
    };
    if let Some(report) = report {
        let mut out = io::BufWriter::new(io::stdout().lock());
        if cli.json {
            serde_json::to_writer_pretty(&mut out, report)?;
            writeln!(out)?;
        } else if result.is_ok() {
            out.write_all(summary(cli, report).as_bytes())?;
        }
        out.flush()?;
        warn_about_other_logs(&cli.output, report);
    }
    let report =
        result.with_context(|| format!("failed to recover the logs of {}", cli.image.display()))?;
    if report.recover.incomplete {
        eprintln!("evtx-recover: incomplete recovery. See {RECOVER_REPORT} for details.");
        return Ok(ExitCode::from(3));
    }
    Ok(ExitCode::SUCCESS)
}

fn warn_about_other_logs(dir: &Path, report: &Report) {
    match other_logs(dir, report) {
        Ok(0) => {}
        Ok(count) => eprintln!(
            "warning: {} contains {count} other .evtx {} left untouched by this run",
            dir.display(),
            if count == 1 { "file" } else { "files" },
        ),
        Err(err) => eprintln!("warning: could not check for other .evtx files: {err}"),
    }
}

/// Count logs left over from another run without changing the output directory.
fn other_logs(dir: &Path, report: &Report) -> io::Result<usize> {
    let written: HashSet<_> = report
        .rebuild
        .files()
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

fn count(n: u64, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

/// The report, short, for a person.
fn summary(cli: &Cli, report: &Report) -> String {
    let Report {
        recover, rebuild, ..
    } = report;
    let mut out = String::new();
    let w = &mut out;
    let _ = writeln!(
        w,
        "Image: {} ({} bytes)",
        cli.image.display(),
        recover.image_size
    );
    let read = recover
        .volumes
        .iter()
        .filter(|v| matches!(v.status, VolumeStatus::Read { .. }))
        .count();
    let _ = writeln!(
        w,
        "Volumes: {} read, {} checked",
        count(read as u64, "NTFS volume"),
        count(recover.volumes.len() as u64, "location")
    );
    for volume in &recover.volumes {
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
                unreadable_mft_records,
                mft_records_not_scanned,
                ..
            } => {
                let mut status = format!("NTFS, {}", count(*evtx_files, ".evtx file"));
                if *unreadable_mft_records > 0 || *mft_records_not_scanned > 0 {
                    let _ = write!(
                        status,
                        ". MFT records: {unreadable_mft_records} unreadable, {mft_records_not_scanned} beyond the mapped range"
                    );
                }
                status
            }
            VolumeStatus::Failed { error } => format!("NTFS, not read: {}", shown(error)),
            VolumeStatus::BitLocker => "BitLocker, not decrypted".to_string(),
            VolumeStatus::NotNtfs => "not NTFS".to_string(),
            VolumeStatus::Unreadable => "its first sector can't be read".to_string(),
        };
        let _ = writeln!(w, "  {place} at offset {}: {status}", volume.offset);
    }
    for note in &recover.partition_table_notes {
        let _ = writeln!(
            w,
            "  at offset {}: {}",
            note.offset,
            shown(&note.problem.to_string())
        );
    }

    let allocated = recover
        .files
        .iter()
        .filter(|f| f.state == FileState::Allocated)
        .count();
    let deleted = recover.files.len() - allocated;
    let mut given = 0;
    let mut records = 0;
    for input in recover.files.iter().filter_map(|f| report.input_report(f)) {
        if input.error.is_none() {
            given += 1;
            records += input.records;
        }
    }
    let _ = writeln!(
        w,
        "Files: {} ({allocated} allocated, {deleted} deleted), {given} read, {} not read, {} found",
        count(recover.files.len() as u64, ".evtx file"),
        recover.files.len() - given,
        count(records, "record")
    );
    if recover.files_over_limit > 0 {
        let _ = writeln!(
            w,
            "  skipped {} beyond --max-files",
            count(recover.files_over_limit, ".evtx file")
        );
    }
    for file in &recover.files {
        match &file.read {
            FileRead::NotRead { reason } => {
                let _ = writeln!(
                    w,
                    "  not read: {} (MFT record {}): {}",
                    shown(&file.path),
                    file.record,
                    shown(&reason.to_string())
                );
            }
            FileRead::Input { .. } => {
                if let Some(input) = report.input_report(file)
                    && let Some(error) = &input.error
                {
                    let _ = writeln!(w, "  not read: {}: {}", shown(&input.label), shown(error));
                }
            }
        }
    }

    match &recover.carve {
        Some(carve) => {
            let _ = writeln!(
                w,
                "Carving: {} ({} decoded from NTFS-compressed data, {} put together from pieces), {} outside chunks ({} with a synthetic template), {}",
                count(carve.chunks, "chunk"),
                carve.compressed_chunks,
                carve.reassembled_chunks,
                count(carve.lone_records, "record"),
                carve.lone_records_with_synthetic_templates,
                count(carve.template_manifests, "template manifest")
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
                if chunks.compressed_unknown > 0 {
                    let _ = writeln!(
                        w,
                        "  not placed: {} whose range is partly in allocated .evtx files (the \
                         range can include clusters between the chunk's pieces)",
                        count(chunks.compressed_unknown, "compressed chunk")
                    );
                }
            } else {
                let _ = writeln!(
                    w,
                    "  Locations relative to allocated .evtx files are unknown because the allocation map is incomplete."
                );
            }
            if let Some(input) = rebuild.inputs.get(carve.input) {
                let _ = writeln!(
                    w,
                    "  {} found by carving, {} left out",
                    count(input.records, "record"),
                    count(input.losses.lone_records.total(), "lone record")
                );
            }
        }
        None => {
            let _ = writeln!(w, "Carving disabled (--no-carve)");
        }
    }

    let carve = recover.carve.as_ref().map(|carve| carve.input);
    let logs = rebuild.logs.iter().filter(|log| !log.files.is_empty());
    let written: u64 = rebuild.files().map(|file| file.records).sum();
    let from_carve = carve
        .and_then(|i| rebuild.inputs.get(i))
        .map_or(0, |input| input.written);
    let both: u64 = rebuild.files().map(|file| file.found_in.both).sum();
    let missing: u128 = rebuild
        .files()
        .map(|file| u128::from(file.missing_records()))
        .sum();
    let _ = writeln!(
        w,
        "Written: {} ({} from files, {from_carve} from the carve, {both} found by both) in {} for {} into {}",
        count(written, "record"),
        written - from_carve,
        count(rebuild.files().count() as u64, "file"),
        count(logs.clone().count() as u64, "log"),
        cli.output.display()
    );
    let _ = writeln!(
        w,
        "  {} copies dropped, {} left out, {missing} record IDs missing between those found",
        rebuild.duplicates(),
        count(rebuild.records_lost(), "record")
    );
    if rebuild.unreadable_chunks() > 0 || rebuild.unreadable_bytes() > 0 {
        let _ = writeln!(
            w,
            "  Could not read {} and {} of the image",
            count(rebuild.unreadable_chunks(), "chunk"),
            count(rebuild.unreadable_bytes(), "byte")
        );
    }
    let stopped = rebuild.searches_stopped();
    if stopped > 0 {
        let _ = writeln!(
            w,
            "  The search for the rest of {} stopped at its limit: records of {} may be missing",
            count(stopped, "cut chunk"),
            if stopped == 1 {
                "that chunk"
            } else {
                "those chunks"
            }
        );
    }
    for log in logs {
        let name = match &log.name {
            Some(log) if log.channel.is_empty() => {
                format!("unknown channel on {}", shown(&log.computer))
            }
            Some(log) => format!("{} on {}", shown(&log.channel), shown(&log.computer)),
            None => "records of no known log".to_string(),
        };
        let records: u64 = log.files.iter().map(|file| file.records).sum();
        let from_carve: u64 = log
            .files
            .iter()
            .flat_map(|file| &file.from_inputs)
            .filter(|input| Some(input.input) == carve)
            .map(|input| input.records)
            .sum();
        let _ = writeln!(
            w,
            "  {name}: {} in {}, {} from files, {from_carve} from the carve, {} found by both",
            count(records, "record"),
            count(log.files.len() as u64, "file"),
            records - from_carve,
            log.found_in().both
        );
    }
    let _ = writeln!(w, "Report: {}", cli.output.join(RECOVER_REPORT).display());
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
