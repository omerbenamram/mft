#![forbid(unsafe_code)]
use clap::{Arg, ArgAction, ArgMatches};
use indoc::indoc;
use log::Level;
use serde::Serialize;

use mft::MftEntry;
use mft::attribute::MftAttributeType;
use mft::boot::{BOOT_SECTOR_SIZE, BootSector, FlatBootSector};
use mft::indx::{FlatIndxEntry, FlatSlackFileName, IndxEntry, IndxFile};
use mft::logfile::{FlatLogRecord, LogFile};
use mft::mft::MftParser;
use mft::sds::{FlatSdsEntry, SDS_DETECT_PREFIX, SdsEntries, SdsEntry, looks_like_sds};
use mft::usn::{FlatUsnRecord, UsnJournal, UsnRecord};

use dialoguer::Confirm;
use mft::csv::{CsvRows, FlatMftEntryWithName};

use anyhow::anyhow;
use anyhow::{Context, Error, Result};
use sonic_rs as sonic_json;
use std::backtrace::Backtrace;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use mft::entry::ZERO_HEADER;
use std::ops::RangeInclusive;
use std::str::FromStr;
use std::{fs, io};

#[derive(Debug, Clone, Copy, PartialOrd, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
enum OutputFormat {
    JSON,
    JSONL,
    CSV,
    Bodyfile,
}

impl OutputFormat {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "json" => Some(OutputFormat::JSON),
            "jsonl" => Some(OutputFormat::JSONL),
            "csv" => Some(OutputFormat::CSV),
            "bodyfile" => Some(OutputFormat::Bodyfile),
            _ => None,
        }
    }
}

/// What kind of file `INPUT` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputType {
    Mft,
    /// The `$UsnJrnl:$J` change journal.
    Usn,
    /// A directory's `$INDEX_ALLOCATION:$I30` stream of `INDX` records.
    I30,
    /// The `$Boot` file, or the first sector of a volume.
    Boot,
    /// The `$Secure:$SDS` stream of security descriptors.
    Sds,
    /// The `$LogFile` transaction log.
    LogFile,
}

/// A `$J` input: its journal, and the first record when detecting the input already read it.
/// Keeping both means the sparse start of the `$J`, which can run to gigabytes of zeros, is read
/// only once.
type UsnInput = (UsnJournal<File>, Option<UsnRecord>);

/// What detecting `INPUT` found, with the open journal of a `$J`.
enum Detected {
    Mft,
    Usn(UsnInput),
    I30,
    LogFile,
    Boot,
    Sds,
}

impl Detected {
    /// Tells an `$MFT` (which starts with a `FILE` or `BAAD` record), an `$I30` (an `INDX`
    /// record), a `$LogFile` (one [`LogFile::from_buffer`] opens: a restart page that is sane
    /// at its start or, with that page damaged, where the second one is), a `$Boot` (`NTFS    `
    /// at offset 3) and an `$SDS` (an entry in the first 64 KiB whose hash matches its descriptor) from a
    /// `$J` (whose first bytes that aren't zero are a USN record). The sparse start of a `$J` can
    /// run to gigabytes of zeros, so all of it is skipped. Anything else is read as an `$MFT`, as
    /// before `$J` support, such as an `$MFT` whose first record was wiped.
    fn detect(path: &Path) -> Result<Self> {
        let mut f = File::open(path)?;
        let mut start = Vec::new();
        (&mut f)
            .take(LogFile::LOOKS_LIKE_PREFIX.max(SDS_DETECT_PREFIX) as u64)
            .read_to_end(&mut start)?;
        match start.get(..4) {
            Some(b"FILE" | b"BAAD") => return Ok(Detected::Mft),
            Some(b"INDX") => return Ok(Detected::I30),
            _ => {}
        }
        if LogFile::looks_like(&start) {
            return Ok(Detected::LogFile);
        }
        if start.get(3..11) == Some(b"NTFS    ") {
            return Ok(Detected::Boot);
        }
        if looks_like_sds(&start) {
            return Ok(Detected::Sds);
        }
        f.rewind()?;
        let mut journal = UsnJournal::new(f);
        match journal.next() {
            Some(Ok(first)) => Ok(Detected::Usn((journal, Some(first)))),
            // An `$I30` can start with records that were allocated but never used, all zeros.
            Some(Err(mft::err::Error::InvalidUsnRecord { offset, .. }))
                if offset % 512 == 0
                    && read_signature(&mut File::open(path)?, offset)? == Some(*b"INDX") =>
            {
                Ok(Detected::I30)
            }
            Some(Err(mft::err::Error::InvalidUsnRecord { .. })) | None => Ok(Detected::Mft),
            Some(Err(error)) => Err(error.into()),
        }
    }
}

/// Reads the 4 bytes at `offset`, or `None` when the input ends before them.
fn read_signature(f: &mut File, offset: u64) -> io::Result<Option<[u8; 4]>> {
    f.seek(SeekFrom::Start(offset))?;
    let mut signature = [0u8; 4];
    match f.read_exact(&mut signature) {
        Ok(()) => Ok(Some(signature)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

struct Ranges(Vec<RangeInclusive<usize>>);

impl Ranges {
    pub fn chain(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().cloned().flatten()
    }
}

impl FromStr for Ranges {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut ranges = vec![];
        for x in s.split(',') {
            // range
            if x.contains('-') {
                let range: Vec<&str> = x.split('-').collect();
                if range.len() != 2 {
                    return Err(anyhow!(
                        "Failed to parse ranges: Range should contain exactly one `-`, found {x}"
                    ));
                }

                ranges.push(range[0].parse()?..=range[1].parse()?);
            } else {
                let n = x.parse()?;
                ranges.push(n..=n);
            }
        }

        Ok(Ranges(ranges))
    }
}

/// A JSON output record: the entry plus its full path, which only the parser can resolve.
#[derive(Serialize)]
struct JsonEntry<'a> {
    #[serde(serialize_with = "mft::serialize_option_windows_path")]
    full_path: Option<PathBuf>,
    #[serde(flatten)]
    entry: &'a MftEntry,
}

/// A JSON output record for a `$J` or `$I30` input, or for `--slack-names`: the record plus the
/// file's full path, when there is an `$MFT` to resolve it.
#[derive(Serialize)]
struct JsonWithPath<'a, T> {
    #[serde(
        serialize_with = "mft::serialize_option_windows_path",
        skip_serializing_if = "Option::is_none"
    )]
    full_path: Option<PathBuf>,
    #[serde(flatten)]
    value: &'a T,
}

/// An `$I30` index entry with the index record it is in.
#[derive(Serialize)]
struct JsonIndxEntry<'a> {
    record_vcn: u64,
    record_lsn: u64,
    record_valid_fixup: bool,
    #[serde(flatten)]
    entry: &'a IndxEntry<'a>,
}

/// A file name from the slack of a FILE record, with the record it is in.
#[derive(Serialize)]
struct JsonSlackFileName<'a> {
    record_entry_id: u64,
    record_sequence: u16,
    record_is_deleted: bool,
    record_lsn: u64,
    record_valid_fixup: bool,
    #[serde(flatten)]
    entry: &'a IndxEntry<'a>,
}

/// An `$SDS` entry, with its descriptor as SDDL too.
#[derive(Serialize)]
struct JsonSdsEntry<'a> {
    sddl: Option<String>,
    #[serde(flatten)]
    entry: &'a SdsEntry<'a>,
}

struct MftDump {
    filepath: PathBuf,
    /// The `-f` file, or `None` for standard output.
    output: Option<PathBuf>,
    /// Whether the `-f` file was there when the options were checked. It is then none of the
    /// inputs, and the user has agreed to lose its content.
    overwrite_output: bool,
    data_streams_output: Option<PathBuf>,
    verbosity_level: Option<Level>,
    output_format: OutputFormat,
    ranges: Option<Ranges>,
    json_buf: Vec<u8>,
    backtraces_enabled: bool,
    csv_rows: CsvRows,
    /// Write the file names left in the slack of the records, in place of the records.
    slack_names: bool,
    input_type: Option<InputType>,
    /// The `$MFT` to resolve the paths of the files in a `$J` with.
    paths_mft: Option<PathBuf>,
}

impl MftDump {
    pub fn from_cli_matches(matches: &ArgMatches) -> Result<Self> {
        let output_format: &String = matches.get_one("output-format").expect("has default");
        let data_streams_target: Option<&String> = matches.get_one("data-streams-target");
        let input: &String = matches.get_one("INPUT").expect("required");

        let output_format =
            OutputFormat::from_str(output_format).expect("Validated with clap default values");
        let backtraces_enabled = matches.get_flag("backtraces");

        let csv_rows = CsvRows {
            hard_links: matches.get_flag("hard-link-rows"),
            streams: matches.get_flag("stream-rows"),
        };
        if csv_rows.any() && output_format != OutputFormat::CSV {
            return Err(anyhow!(
                "`--hard-link-rows` and `--stream-rows` only apply to `-o csv`"
            ));
        }
        let slack_names = matches.get_flag("slack-names");
        if slack_names
            && (output_format == OutputFormat::Bodyfile
                || data_streams_target.is_some()
                || csv_rows.any())
        {
            return Err(anyhow!(
                "`--slack-names` doesn't apply with `-o bodyfile`, `--extract-resident-streams`, \
                 `--hard-link-rows` or `--stream-rows`"
            ));
        }

        let verbosity_level = match matches.get_count("verbose") {
            0 => None,
            1 => Some(Level::Info),
            2 => Some(Level::Debug),
            3 => Some(Level::Trace),
            _ => {
                eprintln!("using more than  -vvv does not affect verbosity level");
                Some(Level::Trace)
            }
        };

        let input_type = match matches
            .get_one::<String>("input-type")
            .expect("has default")
            .as_str()
        {
            "auto" => None,
            "mft" => Some(InputType::Mft),
            "usn" => Some(InputType::Usn),
            "i30" => Some(InputType::I30),
            "boot" => Some(InputType::Boot),
            "sds" => Some(InputType::Sds),
            "logfile" => Some(InputType::LogFile),
            other => unreachable!("clap only accepts the listed input types, not {other}"),
        };
        let paths_mft = matches.get_one::<String>("mft").map(PathBuf::from);

        let ranges = match matches.get_one::<String>("entry-range") {
            Some(range) => Some(Ranges::from_str(range)?),
            None => None,
        };

        let filepath = PathBuf::from(input);
        // The user is asked now, before any long work. The file is created, which empties it, only
        // when the run can start: see `open_sink`.
        let output = matches
            .get_one::<String>("output-target")
            .map(PathBuf::from);
        let overwrite_output = match &output {
            Some(output) => Self::check_output_file(
                output,
                !matches.get_flag("no-confirm-overwrite"),
                std::iter::once(&filepath).chain(&paths_mft),
            )?,
            None => false,
        };

        let data_streams_output = if let Some(path) = data_streams_target {
            let path = PathBuf::from(path);
            Self::create_output_dir(&path)?;
            Some(path)
        } else {
            None
        };

        Ok(MftDump {
            filepath,
            output,
            overwrite_output,
            data_streams_output,
            verbosity_level,
            output_format,
            ranges,
            json_buf: Vec::with_capacity(64 * 1024),
            backtraces_enabled,
            csv_rows,
            slack_names,
            input_type,
            paths_mft,
        })
    }

    fn create_output_dir(path: impl AsRef<Path>) -> Result<()> {
        let p = path.as_ref();

        if p.exists() {
            if !p.is_dir() {
                return Err(anyhow!(
                    "There is a file at {}, refusing to overwrite",
                    p.display()
                ));
            }
        // p exists and is a directory, it's ok to add files.
        } else {
            fs::create_dir_all(path)?
        }

        Ok(())
    }

    /// Refuses an output file that this run can't or mustn't write, without touching it. `inputs`
    /// are the files the run reads. If `prompt` is passed, will display a confirmation prompt
    /// before overwriting a file. Returns whether a file is there to overwrite.
    fn check_output_file<'a>(
        p: &Path,
        prompt: bool,
        inputs: impl IntoIterator<Item = &'a PathBuf>,
    ) -> Result<bool> {
        if p.is_dir() {
            return Err(anyhow!(
                "There is a directory at {}, refusing to overwrite",
                p.display()
            ));
        }
        if p.parent().is_none() {
            return Err(anyhow!("Output file cannot be root."));
        }
        if !p.exists() {
            return Ok(false);
        }
        for input in inputs {
            if is_same_file(input, p) {
                return Err(anyhow!(
                    "The output file {} is {}, which this run reads: refusing to overwrite it",
                    p.display(),
                    input.display()
                ));
            }
        }
        if prompt {
            match Confirm::new()
                .with_prompt(format!(
                    "Are you sure you want to override output file at {}",
                    p.display()
                ))
                .default(false)
                .interact()
            {
                Ok(true) => {}
                Ok(false) => return Err(anyhow!("Cancelled")),
                Err(e) => {
                    return Err(anyhow!(
                        "Failed to write confirmation prompt to term caused by\n{e}"
                    ));
                }
            }
        }
        Ok(true)
    }

    /// Creates the output file, or empties the one that `check_output_file` has accepted.
    fn create_output_file(&self, p: &Path) -> Result<File> {
        if let Some(parent) = p.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        if self.overwrite_output {
            return Ok(File::create(p)?);
        }
        // The check found no file here, so it compared none with the inputs. One can be here now:
        // `new/../input` is the input once anything has created `new`.
        File::create_new(p).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => anyhow!(
                "{} was no file when the options were checked, and something is there now (a \
                 file that appeared since, or a symbolic link that leads nowhere): refusing to \
                 overwrite it",
                p.display()
            ),
            _ => e.into(),
        })
    }

    /// Main entry point for `EvtxDump`
    pub fn run(&mut self) -> Result<()> {
        self.try_to_initialize_logging();

        let open_usn =
            |path: &Path| -> Result<UsnInput> { Ok((UsnJournal::new(File::open(path)?), None)) };
        let detected = match self.input_type {
            Some(InputType::Mft) => Detected::Mft,
            Some(InputType::Usn) => Detected::Usn(open_usn(&self.filepath)?),
            Some(InputType::I30) => Detected::I30,
            Some(InputType::Boot) => Detected::Boot,
            Some(InputType::Sds) => Detected::Sds,
            Some(InputType::LogFile) => Detected::LogFile,
            None => match Detected::detect(&self.filepath)? {
                // `--mft` only applies to a `$J` or an `$I30`, so an input that isn't an `$I30`,
                // such as a `$J` whose first records are damaged, is read as a `$J`.
                Detected::Mft if self.paths_mft.is_some() => {
                    Detected::Usn(open_usn(&self.filepath)?)
                }
                detected => detected,
            },
        };
        match detected {
            Detected::Usn((journal, first)) => return self.run_usn(journal, first),
            Detected::I30 => return self.run_i30(),
            Detected::Boot => return self.run_boot(),
            Detected::Sds => return self.run_sds(),
            Detected::LogFile => return self.run_logfile(),
            Detected::Mft => {}
        }
        if self.paths_mft.is_some() {
            return Err(anyhow!("`--mft` only applies to a `$J` or `$I30` input"));
        }

        let mut parser = MftParser::from_path(&self.filepath)?;
        let mut sink = self.open_sink()?;

        let number_of_entries = parser.get_entry_count();

        let entries = match &self.ranges {
            Some(ranges) => Box::new(ranges.chain()),
            None => Box::new(0..number_of_entries as usize) as Box<dyn Iterator<Item = usize>>,
        };

        let mut exported = HashSet::new();
        let mut failed_streams = 0u64;
        for i in entries {
            let entry = parser.get_entry(i as u64);

            let entry = match entry {
                Ok(entry) => match &entry.header.signature {
                    ZERO_HEADER => continue,
                    _ => entry,
                },
                Err(error) => {
                    eprintln!("{error}");
                    continue;
                }
            };

            if self.slack_names {
                write_slack_names(
                    &mut parser,
                    &entry,
                    &mut sink,
                    &mut self.json_buf,
                    self.output_format,
                )?;
                continue;
            }

            let full_path = parser.get_full_path_for_entry(&entry).ok().flatten();
            // Exported streams, CSV and bodyfile describe a file rather than one record, so they
            // include the attributes stored in its extension records.
            let extensions = if self.data_streams_output.is_some()
                || matches!(
                    self.output_format,
                    OutputFormat::CSV | OutputFormat::Bodyfile
                ) {
                parser.get_extension_entries(&entry)
            } else {
                Vec::new()
            };

            if let Some(data_streams_dir) = &self.data_streams_output
                // An extension record's streams are exported with its base entry, under the
                // file's path. Only an extension that its base entry doesn't list exports its own.
                && (entry.header.is_base_record() || !is_listed_by_its_base(&mut parser, &entry))
                && let Some(path) = &full_path
                // `--ranges` can name a record twice. Its streams are exported once: the second
                // time, its own files would be in the way.
                && (self.ranges.is_none() || exported.insert(i))
            {
                let sanitized_path = sanitized(&path.to_string_lossy());

                for (stream_number, (name, stream)) in std::iter::once(&entry)
                    .chain(&extensions)
                    .flat_map(|record| record.iter_attributes())
                    .filter_map(|a| a.ok())
                    .filter_map(|a| {
                        if a.header.type_code == MftAttributeType::DATA {
                            // resident
                            let name = a.header.name;
                            a.data
                                .as_data()
                                .copied()
                                // Empty streams carry no content, don't litter the output with them.
                                .filter(|data| !data.data().is_empty())
                                .map(|data| (name, data))
                        } else {
                            None
                        }
                    })
                    .enumerate()
                {
                    let file_name = stream_file_name(
                        &sanitized_path,
                        entry.header.record_number,
                        entry.header.sequence,
                        stream_number,
                        &name.to_utf8_string(),
                    );
                    let data_stream_path = data_streams_dir.join(file_name);

                    // One stream that can't be written doesn't end the dump: the run goes on
                    // and fails at its end. `create_new` never overwrites an earlier export, nor
                    // the stream of another file whose crafted name gives the same file name.
                    if let Err(e) = File::create_new(&data_stream_path)
                        .and_then(|mut f| f.write_all(stream.data()))
                    {
                        eprintln!(
                            "Failed to write stream to {}: {e}",
                            data_stream_path.display()
                        );
                        failed_streams += 1;
                    }
                }
            }

            match &mut sink {
                Sink::Csv(writer) => {
                    self.print_csv_entry(&mut parser, &entry, &extensions, full_path, writer)?
                }
                Sink::Text(out) if self.output_format == OutputFormat::Bodyfile => {
                    mft::bodyfile::write_entry(
                        out,
                        &entry,
                        &extensions,
                        &full_path.unwrap_or_default(),
                    )?
                }
                Sink::Text(out) => {
                    let json_entry = JsonEntry {
                        full_path,
                        entry: &entry,
                    };
                    write_json_line(&mut self.json_buf, self.output_format, out, &json_entry)?
                }
            }
        }

        sink.flush()?;

        if failed_streams > 0 {
            return Err(anyhow!(
                "{failed_streams} resident stream(s) could not be written, see the errors above"
            ));
        }

        Ok(())
    }

    /// Dumps the records of a `$J` change journal, starting with `first` when detecting the
    /// input already read it from `journal`.
    fn run_usn(&mut self, journal: UsnJournal<File>, first: Option<UsnRecord>) -> Result<()> {
        let mut parser = self.open_for_other_input("$J")?;
        let records = first
            .map(Ok)
            .into_iter()
            .chain(journal)
            .filter_map(|record| match record {
                Ok(record) => Some(Ok(record)),
                Err(error @ mft::err::Error::InvalidUsnRecord { .. }) => {
                    eprintln!("{error}");
                    None
                }
                Err(error) => Some(Err(error)),
            });
        let mut full_path = |record: &UsnRecord| {
            // A 128-bit file id (ReFS) isn't an `$MFT` reference: its low 64 bits would name
            // the wrong file.
            if record.file_id_high.is_some() {
                return None;
            }
            let (parser, name) = (parser.as_mut()?, record.name()?);
            Some(parser.get_full_path_in_directory(
                record.file_reference.entry,
                name,
                record.parent_reference,
            ))
        };
        let mut sink = self.open_sink()?;
        for record in records {
            let record = record?;
            let full_path = full_path(&record);
            match &mut sink {
                Sink::Csv(writer) => {
                    writer.serialize(FlatUsnRecord::from_record(record, full_path))?
                }
                Sink::Text(out) => {
                    let json_record = JsonWithPath {
                        full_path,
                        value: &record,
                    };
                    write_json_line(&mut self.json_buf, self.output_format, out, &json_record)?;
                }
            }
        }
        sink.flush()
    }

    /// Dumps the entries of a directory's `$I30` index records, live ones and the ones recovered
    /// from slack space.
    fn run_i30(&mut self) -> Result<()> {
        let mut parser = self.open_for_other_input("$I30")?;
        let records = IndxFile::new(File::open(&self.filepath)?);
        let mut sink = self.open_sink()?;

        for record in records {
            let record = match record {
                Ok(record) => record,
                Err(error @ mft::err::Error::InvalidIndexRecord { .. }) => {
                    eprintln!("{error}");
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let (live, error) = record.entries_until_error();
            if let Some(error) = error {
                eprintln!("{error}");
            }
            for entry in live.iter().chain(&record.slack_entries()) {
                match &mut sink {
                    Sink::Csv(writer) => {
                        let mut row = FlatIndxEntry::from_entry(&record, entry, None);
                        row.full_path = parser
                            .as_mut()
                            .map(|parser| index_entry_path(parser, entry, &row.name));
                        writer.serialize(row)?
                    }
                    Sink::Text(out) => {
                        let full_path = parser.as_mut().map(|parser| {
                            let name = entry.file_name.name.to_utf8_string();
                            index_entry_path(parser, entry, &name)
                        });
                        let json_entry = JsonWithPath {
                            full_path,
                            value: &JsonIndxEntry {
                                record_vcn: record.vcn,
                                record_lsn: record.lsn,
                                record_valid_fixup: record.valid_fixup,
                                entry,
                            },
                        };
                        write_json_line(&mut self.json_buf, self.output_format, out, &json_entry)?;
                    }
                }
            }
        }
        sink.flush()
    }

    /// Dumps the boot sector of a `$Boot`.
    fn run_boot(&mut self) -> Result<()> {
        self.check_no_mft("$Boot")?;
        let mut sector = Vec::new();
        File::open(&self.filepath)?
            .take(BOOT_SECTOR_SIZE as u64)
            .read_to_end(&mut sector)?;
        let boot = BootSector::from_slice(&sector)?;
        let mut sink = self.open_sink()?;
        match &mut sink {
            Sink::Csv(writer) => writer.serialize(FlatBootSector::from(&boot))?,
            Sink::Text(out) => write_json_line(&mut self.json_buf, self.output_format, out, &boot)?,
        }
        sink.flush()
    }

    /// Dumps the security descriptors of a `$Secure:$SDS`, skipping the copy of each block.
    fn run_sds(&mut self) -> Result<()> {
        self.check_no_mft("$SDS")?;
        let sds = fs::read(&self.filepath)?;
        let mut sink = self.open_sink()?;
        for entry in SdsEntries::new(&sds) {
            match &mut sink {
                Sink::Csv(writer) => writer.serialize(FlatSdsEntry::from_entry(&entry))?,
                Sink::Text(out) => {
                    let json_entry = JsonSdsEntry {
                        sddl: entry.sddl(),
                        entry: &entry,
                    };
                    write_json_line(&mut self.json_buf, self.output_format, out, &json_entry)?
                }
            }
        }
        sink.flush()
    }

    /// Dumps the log records of a `$LogFile`, in file order.
    fn run_logfile(&mut self) -> Result<()> {
        self.check_no_mft("$LogFile")?;
        let log = LogFile::from_buffer(fs::read(&self.filepath)?)?;
        for page in log
            .record_pages()
            .iter()
            .filter_map(|page| page.as_ref().err())
        {
            eprintln!("{page}");
        }
        let mut sink = self.open_sink()?;
        for record in log.records() {
            match &mut sink {
                Sink::Csv(writer) => writer.serialize(FlatLogRecord::from_record(&record))?,
                Sink::Text(out) => {
                    write_json_line(&mut self.json_buf, self.output_format, out, &record)?
                }
            }
        }
        sink.flush()
    }

    /// Checks the flags of an input that has no paths to resolve.
    fn check_no_mft(&self, kind: &str) -> Result<()> {
        if self.paths_mft.is_some() {
            return Err(anyhow!("`--mft` doesn't apply to a `{kind}` input"));
        }
        self.check_other_input_flags(kind)
    }

    /// Checks that only the flags that apply to a `kind` input are set, and opens the `--mft`
    /// that resolves its paths.
    fn open_for_other_input(&self, kind: &str) -> Result<Option<MftParser<io::BufReader<File>>>> {
        self.check_other_input_flags(kind)?;
        Ok(match &self.paths_mft {
            Some(path) => Some(MftParser::from_path(path)?),
            None => None,
        })
    }

    /// Checks that none of the flags that only apply to an `$MFT` input are set.
    fn check_other_input_flags(&self, kind: &str) -> Result<()> {
        if self.output_format == OutputFormat::Bodyfile {
            return Err(anyhow!("`-o bodyfile` doesn't apply to a `{kind}` input"));
        }
        if self.ranges.is_some()
            || self.data_streams_output.is_some()
            || self.csv_rows.any()
            || self.slack_names
        {
            return Err(anyhow!(
                "`--ranges`, `--extract-resident-streams`, `--hard-link-rows`, `--stream-rows` and \
                 `--slack-names` only apply to an `$MFT` input"
            ));
        }
        Ok(())
    }

    /// Opens the output, as a CSV writer for `-o csv`. This empties an existing `-f` file, so call
    /// it only when the input is open and the options are checked.
    fn open_sink(&self) -> Result<Sink> {
        const BUFFER_SIZE: usize = 1 << 16;
        let out: Box<dyn Write> = match &self.output {
            Some(path) => {
                let file = self.create_output_file(path).with_context(|| {
                    format!(
                        "An error occurred while creating output file at `{}`",
                        path.display()
                    )
                })?;
                Box::new(BufWriter::with_capacity(BUFFER_SIZE, file))
            }
            None => Box::new(BufWriter::with_capacity(BUFFER_SIZE, io::stdout())),
        };
        Ok(match self.output_format {
            OutputFormat::CSV => Sink::Csv(Box::new(csv::Writer::from_writer(out))),
            _ => Sink::Text(out),
        })
    }

    fn try_to_initialize_logging(&self) {
        if let Some(level) = self.verbosity_level {
            match log::set_logger(&StderrLogger) {
                Ok(()) => log::set_max_level(level.to_level_filter()),
                Err(e) => eprintln!("Failed to initialize logging: {e}"),
            }
        }
    }

    pub fn print_csv_entry<T: Read + Seek, W: Write>(
        &self,
        parser: &mut MftParser<T>,
        entry: &MftEntry,
        extensions: &[MftEntry],
        full_path: Option<PathBuf>,
        writer: &mut csv::Writer<W>,
    ) -> Result<()> {
        let full_path = full_path.unwrap_or_default();
        if !self.csv_rows.any() {
            writer.serialize(FlatMftEntryWithName::from_entry_with_path(
                entry, extensions, full_path,
            ))?;
            return Ok(());
        }
        for row in FlatMftEntryWithName::rows_with_path(
            entry,
            extensions,
            full_path,
            self.csv_rows,
            |name| parser.get_full_path_for_name(entry, name),
        ) {
            writer.serialize(row)?;
        }

        Ok(())
    }

    fn annotate_error(&self, err: Error) -> Error {
        annotate_with_backtrace(err, self.backtraces_enabled)
    }
}

/// The full path of the file that an index entry names, in the directory its `$FILE_NAME` gives.
/// `name` is the entry's name, which the caller has as text.
fn index_entry_path<T: Read + Seek>(
    parser: &mut MftParser<T>,
    entry: &IndxEntry<'_>,
    name: &str,
) -> PathBuf {
    // A slack entry whose header was overwritten names no record; `u64::MAX` is never a real
    // record number, so it never matches the parent.
    let entry_id = entry.mft_reference.map_or(u64::MAX, |r| r.entry);
    parser.get_full_path_in_directory(entry_id, name, entry.file_name.parent)
}

/// Writes the file names left in the slack of `entry`, for `--slack-names`.
fn write_slack_names<T: Read + Seek>(
    parser: &mut MftParser<T>,
    entry: &MftEntry,
    sink: &mut Sink,
    json_buf: &mut Vec<u8>,
    format: OutputFormat,
) -> Result<()> {
    let names = match entry.slack_file_names() {
        Ok(names) => names,
        Err(error) => {
            eprintln!("{error}");
            return Ok(());
        }
    };
    for name in &names {
        match sink {
            Sink::Csv(writer) => {
                let mut row = FlatSlackFileName::from_entry(entry, name, None);
                row.full_path = Some(index_entry_path(parser, name, &row.name));
                writer.serialize(row)?
            }
            Sink::Text(out) => {
                let text = name.file_name.name.to_utf8_string();
                let json_name = JsonWithPath {
                    full_path: Some(index_entry_path(parser, name, &text)),
                    value: &JsonSlackFileName {
                        record_entry_id: entry.header.record_number,
                        record_sequence: entry.header.sequence,
                        record_is_deleted: !entry.is_allocated(),
                        record_lsn: entry.header.metadata_transaction_journal,
                        record_valid_fixup: entry.valid_fixup == Some(true),
                        entry: name,
                    },
                };
                write_json_line(json_buf, format, out, &json_name)?
            }
        }
    }
    Ok(())
}

/// Whether `entry` is one of the extension records that its base entry's `$ATTRIBUTE_LIST`
/// leads to.
fn is_listed_by_its_base<T: Read + Seek>(parser: &mut MftParser<T>, entry: &MftEntry) -> bool {
    let record_number = entry.header.record_number;
    parser
        .get_entry(entry.header.base_reference.entry)
        .is_ok_and(|base| {
            parser
                .get_extension_entries(&base)
                .iter()
                .any(|e| e.header.record_number == record_number)
        })
}

/// Where the output goes.
enum Sink {
    Csv(Box<csv::Writer<Box<dyn Write>>>),
    /// JSON, JSONL and bodyfile.
    Text(Box<dyn Write>),
}

impl Sink {
    /// Writes what is still buffered. Dropping the buffers does that too, but ignores a failed
    /// write.
    fn flush(&mut self) -> Result<()> {
        match self {
            Sink::Csv(writer) => writer.flush(),
            Sink::Text(out) => out.flush(),
        }
        .context("Failed to write the output")
    }
}

/// Whether `a` and `b` are one file, under any of its names (a link, another spelling). A file
/// that can't be examined can't be read either: the run then stops at its input, before it
/// creates the output.
fn is_same_file(a: &Path, b: &Path) -> bool {
    // Unix gives a file's identity without opening it. Opening would wait on a named pipe.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let identity = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        identity(a).is_some_and(|a| identity(b) == Some(a))
    }
    #[cfg(not(unix))]
    {
        same_file::is_same_file(a, b).unwrap_or(false)
    }
}

/// Writes `value` as one JSON (pretty) or JSONL line, through `buf`.
fn write_json_line(
    buf: &mut Vec<u8>,
    format: OutputFormat,
    out: &mut impl Write,
    value: &impl Serialize,
) -> Result<()> {
    buf.clear();
    if format == OutputFormat::JSON {
        sonic_json::to_writer_pretty(&mut *buf, value)?;
    } else {
        // JSONL is the performance-critical mode; use a faster serializer.
        sonic_json::to_writer(&mut *buf, value)?;
    }
    buf.push(b'\n');
    out.write_all(buf)?;
    Ok(())
}

/// Writes each log line to stderr: the time (UTC) and the level, then the target for debug and
/// trace lines, and the source line for trace lines.
struct StderrLogger;

impl log::Log for StderrLogger {
    /// The `log` macros compare the level with `log::max_level()` before they call the logger.
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let time = mft::Timestamp::now().strftime("%H:%M:%S");
        let mut line = format!("{time} [{}] ", record.level());
        if record.level() >= Level::Debug {
            line += &format!("{}: ", record.target());
        }
        if let (Level::Trace, Some(file), Some(at)) = (record.level(), record.file(), record.line())
        {
            line += &format!("[{file}:{at}] ");
        }
        line += &format!("{}\n", record.args());
        let _ = io::stderr().write_all(line.as_bytes());
    }

    fn flush(&self) {}
}

/// Replaces what can't be part of a file name on some platform: path separators and the other
/// characters Windows reserves (an NTFS volume written by another system can hold them), and
/// control characters.
pub fn sanitized(component: &str) -> String {
    let mut buf = String::with_capacity(component.len());
    for c in component.chars() {
        buf.push(match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        });
    }
    buf
}

/// The longest file name most file systems take, in bytes.
const MAX_FILE_NAME_LEN: usize = 255;
/// The most bytes of a stream's name that go into its file name. NTFS allows 255 UTF-16 units,
/// which would leave no room for the path.
const MAX_STREAM_NAME_LEN: usize = 80;

/// The longest prefix of `s` that fits in `max_len` bytes.
fn truncated(s: &str, max_len: usize) -> &str {
    let mut end = s.len().min(max_len);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The file name an exported stream is written to:
/// `{path}__{entry}-{sequence}_{stream_number}_{stream_name}.dontrun`. `entry` and `sequence` are
/// the numbers of the record that `stream_number` counts in, so they keep the names apart and are
/// the same on every run. The path and the stream's name are cut so that the whole name fits in
/// [`MAX_FILE_NAME_LEN`].
fn stream_file_name(
    sanitized_path: &str,
    entry: u64,
    sequence: u16,
    stream_number: usize,
    stream_name: &str,
) -> String {
    let stream_name = sanitized(stream_name);
    let stream_name = truncated(&stream_name, MAX_STREAM_NAME_LEN);
    let suffix = format!("__{entry}-{sequence}_{stream_number}_{stream_name}.dontrun");
    let path = truncated(
        sanitized_path,
        MAX_FILE_NAME_LEN.saturating_sub(suffix.len()),
    );
    format!("{path}{suffix}")
}

fn main() -> Result<()> {
    let matches = clap::Command::new("MFT Parser")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Omer B. <omerbenamram@gmail.com>")
        .about("Utility for parsing MFT snapshots and USN change journals ($UsnJrnl:$J)")
        .arg(Arg::new("INPUT").required(true))
        .arg(
            Arg::new("input-type")
                .long("input-type")
                .action(ArgAction::Set)
                .value_parser(clap::builder::PossibleValuesParser::new(["auto", "mft", "usn", "i30", "boot", "sds", "logfile"]))
                .default_value("auto")
                .help(indoc!("What INPUT is: an `$MFT`, a `usn` change journal (`$Extend\\$UsnJrnl:$J`), or a directory's
                             `i30` index records (`$INDEX_ALLOCATION:$I30`, live entries and ones recovered from slack),
                             a `boot` sector (`$Boot`), the `sds` security descriptors (`$Secure:$SDS`), or the `logfile`
                             transaction log (`$LogFile`).
                             `auto` tells them apart by their first bytes.")),
        )
        .arg(
            Arg::new("mft")
                .long("mft")
                .short('m')
                .action(ArgAction::Set)
                .help(indoc!("With a `$J` or `$I30` input, the volume's `$MFT`, to add each file's full path.
                             A path through a directory whose record was reused since starts with `[Orphaned]`.")),
        )
        .arg(
            Arg::new("output-format")
                .short('o')
                .long("output-format")
                .action(ArgAction::Set)
                .value_parser(clap::builder::PossibleValuesParser::new(["csv", "json", "jsonl", "bodyfile"]))
                .default_value("json")
                .help("Output format. `bodyfile` writes Sleuth Kit bodyfile lines (like `fls -m`) for mactime."),
        )
        .arg(
            Arg::new("entry-range")
                .long("ranges")
                .short('r')
                .action(ArgAction::Set)
                .help(indoc!("Dumps only the given entry range(s), for example, `1-15,30` will dump entries 1-15, and 30")),
        )
        .arg(
            Arg::new("output-target")
                .long("output")
                .short('f')
                .action(ArgAction::Set)
                .help(indoc!("Writes output to the file specified instead of stdout, errors will still be printed to stderr.
                       Will ask for confirmation before overwriting files, to allow overwriting, pass `--no-confirm-overwrite`
                       Never overwrites INPUT or the `--mft` file.
                       Will create parent directories if needed.")),
        )
        .arg(
            Arg::new("data-streams-target")
                .long("extract-resident-streams")
                .short('e')
                .action(ArgAction::Set)
                .help(indoc!("Writes resident data streams to the given directory.
                             Resident streams will be named like - `{path}__{entry}-{sequence}_{stream_number}_{stream_name}.dontrun`,
                             with the entry and sequence numbers of the file's record, so every run gives the same names.
                             Never overwrites a file: give each run a directory of its own.")),
        )
        .arg(
            Arg::new("hard-link-rows")
                .long("hard-link-rows")
                .action(ArgAction::SetTrue)
                .help(indoc!("With `-o csv`, also writes a row for each other hard link of a file, with that link's
                             path and `$FILE_NAME` columns. A file's `Dos` short name isn't a link.")),
        )
        .arg(
            Arg::new("stream-rows")
                .long("stream-rows")
                .action(ArgAction::SetTrue)
                .help(indoc!("With `-o csv`, also writes a row for each named data stream (ADS) of a file, with
                             `:<stream>` appended to `FullPath` and `FileName`, and the stream's size as `FileSize`.
                             Stream rows use the file's main path, not the paths of its other hard links.")),
        )
        .arg(
            Arg::new("slack-names")
                .long("slack-names")
                .action(ArgAction::SetTrue)
                .help(indoc!("Writes the file names left in the slack of the records, in place of the records: names of
                             deleted, renamed and moved files, and old copies of current names.
                             Works with `-o csv`, `json` and `jsonl`. `Offset` is the offset in the record, `EntryId`
                             is empty when only the `$FILE_NAME` is left, and `ParentEntryId` is 0 when the parent
                             was overwritten.")),
        )
        .arg(
            Arg::new("no-confirm-overwrite")
                .long("no-confirm-overwrite")
                .action(ArgAction::SetTrue)
                .help(indoc!("When set, will not ask for confirmation before overwriting files, useful for automation")),
        )
        .arg(Arg::new("verbose")
            .short('v')
            .action(ArgAction::Count)
            .help(indoc!(r#"
            Sets debug prints level for the application:
                -v   - info
                -vv  - debug
                -vvv - trace
            NOTE: trace output is only available in debug builds, as it is extremely verbose."#))
        )
        .arg(
            Arg::new("backtraces")
                .long("backtraces")
                .action(ArgAction::SetTrue)
                .help("If set, a backtrace will be printed with some errors if available"))
        .get_matches();

    let backtraces_enabled = matches.get_flag("backtraces");

    let mut app = MftDump::from_cli_matches(&matches)
        .map_err(|err| annotate_with_backtrace(err, backtraces_enabled))
        .context("Failed setting up the app")?;
    app.run()
        .map_err(|err| app.annotate_error(err))
        .context("A runtime error has occurred")?;

    Ok(())
}

fn annotate_with_backtrace(err: Error, enabled: bool) -> Error {
    if !enabled {
        return err;
    }

    let backtrace = Backtrace::force_capture();
    err.context(ForcedBacktrace(backtrace))
}

struct ForcedBacktrace(Backtrace);

impl fmt::Display for ForcedBacktrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Backtrace (captured via --backtraces):")?;
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for ForcedBacktrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ForcedBacktrace").field(&self.0).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_FILE_NAME_LEN, MftParser, Path, Ranges, is_listed_by_its_base, stream_file_name,
    };
    use std::str::FromStr;

    #[test]
    fn stream_file_names_fit_and_have_no_separators() {
        // 150 three-byte characters of path, and a stream name with separators.
        let path = "\u{65E5}".repeat(150);
        let name = stream_file_name(&path, 12938, 3, 1, "a/b\\c\u{0}d:e?");
        assert!(name.len() <= MAX_FILE_NAME_LEN, "{} bytes", name.len());
        assert!(name.ends_with("__12938-3_1_a_b_c_d_e_.dontrun"));
        assert!(!name.contains(['/', '\\']));

        // A stream name as long as NTFS allows still leaves room for some of the path, whatever
        // the numbers.
        let name = stream_file_name(
            "dir_file.txt",
            u64::MAX,
            u16::MAX,
            usize::MAX,
            &"\u{65E5}".repeat(255),
        );
        assert!(name.len() <= MAX_FILE_NAME_LEN);
        assert!(name.starts_with(&format!(
            "dir_file.txt__{}-{}_{}_\u{65E5}",
            u64::MAX,
            u16::MAX,
            usize::MAX
        )));

        assert_eq!(
            stream_file_name("a_b.txt", 5, 7, 0, ""),
            "a_b.txt__5-7_0_.dontrun"
        );
    }

    #[test]
    fn it_works_with_single_number() {
        let ranges = Ranges::from_str("1").unwrap();
        assert_eq!(ranges.0, vec![1..=1]);
    }

    #[test]
    fn it_works_with_a_range() {
        let ranges = Ranges::from_str("1-5").unwrap();
        assert_eq!(ranges.0, vec![1..=5]);
    }

    #[test]
    fn it_works_with_a_range_and_a_number() {
        let ranges = Ranges::from_str("1-5,8").unwrap();
        assert_eq!(ranges.0, vec![1..=5, 8..=8]);
    }

    #[test]
    fn it_works_with_a_number_and_a_range() {
        let ranges = Ranges::from_str("1-5,8").unwrap();
        assert_eq!(ranges.0, vec![1..=5, 8..=8]);
    }

    #[test]
    fn it_works_with_more_than_2_number_and_a_range() {
        let ranges = Ranges::from_str("1-5,8,10-19").unwrap();
        assert_eq!(ranges.0, vec![1..=5, 8..=8, 10..=19]);
    }

    #[test]
    fn it_works_with_two_ranges() {
        let ranges = Ranges::from_str("1-10,20-25").unwrap();
        assert_eq!(ranges.0, vec![1..=10, 20..=25]);
    }

    #[test]
    fn it_errors_on_a_random_string() {
        let ranges = Ranges::from_str("hello");
        assert!(ranges.is_err())
    }

    #[test]
    fn it_errors_on_a_range_with_too_many_dashes() {
        let ranges = Ranges::from_str("1-5-8");
        assert!(ranges.is_err())
    }

    #[test]
    fn extension_records_are_exported_with_their_base_entry() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("samples/ntfs1-gen2.MFT");
        let mut parser = MftParser::from_path(sample).unwrap();

        // Record 52 is one of the extension records listed by record 47.
        let extension = parser.get_entry(52).unwrap();
        assert!(is_listed_by_its_base(&mut parser, &extension));

        // Record 47 is a base record, and isn't one of `$MFT`'s extensions.
        let base = parser.get_entry(47).unwrap();
        assert!(!is_listed_by_its_base(&mut parser, &base));
    }
}
