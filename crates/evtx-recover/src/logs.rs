//! Everything that uses the `evtx` crate: carving the image, joining the chunks of the files
//! read through NTFS and the carved ones into one EVTX source, telling for each record which
//! source found it, and rebuilding the logs.
//!
//! # One source for one rebuild
//!
//! `evtx::rebuild::rebuild` takes one EVTX file and `CarvedEvtx::rebuild` one carve, and there
//! is no call that takes both. So the two are joined into one virtual EVTX file
//! ([`Combined`]): a file header made here, then each 64 KiB chunk slot of each `.evtx` file
//! that starts with the chunk magic, read through NTFS, then each chunk of the carve's own
//! virtual file (the carved chunks, then the chunks it writes for the records found outside
//! them). `rebuild` reads that as one log file, sorts its records into logs, drops the copies
//! of a record found in both places, and writes the logs.
//!
//! What this costs: `rebuild` takes every chunk of the joined file to be a chunk as it is on
//! disk, so its own count of where each log's records were found (`RebuiltLog::sources`) says
//! "chunk" for all of them but those in a chunk's slack. That field is left out of the reports
//! here. Of copies of a record, `rebuild` writes the first one found, which is the copy in a
//! file read through NTFS when there is one, as those chunks come first.
//!
//! # Which source found a record
//!
//! `rebuild` does not say which input each record came from, so this module reads the joined
//! file once more, chunk by chunk, knowing where each chunk came from. A record is identified
//! as `rebuild` identifies copies: by its log (the `Computer` and `Channel` of its `System`
//! element), its record ID, its timestamp, and a 128-bit hash of its XML rendering.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::Arc;

use evtx::carve::{CarveOptions, CarvedEvtx};
use evtx::rebuild::{DirectorySink, RebuildReport};
use evtx::{
    EVTX_CHUNK_HEADER_SIZE, EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE, EvtxParser, ParserSettings,
};
use forensic_image::{ReadAt, ReadAtCursor};
use log::{debug, warn};
use rayon::prelude::*;

use crate::files::FoundFile;

const CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const CHUNK: u64 = EVTX_CHUNK_SIZE as u64;
const HEADER: u64 = EVTX_FILE_HEADER_SIZE as u64;
/// The most an EVTX file can hold: its header and 65,535 chunks, as many as a file header can
/// count. A file read through NTFS is read up to here, whatever size its record states.
pub(crate) const MAX_EVTX_FILE_SIZE: u64 = HEADER + u16::MAX as u64 * CHUNK;

/// The carve of the image.
pub(crate) type Carve = CarvedEvtx<ReadAtCursor<Arc<dyn ReadAt>>>;

/// Carves `image` for chunks, and for records outside them when `lone_records`.
pub(crate) fn carve(image: Arc<dyn ReadAt>, lone_records: bool) -> io::Result<Carve> {
    CarvedEvtx::with_options(
        ReadAtCursor::new(image),
        CarveOptions::new().lone_records(lone_records),
    )
}

/// Where a chunk of the joined file came from.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// The chunk at `offset` in file `file`, read through NTFS.
    File { file: usize, offset: u64 },
    /// Chunk `n` of the carve's virtual file.
    Carved(u64),
}

/// The joined virtual EVTX file (see the [module docs](self)).
pub(crate) struct Combined<'a> {
    header: Vec<u8>,
    slots: Vec<Slot>,
    streams: Vec<Option<Arc<dyn ReadAt>>>,
    carve: Option<&'a mut Carve>,
    position: u64,
}

/// What laying out the chunk slots of the files found.
pub(crate) struct FileSlots {
    slots: Vec<Slot>,
    next_record_id: u64,
}

/// Finds the chunk slots of each file: each 64 KiB at `4096 + n * 65536` that starts with the
/// chunk magic, up to [`MAX_EVTX_FILE_SIZE`]. Fills in each file's `header_magic`, `chunks`
/// and notes. At most `budget` bytes of all files are looked at.
pub(crate) fn file_slots(files: &mut [FoundFile], mut budget: u64) -> FileSlots {
    let mut slots = Vec::new();
    let mut next_record_id = 0u64;
    for (index, file) in files.iter_mut().enumerate() {
        let Some(stream) = file.stream.clone() else {
            continue;
        };
        let report = &mut file.report;
        let mut magic = [0u8; 8];
        report.header_magic = stream.read_exact_at(0, &mut magic).is_ok() && &magic == FILE_MAGIC;
        let mut len = stream.len();
        if len > MAX_EVTX_FILE_SIZE {
            report.notes.push(format!(
                "read only up to {MAX_EVTX_FILE_SIZE} bytes, the most an EVTX file holds"
            ));
            len = MAX_EVTX_FILE_SIZE;
        }
        if len > budget {
            report.notes.push(format!(
                "read only up to {budget} bytes: the limit on the bytes read from all files \
                 was reached"
            ));
            len = budget;
        }
        budget -= len;

        let mut unreadable = Vec::new();
        let mut offset = HEADER;
        let mut header = [0u8; EVTX_CHUNK_HEADER_SIZE];
        // A last chunk cut short by the end of the file is read if its header is whole, as the
        // parser reads one.
        while offset + EVTX_CHUNK_HEADER_SIZE as u64 <= len {
            match stream.read_exact_at(offset, &mut header) {
                Ok(()) if header.starts_with(CHUNK_MAGIC) => {
                    report.chunks += 1;
                    slots.push(Slot::File {
                        file: index,
                        offset,
                    });
                    if let Some(next) = last_record_id(&header).and_then(|id| id.checked_add(1)) {
                        next_record_id = next_record_id.max(next);
                    }
                }
                Ok(()) => {}
                Err(err) => unreadable.push(format!("{offset} ({err})")),
            }
            offset += CHUNK;
        }
        if !unreadable.is_empty() {
            report.notes.push(format!(
                "{} chunk slots can't be read, at offsets {}",
                unreadable.len(),
                unreadable.join(", ")
            ));
        }
    }
    FileSlots {
        slots,
        next_record_id,
    }
}

fn last_record_id(chunk_header: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(
        chunk_header.get(32..40)?.try_into().ok()?,
    ))
}

impl<'a> Combined<'a> {
    /// Joins the chunk slots of `files` and the chunks of `carve`.
    pub(crate) fn new(
        files: &[FoundFile],
        file_slots: FileSlots,
        carve: Option<&'a mut Carve>,
    ) -> io::Result<Self> {
        let mut slots = file_slots.slots;
        let mut next_record_id = file_slots.next_record_id;
        let mut carve = carve;
        if let Some(carve) = carve.as_deref_mut() {
            let len = carve.seek(SeekFrom::End(0))?;
            let chunks = len.saturating_sub(HEADER) / CHUNK;
            slots.extend((0..chunks).map(Slot::Carved));
            let mut header = [0u8; 32];
            carve.seek(SeekFrom::Start(0))?;
            carve.read_exact(&mut header)?;
            next_record_id = next_record_id.max(u64::from_le_bytes(
                header[24..32].try_into().expect("8 bytes"),
            ));
        }
        Ok(Combined {
            header: file_header(slots.len(), next_record_id),
            slots,
            streams: files.iter().map(|f| f.stream.clone()).collect(),
            carve,
            position: 0,
        })
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.slots.len()
    }

    fn len(&self) -> u64 {
        HEADER + self.slots.len() as u64 * CHUNK
    }
}

/// An EVTX file header for a file of `chunk_count` chunks, as `evtx` writes the one of a carve:
/// version 3.1, marked dirty, with its CRC32. The parser counts the chunks from the file's size,
/// so a count past what the header holds is no matter.
fn file_header(chunk_count: usize, next_record_id: u64) -> Vec<u8> {
    let mut header = vec![0u8; EVTX_FILE_HEADER_SIZE];
    header[..8].copy_from_slice(FILE_MAGIC);
    let last_chunk = chunk_count.saturating_sub(1) as u64;
    header[16..24].copy_from_slice(&last_chunk.to_le_bytes());
    header[24..32].copy_from_slice(&next_record_id.to_le_bytes());
    header[32..36].copy_from_slice(&128u32.to_le_bytes());
    header[36..38].copy_from_slice(&1u16.to_le_bytes());
    header[38..40].copy_from_slice(&3u16.to_le_bytes());
    header[40..42].copy_from_slice(&(EVTX_FILE_HEADER_SIZE as u16).to_le_bytes());
    let chunk_count = u16::try_from(chunk_count).unwrap_or(u16::MAX);
    header[42..44].copy_from_slice(&chunk_count.to_le_bytes());
    // Dirty.
    header[120..124].copy_from_slice(&1u32.to_le_bytes());
    let checksum = crc32fast::hash(&header[..120]);
    header[124..128].copy_from_slice(&checksum.to_le_bytes());
    header
}

impl Read for Combined<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let position = self.position;
        if position >= self.len() || buf.is_empty() {
            return Ok(0);
        }
        if position < HEADER {
            let header = &self.header[position as usize..];
            let n = header.len().min(buf.len());
            buf[..n].copy_from_slice(&header[..n]);
            self.position += n as u64;
            return Ok(n);
        }
        let index = ((position - HEADER) / CHUNK) as usize;
        let within = (position - HEADER) % CHUNK;
        let n = buf.len().min((CHUNK - within) as usize);
        let buf = &mut buf[..n];
        match self.slots[index] {
            Slot::File { file, offset } => {
                let stream = self.streams[file]
                    .as_ref()
                    .expect("slots are made for files that are read");
                // The part of the chunk past the end of the file reads as zeros.
                let start = offset + within;
                let held = stream.len().saturating_sub(start).min(n as u64) as usize;
                stream.read_exact_at(start, &mut buf[..held])?;
                buf[held..].fill(0);
            }
            Slot::Carved(chunk) => {
                let carve = self
                    .carve
                    .as_deref_mut()
                    .expect("carved slots are made with a carve");
                carve.seek(SeekFrom::Start(HEADER + chunk * CHUNK + within))?;
                let mut done = 0;
                while done < n {
                    match carve.read(&mut buf[done..])? {
                        0 => break,
                        read => done += read,
                    }
                }
                buf[done..].fill(0);
            }
        }
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for Combined<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let position = match pos {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.len().checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid seek"))?;
        self.position = position;
        Ok(position)
    }
}

/// The log a record names: the `Computer` and `Channel` of its `System` element. `None` when
/// the record does not name both as text.
pub(crate) type LogKey = Option<(String, String)>;

/// Bits of [`Attribution::records`]: where copies of a record were found.
pub(crate) const IN_FILE: u8 = 1;
/// Carved inside the clusters of an allocated `.evtx` file.
pub(crate) const CARVED_IN_FILE: u8 = 2;
/// Carved anywhere else.
pub(crate) const CARVED_OUTSIDE: u8 = 4;

/// Which sources found each record.
#[derive(Default)]
pub(crate) struct Attribution {
    pub logs: Vec<LogKey>,
    /// For each record, by log index, ID, timestamp and render hash: where it was found.
    pub records: HashMap<RecordKey, u8>,
    /// Records read from each file, by index.
    pub file_records: Vec<u64>,
    /// Chunks of the joined file that could not be read.
    pub unreadable_chunks: u64,
    /// Records that could not be read or rendered.
    pub unreadable_records: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RecordKey {
    pub log: u32,
    id: u64,
    timestamp: i128,
    hash: [u64; 2],
}

/// Where the chunks of the carve came from in the image, to tell records carved inside the
/// clusters of an allocated `.evtx` file from the others.
pub(crate) struct CarveOrigins {
    /// Where each carved chunk starts in the image, by its number in the carve.
    chunk_offsets: Vec<u64>,
    /// Where each record found outside the carved chunks is, by the carve's chunk that holds
    /// it, its ID and its timestamp.
    lone: HashMap<(u64, u64, i128), u64>,
    /// The image bytes of allocated `.evtx` files, sorted and merged.
    allocated_files: Vec<Range<u64>>,
}

impl CarveOrigins {
    pub(crate) fn new(carve: &Carve, files: &[FoundFile]) -> Self {
        let lone = carve
            .lone_records()
            .iter()
            .filter_map(|r| {
                Some((
                    (r.chunk?, r.event_record_id, r.timestamp.as_nanosecond()),
                    r.offset,
                ))
            })
            .collect();
        let mut ranges: Vec<Range<u64>> = files
            .iter()
            .filter(|f| f.report.allocated)
            .flat_map(|f| f.extents.iter().cloned())
            .collect();
        ranges.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
        CarveOrigins {
            chunk_offsets: carve.chunk_offsets().to_vec(),
            lone,
            allocated_files: merged,
        }
    }

    fn in_allocated_file(&self, offset: u64) -> bool {
        let i = self.allocated_files.partition_point(|r| r.end <= offset);
        self.allocated_files
            .get(i)
            .is_some_and(|r| r.start <= offset)
    }

    /// The bit for a record in chunk `chunk` of the carve, where the carved chunks are
    /// `chunk_offsets`, and the chunks after them hold records found outside them.
    fn bit(&self, chunk: u64, id: u64, timestamp: i128) -> u8 {
        let offset = match self.chunk_offsets.get(chunk as usize) {
            Some(&offset) => Some(offset),
            None => self.lone.get(&(chunk, id, timestamp)).copied(),
        };
        match offset {
            Some(offset) if self.in_allocated_file(offset) => CARVED_IN_FILE,
            _ => CARVED_OUTSIDE,
        }
    }
}

/// The records of one chunk as a worker found them.
#[derive(Default)]
struct ChunkRecords {
    /// The chunk's number in the joined file; `None` when it could not be read.
    number: Option<u64>,
    /// The logs its records name, each once.
    logs: Vec<LogKey>,
    records: Vec<Found>,
    unreadable: u64,
}

/// One record as a worker found it.
struct Found {
    /// Its log, by index in [`ChunkRecords::logs`].
    log: u32,
    id: u64,
    timestamp: i128,
    hash: [u64; 2],
}

/// Reads every record of `combined` with `settings`, and notes which source found it.
pub(crate) fn attribute(
    combined: &mut Combined<'_>,
    settings: &ParserSettings,
    origins: Option<&CarveOrigins>,
    file_count: usize,
) -> evtx::err::Result<Attribution> {
    let slots = combined.slots.clone();
    let mut parser =
        EvtxParser::from_read_seek(&mut *combined)?.with_configuration(settings.clone());
    let chunk_settings = Arc::new(settings.clone());
    let key = std::hash::RandomState::new();

    // Chunks are read in order here, and parsed on rayon's threads.
    let chunks: Vec<ChunkRecords> = parser
        .chunks()
        .par_bridge()
        .map(|chunk| match chunk {
            Ok(mut data) => read_chunk(&mut data, &chunk_settings, &key),
            Err(err) => {
                warn!("a chunk can't be read: {err}");
                ChunkRecords::default()
            }
        })
        .collect();

    let mut attribution = Attribution {
        file_records: vec![0; file_count],
        ..Default::default()
    };
    let mut log_index: HashMap<LogKey, u32> = HashMap::new();
    for chunk in chunks {
        let Some(slot) = chunk.number.and_then(|n| slots.get(n as usize)) else {
            attribution.unreadable_chunks += 1;
            continue;
        };
        attribution.unreadable_records += chunk.unreadable;
        let logs: Vec<u32> = chunk
            .logs
            .into_iter()
            .map(|log| {
                let next = attribution.logs.len() as u32;
                *log_index.entry(log.clone()).or_insert_with(|| {
                    attribution.logs.push(log);
                    next
                })
            })
            .collect();
        for found in chunk.records {
            let bit = match *slot {
                Slot::File { file, .. } => {
                    attribution.file_records[file] += 1;
                    IN_FILE
                }
                Slot::Carved(chunk) => origins
                    .map(|o| o.bit(chunk, found.id, found.timestamp))
                    .unwrap_or(CARVED_OUTSIDE),
            };
            let key = RecordKey {
                log: logs[found.log as usize],
                id: found.id,
                timestamp: found.timestamp,
                hash: found.hash,
            };
            *attribution.records.entry(key).or_default() |= bit;
        }
    }
    Ok(attribution)
}

/// The records of one chunk that the parser gives, and how many it could not read. A record
/// from the chunk's slack that does not render is noise, and is not counted, as the parser
/// does not give it.
fn read_chunk(
    data: &mut evtx::EvtxChunkData,
    settings: &Arc<ParserSettings>,
    key: &std::hash::RandomState,
) -> ChunkRecords {
    let mut out = ChunkRecords {
        number: data.number,
        ..Default::default()
    };
    let mut chunk = match data.parse(Arc::clone(settings)) {
        Ok(chunk) => chunk,
        Err(err) => {
            debug!("chunk {:?} can't be parsed: {err}", out.number);
            out.number = None;
            return out;
        }
    };
    let mut logs: HashMap<LogKey, u32> = HashMap::new();
    for record in chunk.iter() {
        let record = match record {
            Ok(record) => record,
            Err(err) => {
                debug!("a record can't be read: {err}");
                out.unreadable += 1;
                continue;
            }
        };
        let recovered = record.recovered;
        let id = record.event_record_id;
        let timestamp = record.timestamp.as_nanosecond();
        match record.into_xml_bytes() {
            Ok(xml) => {
                let next = out.logs.len() as u32;
                let log = *logs.entry(log_of(&xml.data)).or_insert_with_key(|log| {
                    out.logs.push(log.clone());
                    next
                });
                out.records.push(Found {
                    log,
                    id,
                    timestamp,
                    hash: render_hash(key, &xml.data),
                });
            }
            Err(err) if !recovered => {
                debug!("record {id} can't be rendered: {err}");
                out.unreadable += 1;
            }
            Err(_) => {}
        }
    }
    out
}

/// A record's XML, hashed with SipHash under a key chosen for each run, twice: 128 bits, as
/// `evtx::rebuild` compares copies.
fn render_hash(key: &std::hash::RandomState, xml: &[u8]) -> [u64; 2] {
    [0u8, 1].map(|domain| {
        let mut hasher = key.build_hasher();
        hasher.write_u8(domain);
        hasher.write(xml);
        hasher.finish()
    })
}

/// The text of the `Computer` and `Channel` elements in the `System` element of a record's
/// XML. `None` when either is missing or holds anything but text.
fn log_of(xml: &[u8]) -> LogKey {
    let xml = std::str::from_utf8(xml).ok()?;
    let system_start = xml.find("<System>")?;
    let system_end = system_start + xml[system_start..].find("</System>")?;
    let system = &xml[system_start..system_end];
    let text_of = |name: &str| -> Option<String> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let start = system.find(&open)? + open.len();
        let len = system[start..].find(&close)?;
        let text = &system[start..start + len];
        (!text.contains('<')).then(|| unescape(text))
    };
    Some((text_of("Computer")?, text_of("Channel")?))
}

/// Undoes the escaping of XML text.
fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Writes the logs of `combined` into `sink`.
pub(crate) fn rebuild(
    combined: &mut Combined<'_>,
    settings: &ParserSettings,
    sink: &mut DirectorySink,
) -> Result<RebuildReport, evtx::rebuild::RebuildError> {
    combined.position = 0;
    evtx::rebuild::rebuild(&mut *combined, settings, sink)
}

/// The rebuild report as JSON, without each log's `sources`, which can't tell the sources
/// apart here (see the [module docs](self)).
pub(crate) fn rebuild_report_json(report: &RebuildReport) -> serde_json::Value {
    let mut json = report.to_json();
    if let Some(logs) = json.get_mut("logs").and_then(|l| l.as_array_mut()) {
        for log in logs {
            if let Some(log) = log.as_object_mut() {
                log.remove("sources");
            }
        }
    }
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_of_reads_computer_and_channel_of_system() {
        let xml = br#"<?xml version="1.0"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="x"/>
    <Channel>Microsoft-Windows-A&amp;B/Operational</Channel>
    <Computer>WIN-&lt;1&gt;</Computer>
  </System>
  <EventData><Data Name="Channel">no</Data></EventData>
</Event>"#;
        assert_eq!(
            log_of(xml),
            Some((
                "WIN-<1>".to_string(),
                "Microsoft-Windows-A&B/Operational".to_string()
            ))
        );
        assert_eq!(
            log_of(b"<Event><System><Channel>x</Channel></System></Event>"),
            None
        );
        assert_eq!(
            log_of(
                b"<Event><System><Channel><a/></Channel><Computer>c</Computer></System></Event>"
            ),
            None
        );
    }

    #[test]
    fn the_file_header_reads_as_one() {
        let header = file_header(70_000, 42);
        let parsed = evtx::EvtxFileHeader::from_stream(&mut io::Cursor::new(&header)).unwrap();
        assert!(parsed.validate_checksum());
        assert_eq!(parsed.chunk_count, u16::MAX);
        assert_eq!(parsed.next_record_id, 42);
    }
}
