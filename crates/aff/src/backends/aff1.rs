//! The framing of an AFF1 (`.aff`) file: a header, and then segments of a name, an `arg` and data.
//!
//! The whole file is loaded into memory. This keeps the logic simple and deterministic; it can be
//! switched to a file-backed reader later without changing the public API.

use crate::format;
use crate::{Error, Result};
use std::collections::HashMap;
use std::io;
use std::path::Path;

/// The segments of one AFF1 file, as they are stored. When a name occurs twice, the last one counts.
pub(crate) struct Aff1File {
    data: Vec<u8>,
    segments: HashMap<String, SegmentEntry>,
}

/// Where a file stores a segment.
#[derive(Clone, Copy)]
pub(crate) struct SegmentEntry {
    arg: u32,
    data_offset: usize,
    data_len: usize,
}

/// A segment as a file stores it, which can be encrypted.
#[derive(Clone, Copy)]
pub(crate) struct StoredSegment<'a> {
    pub(crate) arg: u32,
    pub(crate) data: &'a [u8],
}

impl Aff1File {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let data = std::fs::read(path)?;
        if !crate::probe(&data) {
            return Err(Error::InvalidFormat {
                message: "missing AFF1 header",
            });
        }

        let mut segments = HashMap::new();
        let mut cursor = format::AFF1_HEADER.len();
        while data[cursor..].starts_with(format::SEG_MAGIC) {
            let start = cursor;
            cursor += format::SEG_MAGIC.len();

            let name_len = read_u32_be(&data, &mut cursor)? as usize;
            let data_len = read_u32_be(&data, &mut cursor)? as usize;
            let arg = read_u32_be(&data, &mut cursor)?;

            let name =
                std::str::from_utf8(read_slice(&data, &mut cursor, name_len)?).map_err(|_| {
                    Error::InvalidData {
                        message: "non-utf8 segment name".to_string(),
                    }
                })?;
            let data_offset = cursor;
            read_slice(&data, &mut cursor, data_len)?;

            if read_slice(&data, &mut cursor, 4)? != format::SEG_TRAILER {
                return Err(Error::InvalidData {
                    message: "segment missing ATT\\0 trailer".to_string(),
                });
            }
            let seg_len = read_u32_be(&data, &mut cursor)? as usize;
            let expected = cursor - start;
            if seg_len != expected {
                return Err(Error::InvalidData {
                    message: format!("segment length mismatch: expected {expected}, got {seg_len}"),
                });
            }

            segments.insert(
                name.to_string(),
                SegmentEntry {
                    arg,
                    data_offset,
                    data_len,
                },
            );
        }

        Ok(Self { data, segments })
    }

    /// The names of the segments, in no particular order.
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        self.segments.keys().map(String::as_str)
    }

    /// The segments by their names, in no particular order.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, SegmentEntry)> {
        let entries = self.segments.iter();
        entries.map(|(name, &entry)| (name.as_str(), entry))
    }

    /// The segment at an entry of this file.
    pub(crate) fn stored(&self, entry: SegmentEntry) -> StoredSegment<'_> {
        StoredSegment {
            arg: entry.arg,
            data: &self.data[entry.data_offset..][..entry.data_len],
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<StoredSegment<'_>> {
        self.segments.get(name).map(|&entry| self.stored(entry))
    }
}

fn read_u32_be(data: &[u8], cursor: &mut usize) -> Result<u32> {
    let bytes = read_slice(data, cursor, 4)?;
    Ok(u32::from_be_bytes(bytes.try_into().expect("len=4")))
}

fn read_slice<'a>(data: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let slice = data[*cursor..]
        .get(..len)
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    *cursor += len;
    Ok(slice)
}
