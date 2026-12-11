//! Byte-level helpers shared by the VHD and VHDX readers.

use std::fmt;
use std::hash::Hash;
use std::sync::Mutex;

use forensic_image::Result;
use lru::LruCache;

/// Returns the cached value for `key`, or loads, caches and returns it.
pub(crate) fn cached<K: Hash + Eq, V: Clone>(
    cache: &Mutex<LruCache<K, V>>,
    key: K,
    load: impl FnOnce() -> Result<V>,
) -> Result<V> {
    if let Some(v) = cache.lock().expect("poisoned").get(&key) {
        return Ok(v.clone());
    }
    let v = load()?;
    cache.lock().expect("poisoned").put(key, v.clone());
    Ok(v)
}

pub(crate) fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub(crate) fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
pub(crate) fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}
pub(crate) fn be_u32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
pub(crate) fn be_u64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// A GUID as VHDX stores it: the first three fields little-endian, the last eight bytes in order.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Guid(pub [u8; 16]);

impl Guid {
    pub(crate) const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Guid([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }

    pub(crate) fn read(b: &[u8], at: usize) -> Self {
        Guid(b[at..at + 16].try_into().expect("16 bytes"))
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            le_u32(b, 0),
            le_u16(b, 4),
            le_u16(b, 6),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Decodes UTF-16 code units, up to the first NUL. Unpaired surrogates become U+FFFD.
pub(crate) fn utf16(units: impl Iterator<Item = u16>) -> String {
    char::decode_utf16(units.take_while(|&u| u != 0))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

pub(crate) fn utf16_le(b: &[u8]) -> String {
    utf16(b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)))
}

pub(crate) fn utf16_be(b: &[u8]) -> String {
    utf16(b.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)))
}

/// Continues a CRC-32C (Castagnoli), as VHDX uses for its headers, region tables and log
/// entries, over `data`. Start with `!0` and complement the result.
fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0x82F6_3B78
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    for &b in data {
        crc = TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Checks the CRC-32C of `data` with its 4-byte checksum field at `at` taken as zero.
pub(crate) fn crc32c_matches(data: &[u8], at: usize) -> bool {
    let crc = crc32c_update(!0, &data[..at]);
    let crc = crc32c_update(crc, &[0; 4]);
    !crc32c_update(crc, &data[at + 4..]) == le_u32(data, at)
}

/// Splits `[start, start + len)` of a block into runs of sectors whose bit in `bitmap` is the
/// same, and calls `f(offset in the block, length, bit)` for each.
///
/// `msb_first` is VHD's bit order (the first sector is the high bit of byte 0); VHDX puts the
/// first sector in the low bit.
pub(crate) fn bitmap_runs(
    bitmap: &[u8],
    msb_first: bool,
    sector: u64,
    start: u64,
    len: u64,
    mut f: impl FnMut(u64, u64, bool) -> Result<()>,
) -> Result<()> {
    let bit = |s: u64| {
        let byte = bitmap[(s / 8) as usize];
        let shift = if msb_first { 7 - s % 8 } else { s % 8 };
        (byte >> shift) & 1 == 1
    };
    let end = start + len;
    let mut pos = start;
    while pos < end {
        let present = bit(pos / sector);
        let same_byte = if present { 0xff } else { 0x00 };
        let mut run_end = (pos / sector + 1) * sector;
        while run_end < end {
            let s = run_end / sector;
            // Whole bytes of the same bit are skipped eight sectors at a time.
            if s.is_multiple_of(8) && bitmap[(s / 8) as usize] == same_byte {
                run_end += 8 * sector;
            } else if bit(s) == present {
                run_end += sector;
            } else {
                break;
            }
        }
        let run_end = run_end.min(end);
        f(pos, run_end - pos, present)?;
        pos = run_end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_check_value() {
        assert_eq!(!crc32c_update(!0, b"123456789"), 0xE306_9283);
        let mut sealed = *b"ab\0\0\0\0cd";
        let crc = !crc32c_update(!0, &sealed);
        sealed[2..6].copy_from_slice(&crc.to_le_bytes());
        assert!(crc32c_matches(&sealed, 2));
        sealed[7] ^= 1;
        assert!(!crc32c_matches(&sealed, 2));
    }

    #[test]
    fn guid_display_matches_the_registry_form() {
        let g = Guid::new(
            0x2DC2_7766,
            0xF623,
            0x4200,
            [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
        );
        assert_eq!(g.to_string(), "{2dc27766-f623-4200-9d64-115e9bfd4a08}");
        assert_eq!(&g.0[..4], &[0x66, 0x77, 0xC2, 0x2D]);
    }

    #[test]
    fn bitmap_runs_split_on_changes() {
        let mut runs = Vec::new();
        // Sectors 0-3 present, 4-7 absent, 8 present (LSB first).
        bitmap_runs(&[0x0F, 0x01], false, 512, 100, 8 * 512, |o, l, p| {
            runs.push((o, l, p));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            runs,
            vec![(100, 1948, true), (2048, 2048, false), (4096, 100, true)]
        );

        runs.clear();
        bitmap_runs(&[0x80], true, 512, 0, 1024, |o, l, p| {
            runs.push((o, l, p));
            Ok(())
        })
        .unwrap();
        assert_eq!(runs, vec![(0, 512, true), (512, 512, false)]);

        // Whole bytes are skipped: sectors 0-2 absent, 3-26 present, 27-31 absent.
        runs.clear();
        bitmap_runs(
            &[0x1f, 0xff, 0xff, 0xe0],
            true,
            512,
            0,
            32 * 512,
            |o, l, p| {
                runs.push((o / 512, l / 512, p));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(runs, vec![(0, 3, false), (3, 24, true), (27, 5, false)]);
    }

    #[test]
    fn utf16_stops_at_nul_and_replaces_lone_surrogates() {
        assert_eq!(utf16_le(&[b'a', 0, 0, 0, b'b', 0]), "a");
        assert_eq!(utf16_be(&[0xd8, 0, 0, b'b']), "\u{fffd}b");
    }
}
