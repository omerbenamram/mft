//! Builds VHDX and VHD files by the specifications, for tests that need structures qemu-img
//! does not write: differencing disks, sector bitmaps, logs that need replay, damage.

pub const MIB: usize = 1024 * 1024;
const KIB: usize = 1024;

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Writes the CRC-32C of `data` into its checksum field at `at`.
pub fn seal(data: &mut [u8], at: usize) {
    data[at..at + 4].fill(0);
    let crc = crc32c(data);
    data[at..at + 4].copy_from_slice(&crc.to_le_bytes());
}

pub fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let mut g = [0u8; 16];
    g[0..4].copy_from_slice(&d1.to_le_bytes());
    g[4..6].copy_from_slice(&d2.to_le_bytes());
    g[6..8].copy_from_slice(&d3.to_le_bytes());
    g[8..].copy_from_slice(&d4);
    g
}

pub fn guid_string(g: &[u8; 16]) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}}}",
        u32::from_le_bytes(g[0..4].try_into().unwrap()),
        u16::from_le_bytes(g[4..6].try_into().unwrap()),
        u16::from_le_bytes(g[6..8].try_into().unwrap()),
        g[8],
        g[9],
        g[10..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// What a payload block of a built VHDX holds.
#[derive(Clone)]
pub enum Block {
    /// `PAYLOAD_BLOCK_FULLY_PRESENT` with this data.
    Full(Vec<u8>),
    /// `PAYLOAD_BLOCK_PARTIALLY_PRESENT` with this data; sector `i` is present when `present(i)`.
    Partial(Vec<u8>, fn(usize) -> bool),
    /// Any other state, with no data.
    State(u64),
}

pub struct VhdxSpec {
    pub size: u64,
    pub block_size: usize,
    pub sector: usize,
    pub data_write_guid: [u8; 16],
    /// `(key, value)` pairs of the parent locator; a differencing disk when not empty.
    pub parent_locator: Vec<(String, String)>,
    pub blocks: Vec<Block>,
}

pub const HEADER_1: usize = 64 * KIB;
pub const LOG_OFFSET: usize = MIB;
pub const METADATA_OFFSET: usize = 2 * MIB;
pub const BAT_OFFSET: usize = 3 * MIB;
pub const PAYLOAD_OFFSET: usize = 4 * MIB;

/// Builds a VHDX: header section, a 1 MiB log, metadata, BAT, then payload and sector bitmap
/// blocks in that order.
pub fn vhdx(spec: &VhdxSpec) -> Vec<u8> {
    let mut f = vec![0u8; PAYLOAD_OFFSET];
    f[0..8].copy_from_slice(b"vhdxfile");
    for (i, at) in [HEADER_1, 2 * HEADER_1].into_iter().enumerate() {
        let h = &mut f[at..at + 4096];
        h[0..4].copy_from_slice(b"head");
        h[8..16].copy_from_slice(&(10 - i as u64).to_le_bytes());
        h[32..48].copy_from_slice(&spec.data_write_guid);
        h[66..68].copy_from_slice(&1u16.to_le_bytes());
        h[68..72].copy_from_slice(&(MIB as u32).to_le_bytes());
        h[72..80].copy_from_slice(&(LOG_OFFSET as u64).to_le_bytes());
        seal(h, 4);
    }
    let bat_guid = guid(
        0x2DC2_7766,
        0xF623,
        0x4200,
        [0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08],
    );
    let meta_guid = guid(
        0x8B7C_A206,
        0x4790,
        0x4B9A,
        [0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E],
    );
    for at in [192 * KIB, 256 * KIB] {
        let t = &mut f[at..at + 64 * KIB];
        t[0..4].copy_from_slice(b"regi");
        t[8..12].copy_from_slice(&2u32.to_le_bytes());
        for (i, (g, off)) in [(bat_guid, BAT_OFFSET), (meta_guid, METADATA_OFFSET)]
            .iter()
            .enumerate()
        {
            let e = &mut t[16 + 32 * i..48 + 32 * i];
            e[0..16].copy_from_slice(g);
            e[16..24].copy_from_slice(&(*off as u64).to_le_bytes());
            e[24..28].copy_from_slice(&(MIB as u32).to_le_bytes());
            e[28..32].copy_from_slice(&1u32.to_le_bytes());
        }
        seal(t, 4);
    }

    // Metadata.
    let has_parent = !spec.parent_locator.is_empty();
    let mut items: Vec<([u8; 16], Vec<u8>)> = vec![
        (
            guid(
                0xCAA1_6737,
                0xFA36,
                0x4D43,
                [0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B],
            ),
            [
                (spec.block_size as u32).to_le_bytes(),
                (if has_parent { 2u32 } else { 0 }).to_le_bytes(),
            ]
            .concat(),
        ),
        (
            guid(
                0x2FA5_4224,
                0xCD1B,
                0x4876,
                [0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8],
            ),
            spec.size.to_le_bytes().to_vec(),
        ),
        (
            guid(
                0xBECA_12AB,
                0xB2E6,
                0x4523,
                [0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46],
            ),
            vec![0x11; 16],
        ),
        (
            guid(
                0x8141_BF1D,
                0xA96F,
                0x4709,
                [0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F],
            ),
            (spec.sector as u32).to_le_bytes().to_vec(),
        ),
        (
            guid(
                0xCDA3_48C7,
                0x445D,
                0x4471,
                [0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56],
            ),
            4096u32.to_le_bytes().to_vec(),
        ),
    ];
    if has_parent {
        let mut loc = guid(
            0xB04A_EFB7,
            0xD19E,
            0x4A81,
            [0xB7, 0x89, 0x25, 0xB8, 0xE9, 0x44, 0x59, 0x13],
        )
        .to_vec();
        loc.extend_from_slice(&0u16.to_le_bytes());
        loc.extend_from_slice(&(spec.parent_locator.len() as u16).to_le_bytes());
        let mut strings = Vec::new();
        let base = 20 + 12 * spec.parent_locator.len();
        for (k, v) in &spec.parent_locator {
            let (k, v) = (utf16le(k), utf16le(v));
            let key_at = base + strings.len();
            strings.extend_from_slice(&k);
            let value_at = base + strings.len();
            strings.extend_from_slice(&v);
            loc.extend_from_slice(&(key_at as u32).to_le_bytes());
            loc.extend_from_slice(&(value_at as u32).to_le_bytes());
            loc.extend_from_slice(&(k.len() as u16).to_le_bytes());
            loc.extend_from_slice(&(v.len() as u16).to_le_bytes());
        }
        loc.extend_from_slice(&strings);
        items.push((
            guid(
                0xA8D3_5F2D,
                0xB30B,
                0x454D,
                [0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C],
            ),
            loc,
        ));
    }
    let m = &mut f[METADATA_OFFSET..METADATA_OFFSET + MIB];
    m[0..8].copy_from_slice(b"metadata");
    m[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
    let mut item_at = 64 * KIB;
    for (i, (g, data)) in items.iter().enumerate() {
        let e = &mut m[32 + 32 * i..64 + 32 * i];
        e[0..16].copy_from_slice(g);
        e[16..20].copy_from_slice(&(item_at as u32).to_le_bytes());
        e[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        e[24..28].copy_from_slice(&4u32.to_le_bytes());
        m[item_at..item_at + data.len()].copy_from_slice(data);
        item_at += data.len().div_ceil(8) * 8;
    }

    // BAT and blocks.
    let chunk_ratio = (1usize << 23) * spec.sector / spec.block_size;
    let payload_blocks = (spec.size as usize).div_ceil(spec.block_size);
    let entries = if has_parent {
        payload_blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
    } else {
        payload_blocks + payload_blocks.saturating_sub(1) / chunk_ratio
    };
    let mut bat = vec![0u64; entries];
    let bitmap_bytes = spec.block_size / spec.sector / 8;
    let mut bitmaps: Vec<Option<Vec<u8>>> = vec![None; payload_blocks.div_ceil(chunk_ratio)];
    for (b, block) in spec.blocks.iter().enumerate() {
        let index = b + b / chunk_ratio;
        match block {
            Block::State(state) => bat[index] = *state,
            Block::Full(data) | Block::Partial(data, _) => {
                let at = f.len();
                let mut data = data.clone();
                data.resize(spec.block_size, 0);
                f.extend_from_slice(&data);
                let state = if matches!(block, Block::Full(_)) {
                    6
                } else {
                    7
                };
                bat[index] = ((at / MIB) as u64) << 20 | state;
                if let Block::Partial(_, present) = block {
                    let chunk = b / chunk_ratio;
                    let bm = bitmaps[chunk].get_or_insert_with(|| vec![0u8; MIB]);
                    for s in 0..spec.block_size / spec.sector {
                        if present(s) {
                            let bit = (b % chunk_ratio) * bitmap_bytes * 8 + s;
                            bm[bit / 8] |= 1 << (bit % 8);
                        }
                    }
                }
            }
        }
    }
    for (chunk, bm) in bitmaps.into_iter().enumerate() {
        if let Some(bm) = bm {
            let at = f.len();
            f.extend_from_slice(&bm);
            bat[chunk * (chunk_ratio + 1) + chunk_ratio] = ((at / MIB) as u64) << 20 | 6;
        }
    }
    for (i, e) in bat.iter().enumerate() {
        f[BAT_OFFSET + 8 * i..BAT_OFFSET + 8 * i + 8].copy_from_slice(&e.to_le_bytes());
    }
    f
}

/// A descriptor of a built log entry.
pub enum LogOp {
    Zero { offset: u64, length: u64 },
    Data { offset: u64, sector: Vec<u8> },
}

/// Builds one log entry ([MS-VHDX] 2.3.1).
pub fn log_entry(
    sequence: u64,
    tail: u32,
    log_guid: [u8; 16],
    flushed_file_offset: u64,
    last_file_offset: u64,
    ops: &[LogOp],
) -> Vec<u8> {
    let descriptor_sectors = (ops.len() + 2).div_ceil(128);
    let data_count = ops
        .iter()
        .filter(|o| matches!(o, LogOp::Data { .. }))
        .count();
    let mut e = vec![0u8; (descriptor_sectors + data_count) * 4096];
    let len = e.len();
    e[0..4].copy_from_slice(b"loge");
    e[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    e[12..16].copy_from_slice(&tail.to_le_bytes());
    e[16..24].copy_from_slice(&sequence.to_le_bytes());
    e[24..28].copy_from_slice(&(ops.len() as u32).to_le_bytes());
    e[32..48].copy_from_slice(&log_guid);
    e[48..56].copy_from_slice(&flushed_file_offset.to_le_bytes());
    e[56..64].copy_from_slice(&last_file_offset.to_le_bytes());
    let mut data_sector = descriptor_sectors;
    for (i, op) in ops.iter().enumerate() {
        let d = 64 + 32 * i;
        match op {
            LogOp::Zero { offset, length } => {
                e[d..d + 4].copy_from_slice(b"zero");
                e[d + 8..d + 16].copy_from_slice(&length.to_le_bytes());
                e[d + 16..d + 24].copy_from_slice(&offset.to_le_bytes());
            }
            LogOp::Data { offset, sector } => {
                assert_eq!(sector.len(), 4096);
                e[d..d + 4].copy_from_slice(b"desc");
                e[d + 4..d + 8].copy_from_slice(&sector[4092..]);
                e[d + 8..d + 16].copy_from_slice(&sector[..8]);
                e[d + 16..d + 24].copy_from_slice(&offset.to_le_bytes());
                let s = data_sector * 4096;
                e[s..s + 4].copy_from_slice(b"data");
                e[s + 4..s + 8].copy_from_slice(&((sequence >> 32) as u32).to_le_bytes());
                e[s + 8..s + 4092].copy_from_slice(&sector[8..4092]);
                e[s + 4092..s + 4096].copy_from_slice(&(sequence as u32).to_le_bytes());
                data_sector += 1;
            }
        }
        e[d + 24..d + 32].copy_from_slice(&sequence.to_le_bytes());
    }
    seal(&mut e, 4);
    e
}

/// Sets the log GUID of the current header (the first one) of a built VHDX.
pub fn set_log_guid(f: &mut [u8], log_guid: [u8; 16]) {
    let h = &mut f[HEADER_1..HEADER_1 + 4096];
    h[48..64].copy_from_slice(&log_guid);
    seal(h, 4);
}

// ---- VHD ----

fn vhd_checksum(b: &[u8], at: usize) -> u32 {
    !b.iter()
        .enumerate()
        .filter(|(i, _)| !(at..at + 4).contains(i))
        .fold(0u32, |acc, (_, &x)| acc.wrapping_add(u32::from(x)))
}

pub fn vhd_footer(size: u64, disk_type: u32, data_offset: u64, unique_id: [u8; 16]) -> [u8; 512] {
    let mut f = [0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes());
    f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    f[16..24].copy_from_slice(&data_offset.to_be_bytes());
    f[28..32].copy_from_slice(b"win ");
    f[40..48].copy_from_slice(&size.to_be_bytes());
    f[48..56].copy_from_slice(&size.to_be_bytes());
    f[60..64].copy_from_slice(&disk_type.to_be_bytes());
    f[68..84].copy_from_slice(&unique_id);
    let c = vhd_checksum(&f, 64);
    f[64..68].copy_from_slice(&c.to_be_bytes());
    f
}

/// A block of a built dynamic or differencing VHD: `None` is unallocated; otherwise the data and
/// which sectors the bitmap marks present.
pub type VhdBlock = Option<(Vec<u8>, fn(usize) -> bool)>;

/// Builds a dynamic VHD (or a differencing one when `parent` is `Some((parent unique ID, W2ru
/// relative path))`) with blocks of `block_size` bytes.
pub fn vhd_dynamic(
    size: u64,
    block_size: usize,
    unique_id: [u8; 16],
    parent: Option<([u8; 16], &str)>,
    blocks: &[VhdBlock],
) -> Vec<u8> {
    let disk_type = if parent.is_some() { 4 } else { 3 };
    let footer = vhd_footer(size, disk_type, 512, unique_id);
    let entries = (size as usize).div_ceil(block_size);
    let bat_offset = 512 + 1024;
    let mut f = footer.to_vec();
    f.resize(bat_offset + (entries * 4).div_ceil(512) * 512, 0xff);
    let mut h = vec![0u8; 1024];
    h[0..8].copy_from_slice(b"cxsparse");
    h[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
    h[16..24].copy_from_slice(&(bat_offset as u64).to_be_bytes());
    h[24..28].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    h[28..32].copy_from_slice(&(entries as u32).to_be_bytes());
    h[32..36].copy_from_slice(&(block_size as u32).to_be_bytes());
    if let Some((pid, rel)) = parent {
        h[40..56].copy_from_slice(&pid);
        let name: Vec<u8> = "parent.vhd"
            .encode_utf16()
            .flat_map(|u| u.to_be_bytes())
            .collect();
        h[64..64 + name.len()].copy_from_slice(&name);
        let data = utf16le(rel);
        let at = f.len();
        f.extend_from_slice(&data);
        f.resize(f.len().div_ceil(512) * 512, 0);
        h[576..580].copy_from_slice(b"W2ru");
        h[580..584].copy_from_slice(&1u32.to_be_bytes());
        h[584..588].copy_from_slice(&(data.len() as u32).to_be_bytes());
        h[592..600].copy_from_slice(&(at as u64).to_be_bytes());
    }
    let c = vhd_checksum(&h, 36);
    h[36..40].copy_from_slice(&c.to_be_bytes());
    f[512..1536].copy_from_slice(&h);

    let bitmap_bytes = (block_size / 512 / 8).div_ceil(512) * 512;
    for (b, block) in blocks.iter().enumerate() {
        let Some((data, present)) = block else {
            continue;
        };
        let at = f.len();
        let mut bm = vec![0u8; bitmap_bytes];
        for s in 0..block_size / 512 {
            if present(s) {
                bm[s / 8] |= 0x80 >> (s % 8);
            }
        }
        f.extend_from_slice(&bm);
        let mut data = data.clone();
        data.resize(block_size, 0);
        f.extend_from_slice(&data);
        f[bat_offset + 4 * b..bat_offset + 4 * b + 4]
            .copy_from_slice(&((at / 512) as u32).to_be_bytes());
    }
    f.extend_from_slice(&footer);
    f
}
