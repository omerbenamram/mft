use std::path::PathBuf;

pub fn mft_sample() -> PathBuf {
    PathBuf::from(file!())
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("samples")
        .join("MFT")
}

/// Protects `record` as NTFS does before it writes one: the update sequence number `usn` goes into
/// the array at `usa_offset` and over the last two bytes of each 512-byte sector, which move into
/// the array after the number. The record's header gives the offset and the size of the array.
pub fn apply_update_sequence(record: &mut [u8], usa_offset: usize, usn: u16) {
    record[usa_offset..usa_offset + 2].copy_from_slice(&usn.to_le_bytes());
    for sector in 0..record.len() / 512 {
        let end = (sector + 1) * 512;
        record.copy_within(end - 2..end, usa_offset + 2 + 2 * sector);
        record[end - 2..end].copy_from_slice(&usn.to_le_bytes());
    }
}
