use serde::Serialize;

// adapted from https://github.com/rkapl/ntfs-reclaim/blob/a68e87b21c12631311fc3f279f5b03bd8f23d57b/src/data_runs.rs
// original didn't support sparse clusters

#[derive(Serialize, Debug, Copy, Clone, Eq, PartialEq)]
pub enum RunType {
    Standard,
    Sparse,
}

#[derive(Serialize, Debug, Copy, Clone, Eq, PartialEq)]
pub struct DataRun {
    pub lcn_offset: u64,
    pub lcn_length: u64,
    pub run_type: RunType,
}

fn decode_run_value<T: Iterator<Item = u8>>(it: &mut T, bytes: u8) -> Option<u64> {
    if bytes == 0 {
        return Some(0);
    }
    let mut acc = 0u64;
    for _ in 0..bytes {
        let v = it.next()?;
        acc = (acc >> 8) | ((v as u64) << 56);
    }
    acc >>= (8 - bytes) * 8;
    Some(acc)
}

fn decode_run_svalue<T: Iterator<Item = u8>>(it: &mut T, bytes: u8) -> Option<i64> {
    let mut acc = decode_run_value(it, bytes)? as i64;
    // sign extend
    acc <<= (8 - bytes) * 8;
    acc >>= (8 - bytes) * 8;
    Some(acc)
}

pub fn decode_data_runs(runs: &[u8]) -> Option<Vec<DataRun>> {
    let mut it = runs.iter().copied();
    let mut out: Vec<DataRun> = Vec::new();
    // Offsets are relative to the LCN of the previous *allocated* run, or to LCN 0 for the first
    // one; sparse runs don't move it.
    let mut base_lcn: i64 = 0;

    loop {
        let h = it.next()?;
        if h == 0 {
            break;
        }
        let offset_size = (h & 0xF0) >> 4;
        let length_size = h & 0x0F;
        // Every run has a length, a zero-sized length field is malformed.
        if offset_size > 8 || length_size == 0 || length_size > 8 {
            return None;
        }
        let length = decode_run_value(&mut it, length_size)?;
        // offset_size of 0 == sparse cluster
        let (abs_offset, run_type) = if offset_size != 0 {
            // The first offset is signed too, so LCN 255 takes two bytes (`21 01 ff 00`).
            base_lcn = base_lcn.checked_add(decode_run_svalue(&mut it, offset_size)?)?;
            // A run that starts before the volume is malformed.
            (u64::try_from(base_lcn).ok()?, RunType::Standard)
        } else {
            (0, RunType::Sparse)
        };
        out.push(DataRun {
            lcn_offset: abs_offset,
            lcn_length: length,
            run_type,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_value_decode() {
        assert_eq!(
            decode_run_value(&mut vec![0x34, 0x56].into_iter(), 2),
            Some(0x5634)
        );
        assert_eq!(
            decode_run_svalue(&mut vec![0xE0].into_iter(), 1),
            Some(-0x20)
        );
        assert_eq!(decode_run_svalue(&mut vec![0xE0].into_iter(), 2), None);
    }

    #[test]
    fn test_zero_length_size_is_rejected() {
        // Found by fuzzing: a length nibble of 0 used to shift by 64.
        assert_eq!(decode_data_runs(&[0x50, 0x00]), None);
        assert_eq!(decode_run_value(&mut std::iter::empty(), 0), Some(0));
    }

    #[test]
    fn test_lcn_overflow_is_rejected() {
        // First run at i64::MAX, second run +1.
        let runs = [
            0x81, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x11, 0x01, 0x01, 0x00,
        ];
        assert_eq!(decode_data_runs(&runs), None);
    }

    #[test]
    fn a_run_before_the_first_cluster_is_rejected() {
        // The first run at -1, alone and after a sparse run.
        assert_eq!(decode_data_runs(&[0x11, 0x01, 0xFF, 0x00]), None);
        assert_eq!(
            decode_data_runs(&[0x01, 0x04, 0x11, 0x01, 0xFF, 0x00]),
            None
        );
        // The first run at 0x10, the second one 0x11 clusters before it.
        assert_eq!(
            decode_data_runs(&[0x11, 0x01, 0x10, 0x11, 0x01, 0xEF, 0x00]),
            None
        );
    }

    #[test]
    fn the_first_offset_is_signed() {
        let decoded = decode_data_runs(&[0x21, 0x01, 0xFF, 0x00, 0x00]).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].lcn_offset, 0xFF);
    }

    #[test]
    fn test_sparse_run_does_not_reset_lcn_base() {
        // 1 cluster at 0x1000, 1 sparse cluster, 1 cluster at +0x100.
        let runs = [
            0x21, 0x01, 0x00, 0x10, 0x01, 0x01, 0x21, 0x01, 0x00, 0x01, 0x00,
        ];
        let decoded = decode_data_runs(&runs).unwrap();
        let lcns: Vec<(u64, RunType)> =
            decoded.iter().map(|r| (r.lcn_offset, r.run_type)).collect();
        assert_eq!(
            lcns,
            vec![
                (0x1000, RunType::Standard),
                (0, RunType::Sparse),
                (0x1100, RunType::Standard),
            ]
        );
    }
}
