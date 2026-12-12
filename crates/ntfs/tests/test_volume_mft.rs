use ntfs::image::{AffImage, EwfImage};
use ntfs::ntfs::Volume;
use std::sync::Arc;

mod common;

use common::synth::{
    ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME, MFT_LCN, MFT_RECORD_SIZE, NonResident, Record,
    Run, SynthVolume, attribute_list_entry, file_name_value, resident_attr,
};

fn assert_volume_can_read_mft_entry0(volume: &Volume) {
    assert_eq!(volume.header.bytes_per_sector, 512);
    assert!(volume.header.cluster_size > 0);
    assert!(volume.header.mft_entry_size > 0);

    let entry0 = volume.read_mft_entry(0).unwrap();
    assert!(entry0.header.is_valid());
    assert_eq!(entry0.header.record_number, 0);
}

#[test]
fn test_volume_from_aff_gen0_reads_mft_entry0() {
    let path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&path) {
        return;
    }
    let img = AffImage::open(path).unwrap();
    let volume = Volume::open(Arc::new(img), 0).unwrap();
    assert_volume_can_read_mft_entry0(&volume);
}

#[test]
fn test_volume_from_ewf_gen0_reads_mft_entry0() {
    let path = common::ntfs_fixture_path("ntfs1-gen0.E01");
    if !common::ensure_fixture(&path) {
        return;
    }
    let img = EwfImage::open(path).unwrap();
    let volume = Volume::open(Arc::new(img), 0).unwrap();
    assert_volume_can_read_mft_entry0(&volume);
}

/// Records in the `$MFT`, and how many of them the first `$DATA` extent of record 0 maps.
const SPLIT_MFT_RECORDS: u64 = 64;
const SPLIT_MFT_FIRST_EXTENT_RECORDS: u64 = 16;
/// The extension record of `$MFT` that holds its second `$DATA` extent.
const SPLIT_MFT_EXTENSION: u64 = 1;
/// A file whose record lies in the second extent.
const SPLIT_MFT_FILE: u64 = 40;

/// Builds a volume whose `$MFT` `$DATA` is split by an `$ATTRIBUTE_LIST` into two extents: VCNs
/// 0-31 in record 0 and the rest in extension record 1, as Windows does once `$MFT` is too
/// fragmented for one record. `second_extent_in` is the record the list names for the second
/// extent.
fn split_mft_volume(second_extent_in: u64) -> SynthVolume {
    let clusters_per_record = (MFT_RECORD_SIZE / common::synth::CLUSTER_SIZE) as u64;
    let first_clusters = SPLIT_MFT_FIRST_EXTENT_RECORDS * clusters_per_record;
    let all_clusters = SPLIT_MFT_RECORDS * clusters_per_record;
    let mft_size = SPLIT_MFT_RECORDS * MFT_RECORD_SIZE as u64;

    let mut vol = SynthVolume::new(400, SPLIT_MFT_RECORDS);
    let mut list = Vec::new();
    list.extend(attribute_list_entry(ATTR_DATA, "", 0, 0, 1));
    list.extend(attribute_list_entry(
        ATTR_DATA,
        "",
        first_clusters,
        second_extent_in,
        1,
    ));
    vol.set_record(
        0,
        Record::file()
            .attr(resident_attr(ATTR_ATTRIBUTE_LIST, "", 2, &list))
            .attr(
                NonResident {
                    allocated_size: mft_size,
                    ..NonResident::data(
                        1,
                        mft_size,
                        &[Run::Data {
                            lcn: MFT_LCN as i64,
                            len: first_clusters,
                        }],
                    )
                }
                .build(),
            ),
    );
    vol.set_record(
        SPLIT_MFT_EXTENSION,
        Record::extension_of(0).attr(
            NonResident {
                vcn_first: first_clusters,
                vcn_last: all_clusters - 1,
                ..NonResident::data(
                    1,
                    mft_size,
                    &[Run::Data {
                        lcn: (MFT_LCN + first_clusters) as i64,
                        len: all_clusters - first_clusters,
                    }],
                )
            }
            .build(),
        ),
    );
    vol.set_record(
        SPLIT_MFT_FILE,
        Record::file().attr(resident_attr(
            ATTR_FILE_NAME,
            "",
            0,
            &file_name_value(5, "far.txt"),
        )),
    );
    vol
}

#[test]
fn mft_records_past_the_first_extent_are_read_through_the_attribute_list() {
    let volume = split_mft_volume(SPLIT_MFT_EXTENSION).into_volume();

    assert_eq!(volume.mft_record_capacity(), SPLIT_MFT_RECORDS);
    let entry = volume.read_mft_entry(SPLIT_MFT_FILE).unwrap();
    assert_eq!(entry.header.record_number, SPLIT_MFT_FILE);
    assert!(entry.header.is_valid());
}

#[test]
fn mft_attribute_list_naming_a_record_without_the_extent_keeps_the_first_extent() {
    // The list names record 2, which is empty: the volume still opens, with the records that the
    // first extent maps.
    let volume = split_mft_volume(2).into_volume();

    assert_eq!(volume.mft_record_capacity(), SPLIT_MFT_FIRST_EXTENT_RECORDS);
    assert!(volume.read_mft_entry(SPLIT_MFT_FILE).is_err());
    assert!(
        volume
            .read_mft_entry(SPLIT_MFT_FIRST_EXTENT_RECORDS - 1)
            .is_ok()
    );
}
