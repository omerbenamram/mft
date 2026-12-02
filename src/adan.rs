use crate::attribute::header::ResidentialHeader;

use crate::attribute::{FileAttributeFlags, MftAttributeType};
use crate::{MftAttribute, MftEntry, MftParser};

use serde::Serialize;
use crate::entry::EntryFlags;
use jiff::Timestamp;
use std::io::{Read, Seek};
use std::path::PathBuf;

/// Used for ADAN JSONL output.
#[derive(Serialize, Clone)]
#[serde(rename_all = "PascalCase")]
pub struct FlatMftEntryWithName {
    pub signature: String,

    pub entry_id: u64,
    pub sequence: u16,
    pub f_n_parent_mft_sequence: Option<u16>,
    pub f_n_parent_mft_id: Option<u64>,
    pub s_i_usn: Option<u64>,

    pub base_entry_id: u64,
    pub base_entry_sequence: u16,

    pub hard_link_count: u16,
    pub flags: EntryFlags,

    /// The size of the file, in bytes.
    pub used_entry_size: u32,
    pub total_entry_size: u32,

    /// The size of the file, if available, from the X80 attribute.
    /// Will be 0 if no $DATA attribute is found.
    pub file_size: u64,

    /// Indicates whether the record is a directory.
    pub is_a_directory: bool,
    /// Indicates whether the record has the `ALLOCATED` bit turned off.
    pub is_deleted: bool,

    /// Indicates whether the record has alternate data streams.
    pub has_alternate_data_streams: bool,
    /// Indicates whether an unnamed $DATA stream is resident (inline bytes in this MFT record).
    pub has_resident_data: bool,
    pub ads_name: Option<String>,
    pub ads_data: Option<String>,
    #[serde(
        rename = "@timestamp",
        serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat"
    )]
    pub at_timestamp: Option<Timestamp>,
    pub action: String,

    /// All of these fields are present for entries that have an 0x10 attribute.
    pub s_i_flags: Option<FileAttributeFlags>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub s_i_last_modified: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub s_i_last_access: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub s_i_birth: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub s_i_mft_changed: Option<Timestamp>,
    /// All of these fields are present for entries that have an 0x30 attribute.
    pub f_n_flags: Option<FileAttributeFlags>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub f_n_last_modified: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub f_n_last_access: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub f_n_birth: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_option_timestamp_chrono_compat")]
    pub f_n_mft_changed: Option<Timestamp>,
    #[serde(serialize_with = "crate::utils::serialize_path_with_backslashes")]
    pub full_path: PathBuf,
}

impl FlatMftEntryWithName {
    pub fn from_entry(
        entry: &MftEntry,
        parser: &mut MftParser<impl Read + Seek>,
    ) -> Vec<FlatMftEntryWithName> {
        let entry_attributes: Vec<MftAttribute> = entry
            .iter_attributes_matching(Some(vec![
                MftAttributeType::FileName,
                MftAttributeType::StandardInformation,
                MftAttributeType::DATA,
            ]))
            .filter_map(Result::ok)
            .collect();

        let file_name = entry.find_best_name_attribute();

        let standard_info = entry_attributes
            .iter()
            .find(|a| a.header.type_code == MftAttributeType::StandardInformation)
            .and_then(|a| a.data.as_standard_info())
            .cloned();

        let data_attr = entry_attributes
            .iter()
            .find(|a| a.header.type_code == MftAttributeType::DATA);

        let file_size = match data_attr {
            Some(attr) => match &attr.header.residential_header {
                ResidentialHeader::Resident(r) => u64::from(r.data_size),
                ResidentialHeader::NonResident(nr) => nr.file_size,
            },
            _ => 0,
        };

        let ads_attr = entry_attributes
            .iter()
            .find(|a| a.header.type_code == MftAttributeType::DATA && !a.header.name.is_empty());
        let has_ads = ads_attr.is_some();
        let has_resident_data = entry_attributes.iter().any(|a| {
            a.header.type_code == MftAttributeType::DATA
                && a.header.name.is_empty()
                && matches!(a.header.residential_header, ResidentialHeader::Resident(_))
        });
        let ads_name = ads_attr.map(|a| a.header.name.to_utf8_string());
        let ads_data = ads_attr
            .and_then(|a| a.data.as_data())
            .map(|d| {
                if ads_name.as_deref() == Some("Zone.Identifier") {
                    String::from_utf8_lossy(d.data()).into_owned()
                } else {
                    crate::utils::to_hex_string(d.data())
                }
            });

        // Default all 8 FN/SI timestamps to Unix epoch when the source attribute is missing.
        let epoch = Timestamp::new(0, 0).expect("unix epoch should be valid");
        let s_i_last_modified = standard_info.as_ref().map(|i| i.modified).or(Some(epoch.clone()));
        let s_i_birth = standard_info.as_ref().map(|i| i.created).or(Some(epoch.clone()));
        let s_i_mft_changed = standard_info
            .as_ref()
            .map(|i| i.mft_modified)
            .or(Some(epoch.clone()));
        let s_i_last_access = standard_info.as_ref().map(|i| i.accessed).or(Some(epoch.clone()));
        let f_n_last_modified = file_name.as_ref().map(|i| i.modified).or(Some(epoch.clone()));
        let f_n_birth = file_name.as_ref().map(|i| i.created).or(Some(epoch.clone()));
        let f_n_mft_changed = file_name
            .as_ref()
            .map(|i| i.mft_modified)
            .or(Some(epoch.clone()));
        let f_n_last_access = file_name.as_ref().map(|i| i.accessed).or(Some(epoch));

        let base_entry = FlatMftEntryWithName {
            entry_id: entry.header.record_number,
            signature: String::from_utf8(entry.header.signature.to_ascii_uppercase())
                .expect("It should be either FILE or BAAD (valid utf-8)"),
            sequence: entry.header.sequence,
            hard_link_count: entry.header.hard_link_count,
            flags: entry.header.flags.clone(),
            used_entry_size: entry.header.used_entry_size,
            total_entry_size: entry.header.total_entry_size,
            base_entry_id: entry.header.base_reference.entry,
            base_entry_sequence: entry.header.base_reference.sequence,
            is_a_directory: entry.is_dir(),
            is_deleted: !entry.header.flags.contains(EntryFlags::ALLOCATED),
            has_alternate_data_streams: has_ads,
            has_resident_data,
            ads_name,
            ads_data,
            at_timestamp: None,
            action: String::new(),
            s_i_flags: standard_info.as_ref().map(|i| i.file_flags.clone()),
            s_i_last_modified,
            s_i_last_access,
            s_i_birth,
            s_i_mft_changed,
            s_i_usn: standard_info.as_ref().map(|i| i.usn),
            f_n_flags: file_name.as_ref().map(|i| i.flags.clone()),
            f_n_last_modified,
            f_n_last_access,
            f_n_birth,
            f_n_mft_changed,
            f_n_parent_mft_id: file_name.as_ref().map(|i| i.parent.entry),
            f_n_parent_mft_sequence: file_name.as_ref().map(|i| i.parent.sequence),
            file_size,
            full_path: parser
                .get_full_path_for_entry(entry)
                .expect("I/O Err")
                .unwrap_or_default(),
        };
        // emit rows for each different timestamp
        // get all timestamps for comparison and grouping, along with their source action
        let timestamp_sources = [
            (s_i_last_modified, "SI_M"),
            (s_i_birth, "SI_B"),
            (s_i_mft_changed, "SI_C"),
            (s_i_last_access, "SI_A"),
            (f_n_last_modified, "FN_M"),
            (f_n_birth, "FN_B"),
            (f_n_mft_changed, "FN_C"),
            (f_n_last_access, "FN_A"),
        ];
        // extract different timestamps and set their actions
        let mut grouped_timestamps: Vec<(Timestamp, Vec<&'static str>)> = Vec::new();
        for (timestamp, action) in timestamp_sources {
            if let Some(timestamp) = timestamp {
                if let Some((_, actions)) = grouped_timestamps
                    .iter_mut()
                    .find(|(existing_timestamp, _)| *existing_timestamp == timestamp)
                {
                    actions.push(action);
                } else {
                    grouped_timestamps.push((timestamp, vec![action]));
                }
            }
        }
        // create a row for each unique timestamp, set the @timestamp and the action field 
        let mut rows = Vec::with_capacity(grouped_timestamps.len());
        for (timestamp, actions) in grouped_timestamps {
            let mut row = base_entry.clone();
            row.at_timestamp = Some(timestamp);
            row.action = if actions.len() == 1 {
                actions[0].to_string()
            } else {
                String::from("var")
            };
            rows.push(row);
        }

        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads a sample entry and replaces its timestamps with Unix seconds.
    ///
    /// `si` sets the Standard Information timestamps; `filenames` sets the File
    /// Name timestamps. Both arrays use birth, modified, MFT changed, accessed order.
    /// Returns the modified entry and its in-memory parser.
    fn entry_with_timestamps(si: [u64; 4], filenames: [u64; 4]) -> (MftEntry, MftParser<std::io::Cursor<Vec<u8>>>) {
        let mut parser = MftParser::from_buffer(
            include_bytes!("../samples/entry_single_file").to_vec(),
        )
        .unwrap();
        let mut entry = parser.get_entry(0).unwrap();
        let attributes: Vec<_> = entry
            .iter_attributes()
            .map(Result::unwrap)
            .filter_map(|attr| {
                let timestamps = match attr.header.type_code {
                    MftAttributeType::StandardInformation => si,
                    MftAttributeType::FileName => filenames,
                    _ => return None,
                };
                let ResidentialHeader::Resident(resident) = attr.header.residential_header else {
                    panic!("timestamp attribute must be resident");
                };
                let offset = attr.header.start_offset as usize
                    + usize::from(resident.data_offset)
                    + if attr.header.type_code == MftAttributeType::FileName {
                        8
                    } else {
                        0
                    };
                Some((offset, timestamps))
            })
            .collect();
        assert!(attributes.len() >= 2);
        for (offset, timestamps) in attributes {
            for (index, seconds) in timestamps.into_iter().enumerate() {
                let filetime = (11_644_473_600 + seconds) * 10_000_000;
                let start = offset + index * 8;
                entry.data[start..start + 8].copy_from_slice(&filetime.to_le_bytes());
            }
        }
        (entry, parser)
    }

    #[test]
    fn grouped_timestamps_serialize_all_matching_actions() {
        let (entry, mut parser) =
            entry_with_timestamps([1, 2, 3, 4], [1, 5, 2, 6]);
        let rows = FlatMftEntryWithName::from_entry(&entry, &mut parser);
        let actual: Vec<_> = rows
            .iter()
            .map(|row| {
                let json = serde_json::to_value(row).unwrap();
                (
                    row.at_timestamp.unwrap().as_second(),
                    json["Action"].as_str().unwrap().to_owned(),
                )
            })
            .collect();

        assert_eq!(
            actual,
            [
                (2, "SI_M,FN_C".to_owned()),
                (1, "SI_B,FN_B".to_owned()),
                (3, "SI_C".to_owned()),
                (4, "SI_A".to_owned()),
                (5, "FN_M".to_owned()),
                (6, "FN_A".to_owned()),
            ]
        );
    }

    #[test]
    fn all_equal_timestamps_include_all_actions() {
        let (entry, mut parser) = entry_with_timestamps([1; 4], [1; 4]);
        let rows = FlatMftEntryWithName::from_entry(&entry, &mut parser);

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].at_timestamp.unwrap().as_second(), 1);
        assert_eq!(
            rows[0].action,
            "SI_M,SI_B,SI_C,SI_A,FN_M,FN_B,FN_C,FN_A"
        );
    }
}
