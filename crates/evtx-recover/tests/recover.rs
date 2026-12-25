//! `recover` on the disk of `testdata/evtx-recover` (see `make_fixtures.sh` there), whose one
//! NTFS volume holds a fragmented log, a compressed one, a deleted one and one in one piece, and,
//! in free clusters outside any file, the chunk of a fifth log and a chunk of a sixth split in
//! two pieces.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use evtx_recover::{
    CutShort, Error, FileHeader, FileRead, FileReport, FileState, InputKind, NotRead, OnExisting,
    PlaceCounts, RECOVER_REPORT, RebuiltLog, RecoverOptions, Report, Storage, VolumeLocation,
    VolumeStatus, recover, recover_path,
};
use forensic_image::ReadAt;

#[allow(dead_code)]
#[path = "../../ntfs/tests/common/synth.rs"]
mod synth;

mod common;

use common::{VOLUME_OFFSET, sysmon_chunk, unpack, volume};
use synth::MemImage;

/// Where the chunk of the fifth log is in the volume.
const LANGUAGE_CHUNK: usize = 7 * 1024 * 1024 - 256 * 1024;

fn run(image: Vec<u8>, options: &RecoverOptions) -> (Report, tempfile::TempDir) {
    let out = tempfile::tempdir().unwrap();
    let report = recover(Arc::new(MemImage(image)), out.path(), options).unwrap();
    (report, out)
}

fn log<'a>(report: &'a Report, channel: &str, computer: &str) -> &'a RebuiltLog {
    report
        .rebuild
        .logs
        .iter()
        .find(|log| {
            log.name
                .as_ref()
                .is_some_and(|name| name.channel == channel && name.computer == computer)
        })
        .unwrap_or_else(|| panic!("no log {channel} on {computer}: {:#?}", report.rebuild.logs))
}

/// Records written, those selected from NTFS files and those selected from carving.
fn counts(report: &Report, log: &RebuiltLog) -> (u64, u64, u64) {
    let mut from_files = 0;
    let mut from_carve = 0;
    let mut records = 0;
    for file in &log.files {
        records += file.records;
        for source in &file.from_inputs {
            match report.rebuild.inputs[source.input].kind {
                InputKind::Evtx { .. } => from_files += source.records,
                InputKind::Carve { .. } => from_carve += source.records,
                _ => panic!("unknown input kind"),
            }
        }
    }
    let found = log.found_in();
    assert_eq!(records, found.both + found.evtx_only + found.carve_only);
    assert_eq!(records, from_files + from_carve);
    (records, from_files, from_carve)
}

fn file<'a>(report: &'a Report, name: &str) -> &'a FileReport {
    report
        .recover
        .files
        .iter()
        .find(|f| f.path.ends_with(name))
        .unwrap_or_else(|| panic!("no file {name}: {:#?}", report.recover.files))
}

/// How many records the parser found in `file`.
fn records_read(report: &Report, file: &FileReport) -> u64 {
    report
        .input_report(file)
        .unwrap_or_else(|| panic!("{} was not read: {:?}", file.path, file.read))
        .records
}

/// The `EventRecordID`s of a rebuilt log.
fn record_ids(path: &Path) -> Vec<u64> {
    let mut parser = evtx::EvtxParser::from_path(path).unwrap();
    let mut ids: Vec<u64> = parser
        .records_json_value()
        .map(|r| {
            let id = &r.unwrap().data["Event"]["System"]["EventRecordID"];
            id.as_u64().unwrap_or_else(|| panic!("{id}"))
        })
        .collect();
    ids.sort();
    ids
}

#[test]
fn files_are_read_through_ntfs_whatever_their_layout() {
    let (report, _out) = run(volume(), &RecoverOptions::new());
    assert_eq!(report.recover.volumes.len(), 1);
    assert_eq!(
        report.recover.volumes[0].location,
        VolumeLocation::WholeImage
    );
    assert!(matches!(
        report.recover.volumes[0].status,
        VolumeStatus::Read {
            evtx_files: 4,
            mft_records_not_scanned: 0,
            unreadable_mft_records: 0,
            ..
        }
    ));
    assert_eq!(report.recover.files.len(), 4);
    assert!(report.recover.files.iter().all(|f| f.clusters_missing == 0));

    // In 17 fragments of one cluster: all 7 records come out.
    let fragmented = file(&report, "Security.evtx");
    assert_eq!(fragmented.state, FileState::Allocated);
    assert_eq!(fragmented.fragments, 17);
    assert_eq!(
        fragmented.read,
        FileRead::Input {
            input: 0,
            file_header: FileHeader::Evtx,
            bytes: 69632,
            cut_short: None
        }
    );
    assert_eq!(records_read(&report, fragmented), 7);

    let compressed = file(
        &report,
        "Microsoft-Windows-HelloForBusiness%4Operational.evtx",
    );
    assert_eq!(compressed.storage, Storage::Compressed);
    assert_eq!(compressed.size, 69632);
    assert_eq!(records_read(&report, compressed), 6);

    let deleted = file(&report, "MSExchange_Management_wec.evtx");
    // Its clusters were freed and nothing took them since.
    assert_eq!(
        deleted.state,
        FileState::Deleted {
            clusters_now_in_use: Some(0),
            clusters_not_checked: 0
        }
    );
    assert!(deleted.path.contains("Deleted"), "{}", deleted.path);
    assert_eq!(records_read(&report, deleted), 1);

    let whole = file(&report, "new-user-security.evtx");
    assert_eq!((whole.fragments, whole.storage), (1, Storage::Plain));
    // 4 records and 3 more in its chunk's slack.
    assert_eq!(records_read(&report, whole), 7);
}

#[test]
fn a_live_file_gets_credit_before_a_deleted_file_naming_the_same_clusters() {
    use synth::{
        ATTR_DATA, ATTR_FILE_NAME, CLUSTER_SIZE, NonResident, Record, Run, SynthVolume,
        file_name_value, resident_attr,
    };

    let mut disk = SynthVolume::new(256, 32);
    let mut bytes = vec![0; 4096];
    bytes.extend_from_slice(&volume()[LANGUAGE_CHUNK..LANGUAGE_CHUNK + 65536]);
    disk.write_clusters(100, &bytes);
    disk.set_record(
        6,
        Record::file().attr(resident_attr(ATTR_DATA, "", 1, &[0xff; 32])),
    );
    for (record, flags, name) in [(10, 0, "Old.evtx"), (11, 1, "Live.evtx")] {
        disk.set_record(
            record,
            Record {
                flags,
                ..Record::file()
            }
            .attr(resident_attr(
                ATTR_FILE_NAME,
                "",
                0,
                &file_name_value(5, name),
            ))
            .attr(
                NonResident::data(
                    1,
                    bytes.len() as u64,
                    &[Run::Data {
                        lcn: 100,
                        len: (bytes.len() / CLUSTER_SIZE) as u64,
                    }],
                )
                .build(),
            ),
        );
    }
    let options = RecoverOptions::new().carve(false).recover_records(false);
    let (report, _out) = run(disk.into_image(), &options);
    // Both inputs contain 17 candidate records. Only 16 can be rebuilt.
    let files = &report.recover.files;
    assert_eq!((files[0].record, files[1].record), (10, 11));
    assert_eq!(records_read(&report, &files[0]), 17);
    assert_eq!(records_read(&report, &files[1]), 17);
    let written = report.rebuild.files().next().unwrap();
    assert_eq!(written.from_inputs.len(), 1);
    let source = &written.from_inputs[0];
    assert_eq!(source.records, 16);
    assert!(
        report.rebuild.inputs[source.input]
            .label
            .ends_with("Live.evtx")
    );
}

#[test]
fn a_compressed_chunk_whose_range_holds_clusters_between_its_pieces_is_counted_apart() {
    use synth::{
        ATTR_DATA, ATTR_FILE_NAME, CLUSTER_SIZE, FLAG_COMPRESSED, NonResident, Record, Run,
        SynthVolume, file_name_value, lznt1_compress, resident_attr,
    };

    // A log of one chunk, compressed 16 clusters at a time, as Windows lays out a file that it
    // copies into a compressed folder: each unit starts 16 clusters after the one before, and
    // the clusters that its compressed data does not fill are not the file's.
    const UNIT: usize = 16;
    let mut log = vec![0; 4096];
    log.extend_from_slice(&sysmon_chunk());
    let mut disk = SynthVolume::new(256, 32);
    disk.set_record(
        6,
        Record::file().attr(resident_attr(ATTR_DATA, "", 1, &[0xff; 32])),
    );
    let mut runs = Vec::new();
    for (n, unit) in log.chunks(UNIT * CLUSTER_SIZE).enumerate() {
        let lcn = (80 + n * UNIT) as u64;
        let compressed = lznt1_compress(unit);
        let stored = compressed.len().div_ceil(CLUSTER_SIZE);
        assert!(
            stored < UNIT,
            "NTFS stores a unit that does not shrink as it is"
        );
        disk.write_clusters(lcn, &compressed);
        runs.push(Run::Data {
            lcn: lcn as i64,
            len: stored as u64,
        });
        runs.push(Run::Sparse {
            len: (UNIT - stored) as u64,
        });
    }
    disk.set_record(
        10,
        Record::file()
            .attr(resident_attr(
                ATTR_FILE_NAME,
                "",
                0,
                &file_name_value(5, "Copied.evtx"),
            ))
            .attr(
                NonResident {
                    flags: FLAG_COMPRESSED,
                    compression_unit: 4,
                    ..NonResident::data(1, log.len() as u64, &runs)
                }
                .build(),
            ),
    );

    let (report, _out) = run(disk.into_image(), &RecoverOptions::new());
    let file = &report.recover.files[0];
    assert_eq!(
        (file.state, file.storage),
        (FileState::Allocated, Storage::Compressed)
    );
    let carve = report.recover.carve.as_ref().unwrap();
    assert_eq!((carve.chunks, carve.compressed_chunks), (1, 1));
    // The carve read the chunk from the file's own clusters, and all 41 of its records. Its one
    // range goes over the clusters between the units, which the file does not have, so the
    // range does not show that.
    assert_eq!(carve.reassembled_chunks, 0);
    assert_eq!(
        carve.chunks_by_place.unwrap(),
        PlaceCounts {
            compressed_unknown: 1,
            ..PlaceCounts::default()
        }
    );
    assert_eq!(records_read(&report, file), 41);
    assert!(!report.recover.incomplete);
}

#[test]
fn each_file_and_the_carve_are_inputs_of_one_rebuild() {
    let (report, out) = run(volume(), &RecoverOptions::new());
    let carve = report.recover.carve.as_ref().unwrap();
    // The four files, then the carve.
    assert_eq!(carve.input, 4);
    assert_eq!(report.rebuild.inputs.len(), 5);
    assert!(matches!(
        report.rebuild.inputs[4].kind,
        InputKind::Carve { .. }
    ));
    assert_eq!(report.rebuild.inputs[4].label, "whole image");
    for file in &report.recover.files {
        let input = report.input_report(file).unwrap();
        assert_eq!(
            input.label,
            format!(
                "volume {}, MFT {}-{}, {}",
                file.volume, file.record, file.sequence, file.path
            )
        );
        assert!(matches!(
            input.kind,
            InputKind::Evtx {
                damaged_file_header: false,
                ..
            }
        ));
    }

    // Only the carve finds the chunk in free clusters.
    let carved = log(
        &report,
        "Microsoft-Windows-LanguagePackSetup/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(counts(&report, carved), (16, 0, 16));
    assert_eq!(
        record_ids(&out.path().join(&carved.files[0].file_name)),
        (1..=16).collect::<Vec<_>>()
    );

    // Logs that a file holds are written from the file, once, though the carve finds them too.
    let whole = log(&report, "Security", "IE8Win7");
    assert_eq!(counts(&report, whole), (4, 4, 0));
    assert_eq!(
        record_ids(&out.path().join(&whole.files[0].file_name)),
        vec![111, 112, 113, 116]
    );
    let deleted = log(&report, "MSExchange Management", "WEC.ave.local");
    assert_eq!(counts(&report, deleted), (1, 1, 0));
    let compressed = log(
        &report,
        "Microsoft-Windows-HelloForBusiness/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(counts(&report, compressed), (5, 5, 0));
    let fragmented = log(&report, "Security", "temporal");
    assert_eq!(counts(&report, fragmented), (7, 7, 0));
    assert!(report.rebuild.duplicates() >= 4 + 1 + 5);

    assert_eq!(whole.found_in().both, 4);
    assert_eq!(carved.found_in().carve_only, 16);
    let written: u64 = report
        .rebuild
        .logs
        .iter()
        .map(|log| counts(&report, log).0)
        .sum();
    assert_eq!(
        written,
        report.rebuild.files().map(|file| file.records).sum::<u64>()
    );
    assert_eq!(
        written,
        report
            .rebuild
            .inputs
            .iter()
            .map(|input| input.written)
            .sum::<u64>()
    );
    for input in &report.rebuild.inputs {
        assert_eq!(
            input.records,
            input.written + input.duplicates + input.losses.total()
        );
    }

    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.path().join(RECOVER_REPORT)).unwrap()).unwrap();
    assert_eq!(json, serde_json::to_value(&report).unwrap());
    assert!(!out.path().join("rebuild-report.json").exists());
    let recover_json = &json["recover"];
    assert_eq!(recover_json["files"][3]["input"], 3);
    assert_eq!(recover_json["files"][3]["state"], "deleted");
    assert_eq!(recover_json["carve"]["input"], 4);
    assert_eq!(
        recover_json["carve"]["lone_records_by_place"]["inside_allocated_evtx_files"],
        8
    );
    assert_eq!(
        json["rebuild"]["logs"].as_array().unwrap().len(),
        report.rebuild.logs.len()
    );
}

#[test]
fn a_chunk_split_in_two_outside_any_file_is_put_together() {
    let (report, out) = run(volume(), &RecoverOptions::new());
    let carve = report.recover.carve.as_ref().unwrap();
    assert_eq!(carve.reassembled_chunks, 1);
    assert_eq!(carve.compressed_chunks, 1);
    // The two chunks in free clusters, and the deleted file's.
    assert_eq!(
        carve.chunks_by_place.unwrap().outside_allocated_evtx_files,
        3
    );

    let sysmon = log(
        &report,
        "Microsoft-Windows-Sysmon/Operational",
        "DESKTOP-2KGM189",
    );
    assert_eq!(counts(&report, sysmon), (41, 0, 41));
    // The chunk's records, whole, in order.
    assert_eq!(
        record_ids(&out.path().join(&sysmon.files[0].file_name)),
        (1742..=1782).collect::<Vec<_>>()
    );
}

#[test]
fn a_file_whose_header_was_overwritten_is_still_read() {
    let mut volume = volume();
    // The file header of new-user-security.evtx: the one whose first chunk holds records 1 to 4.
    let header = (0..volume.len() - 69632)
        .step_by(4096)
        .find(|&at| {
            let chunk = &volume[at + 4096..at + 4096 + 24];
            volume[at..].starts_with(b"ElfFile\0")
                && chunk.starts_with(b"ElfChnk\0")
                && chunk[8..24] == [1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]
        })
        .expect("the file is in the volume");
    volume[header..header + 4096].fill(0);

    let (report, _out) = run(volume, &RecoverOptions::new().carve(false));
    let whole = file(&report, "new-user-security.evtx");
    assert!(matches!(
        whole.read,
        FileRead::Input {
            file_header: FileHeader::NotEvtx,
            ..
        }
    ));
    assert_eq!(records_read(&report, whole), 7);
    let input = report.input_report(whole).unwrap();
    assert!(matches!(
        input.kind,
        InputKind::Evtx {
            damaged_file_header: true,
            ..
        }
    ));
    assert!(input.error.is_none());
    assert_eq!(
        counts(&report, log(&report, "Security", "IE8Win7")),
        (4, 4, 0)
    );
}

#[test]
fn without_carving_only_the_files_are_read() {
    let options = RecoverOptions::new().carve(false);
    let (report, _out) = run(volume(), &options);
    assert!(report.recover.carve.is_none());
    assert_eq!(report.rebuild.inputs.len(), 4);
    assert!(
        report
            .rebuild
            .logs
            .iter()
            .all(|log| counts(&report, log).2 == 0)
    );
    assert!(report.rebuild.logs.iter().all(|l| {
        l.name.as_ref().is_none_or(|l| {
            l.channel != "Microsoft-Windows-LanguagePackSetup/Operational"
                && l.channel != "Microsoft-Windows-Sysmon/Operational"
        })
    }));
    assert_eq!(
        counts(&report, log(&report, "Security", "temporal")),
        (7, 7, 0)
    );
}

#[test]
fn the_volume_in_a_vmdk_or_a_vhdx_gives_the_same_logs() {
    let (from_raw, _out) = run(volume(), &RecoverOptions::new());
    for name in ["disk.vmdk", "disk.vhdx"] {
        let dir = tempfile::tempdir().unwrap();
        let disk = unpack(name, dir.path());
        let report = recover_path(&disk, dir.path().join("out"), &RecoverOptions::new()).unwrap();
        assert_eq!(report.recover.volumes.len(), 1, "{name}");
        assert_eq!(report.recover.volumes[0].offset, VOLUME_OFFSET, "{name}");
        assert_eq!(
            report.recover.volumes[0].location,
            VolumeLocation::MbrPartition {
                index: 0,
                partition_type: 0x07
            },
            "{name}"
        );
        assert_eq!(report.rebuild, from_raw.rebuild, "{name}");
        assert_eq!(report.recover.files, from_raw.recover.files, "{name}");
    }
}

/// The volume behind a GPT, made here.
#[test]
fn the_volume_in_a_gpt_partition_is_found() {
    let volume = volume();
    let first_lba = 2048u64;
    let sectors = first_lba + volume.len() as u64 / 512 + 34;
    let mut disk = vec![0u8; sectors as usize * 512];
    // Protective MBR.
    disk[446 + 4] = 0xee;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&((sectors - 1) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xaa;
    let mut array = vec![0u8; 128 * 128];
    array[0..16].copy_from_slice(&[0xa2; 16]);
    array[32..40].copy_from_slice(&first_lba.to_le_bytes());
    let last_lba = first_lba + volume.len() as u64 / 512 - 1;
    array[40..48].copy_from_slice(&last_lba.to_le_bytes());
    let mut header = [0u8; 92];
    header[0..8].copy_from_slice(b"EFI PART");
    header[12..16].copy_from_slice(&92u32.to_le_bytes());
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&128u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    header[88..92].copy_from_slice(&crc32fast::hash(&array).to_le_bytes());
    let crc = crc32fast::hash(&header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    disk[512..512 + 92].copy_from_slice(&header);
    disk[1024..1024 + array.len()].copy_from_slice(&array);
    let start = first_lba as usize * 512;
    disk[start..start + volume.len()].copy_from_slice(&volume);

    let (report, _out) = run(disk, &RecoverOptions::new());
    assert_eq!(report.recover.volumes.len(), 1);
    assert_eq!(report.recover.volumes[0].offset, first_lba * 512);
    assert!(matches!(
        report.recover.volumes[0].status,
        VolumeStatus::Read { evtx_files: 4, .. }
    ));
    assert_eq!(
        counts(&report, log(&report, "Security", "temporal")),
        (7, 7, 0)
    );
}

#[test]
fn an_image_without_ntfs_is_carved_only() {
    // A chunk of a log in bytes that are no file system, as in a memory dump.
    let volume = volume();
    let mut image = vec![0x5au8; 1 << 20];
    image[300_000..300_000 + 65536]
        .copy_from_slice(&volume[LANGUAGE_CHUNK..LANGUAGE_CHUNK + 65536]);

    let (report, _out) = run(image, &RecoverOptions::new());
    assert!(report.recover.volumes.is_empty());
    assert!(report.recover.files.is_empty());
    let carve = report.recover.carve.as_ref().unwrap();
    assert_eq!((carve.input, carve.chunks), (0, 1));
    assert_eq!(
        carve.chunks_by_place.unwrap().outside_allocated_evtx_files,
        1
    );
    let carved = log(
        &report,
        "Microsoft-Windows-LanguagePackSetup/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(counts(&report, carved), (16, 0, 16));
}

#[test]
fn an_image_with_nothing_writes_no_log_and_is_no_error() {
    let (report, out) = run(vec![0u8; 1 << 20], &RecoverOptions::new());
    assert!(report.rebuild.logs.is_empty());
    assert_eq!(report.rebuild.files().count(), 0);
    assert!(out.path().join(RECOVER_REPORT).exists());
    assert!(!out.path().join("rebuild-report.json").exists());
}

#[test]
fn ntfs_stops_at_the_partition_or_volume_boundary_and_carving_continues() {
    let volume = volume();
    // Leave the real MFT and logs intact just beyond the claimed end.
    for short_partition in [true, false] {
        let mut disk = vec![0u8; 512];
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk[446 + 4] = 7;
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        let sectors = if short_partition {
            8
        } else {
            (volume.len() / 512) as u32
        };
        disk[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
        disk.extend_from_slice(&volume);
        if !short_partition {
            disk[512 + 0x28..512 + 0x30].copy_from_slice(&8u64.to_le_bytes());
        }
        let (report, _out) = run(disk, &RecoverOptions::new());
        assert!(matches!(
            report.recover.volumes[0].status,
            VolumeStatus::Failed { .. }
        ));
        assert!(report.recover.incomplete);
        assert!(report.recover.files.is_empty());
        let carve = report.recover.carve.as_ref().unwrap();
        assert!(carve.chunks_by_place.is_none());
        assert!(carve.lone_records_by_place.is_none());
        assert_eq!(
            counts(&report, log(&report, "Security", "IE8Win7")),
            (4, 0, 4)
        );
    }
}

#[test]
fn a_volume_whose_mft_cannot_be_read_is_reported_and_the_image_still_carved() {
    let mut volume = volume();
    // `$MFT` starts at the cluster that the boot sector names at 0x30.
    let mft_lcn = u64::from_le_bytes(volume[0x30..0x38].try_into().unwrap()) as usize;
    let mft = mft_lcn * 4096;
    volume[mft..mft + 4096].fill(0);

    let (report, _out) = run(volume, &RecoverOptions::new());
    assert!(
        matches!(
            report.recover.volumes[0].status,
            VolumeStatus::Failed { .. }
        ),
        "{:?}",
        report.recover.volumes[0].status
    );
    assert!(report.recover.files.is_empty());
    let json = serde_json::to_value(&report).unwrap();
    let json = &json["recover"];
    assert_eq!(json["incomplete"], true);
    assert!(json["carve"]["chunks_by_place"].is_null());
    assert!(json["carve"]["lone_records_by_place"].is_null());
    let carved = log(
        &report,
        "Microsoft-Windows-LanguagePackSetup/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(counts(&report, carved), (16, 0, 16));
    assert_eq!(
        counts(&report, log(&report, "Security", "IE8Win7")),
        (4, 0, 4)
    );
}

#[test]
fn limits_on_files_and_bytes_are_reported() {
    let options = RecoverOptions::new().carve(false).max_files(1);
    let (report, _out) = run(volume(), &options);
    assert_eq!(report.recover.files.len(), 1);
    assert_eq!(report.recover.files_over_limit, 3);

    // The first file whole, 8 KiB of the second, nothing of the others.
    let options = RecoverOptions::new()
        .carve(false)
        .max_file_bytes(69632 + 8192);
    let (report, _out) = run(volume(), &options);
    let reads: Vec<&FileRead> = report.recover.files.iter().map(|f| &f.read).collect();
    assert!(matches!(
        reads[0],
        FileRead::Input {
            bytes: 69632,
            cut_short: None,
            ..
        }
    ));
    assert!(matches!(
        reads[1],
        FileRead::Input {
            bytes: 8192,
            cut_short: Some(CutShort::ByteLimit),
            ..
        }
    ));
    for read in &reads[2..] {
        assert_eq!(
            **read,
            FileRead::NotRead {
                reason: NotRead::ByteLimit
            }
        );
    }
    assert_eq!(report.rebuild.inputs.len(), 2);
}

#[test]
fn an_unusable_output_directory_fails_before_the_image_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, b"keep").unwrap();
    let missing = dir.path().join("missing.E01");
    let err = recover_path(missing, file.join("out"), &RecoverOptions::new()).unwrap_err();
    assert!(matches!(err, Error::Output { report: None, .. }));
    assert_eq!(std::fs::read(file).unwrap(), b"keep");
}

#[test]
fn a_report_created_during_the_scan_survives_and_the_caller_gets_the_result() {
    struct Race {
        image: MemImage,
        target: PathBuf,
    }

    impl ReadAt for Race {
        fn len(&self) -> u64 {
            self.image.len()
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            if offset == 0 {
                std::fs::write(&self.target, b"other report")?;
            }
            self.image.read_exact_at(offset, buf)
        }
    }

    for (existing, fail_log) in [
        (OnExisting::Fail, false),
        (OnExisting::Replace, false),
        (OnExisting::Fail, true),
    ] {
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("out");
        let target = dir.join(RECOVER_REPORT);
        let image = if fail_log {
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("Security_temporal.evtx"), b"prior log").unwrap();
            volume()
        } else {
            // The report directory must already exist by the first read.
            vec![0; 4096]
        };
        let image = Arc::new(Race {
            image: MemImage(image),
            target: target.clone(),
        });
        let options = RecoverOptions::new().carve(false).on_existing(existing);
        let err = recover(image, &dir, &options).unwrap_err();
        assert_eq!(matches!(&err, Error::Rebuild { .. }), fail_log);
        let report = err.report().unwrap();
        assert!(report.recover.incomplete);
        assert!(
            report
                .recover
                .error
                .as_ref()
                .unwrap()
                .contains(RECOVER_REPORT)
        );
        assert_eq!(report.rebuild.is_incomplete(), fail_log);
        assert!(err.to_string().contains(RECOVER_REPORT), "{err}");
        assert_eq!(std::fs::read(target).unwrap(), b"other report");
    }
}

#[test]
fn files_in_the_output_directory_are_not_replaced_unless_asked() {
    let out = tempfile::tempdir().unwrap();
    let image = || -> Arc<dyn ReadAt> { Arc::new(MemImage(volume())) };
    recover(image(), out.path(), &RecoverOptions::new()).unwrap();
    let err = recover(image(), out.path(), &RecoverOptions::new()).unwrap_err();
    assert!(
        matches!(&err, Error::Output { path, .. } if path.ends_with(RECOVER_REPORT)),
        "{err:?}"
    );
    // With only the logs there, the rebuild refuses to replace them.
    std::fs::remove_file(out.path().join(RECOVER_REPORT)).unwrap();
    let err = recover(image(), out.path(), &RecoverOptions::new()).unwrap_err();
    assert!(matches!(&err, Error::Rebuild { .. }), "{err:?}");
    let partial = err.report().unwrap();
    assert!(partial.recover.incomplete);
    assert!(partial.rebuild.is_incomplete());
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.path().join(RECOVER_REPORT)).unwrap()).unwrap();
    assert_eq!(saved, serde_json::to_value(partial).unwrap());

    let options = RecoverOptions::new().on_existing(OnExisting::Replace);
    recover(image(), out.path(), &options).unwrap();
    assert!(out.path().join(RECOVER_REPORT).exists());
}
