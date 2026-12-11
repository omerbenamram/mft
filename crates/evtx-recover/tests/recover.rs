//! `recover` on the volume of `testdata/evtx-recover` (see `make_fixtures.sh` there): a
//! fragmented log, a compressed one, a deleted one, one in one piece, and a chunk of a fifth log
//! in free clusters outside any file.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use evtx_recover::{
    Error, LogReport, REBUILD_REPORT, RECOVER_REPORT, RecoverOptions, Report, VolumeLocation,
    VolumeStatus, recover, recover_path,
};
use flate2::read::GzDecoder;
use forensic_image::ReadAt;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/evtx-recover")
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(format!("{name}.gz"));
    let mut out = Vec::new();
    GzDecoder::new(File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .read_to_end(&mut out)
        .unwrap();
    out
}

struct Mem(Vec<u8>);

impl ReadAt for Mem {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let src = start
            .checked_add(buf.len())
            .and_then(|end| self.0.get(start..end))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

fn run(image: Vec<u8>, options: &RecoverOptions) -> (Report, tempfile::TempDir) {
    let out = tempfile::tempdir().unwrap();
    let report = recover(Arc::new(Mem(image)), out.path(), options).unwrap();
    (report, out)
}

fn log<'a>(report: &'a Report, channel: &str, computer: &str) -> &'a LogReport {
    report
        .logs
        .iter()
        .find(|l| l.channel.as_deref() == Some(channel) && l.computer.as_deref() == Some(computer))
        .unwrap_or_else(|| panic!("no log {channel} on {computer}: {:#?}", report.logs))
}

fn file<'a>(report: &'a Report, name: &str) -> &'a evtx_recover::FileReport {
    report
        .files
        .iter()
        .find(|f| f.path.ends_with(name))
        .unwrap_or_else(|| panic!("no file {name}: {:#?}", report.files))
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
    let (report, _out) = run(fixture_bytes("ntfs.raw"), &RecoverOptions::default());
    assert_eq!(report.volumes.len(), 1);
    assert_eq!(report.volumes[0].location, VolumeLocation::WholeImage);
    assert!(matches!(
        report.volumes[0].status,
        VolumeStatus::Read { evtx_files: 4, .. }
    ));
    assert_eq!(report.files.len(), 4);

    // In 17 fragments of one cluster: all 7 records come out.
    let fragmented = file(&report, "Security.evtx");
    assert!(fragmented.allocated);
    assert_eq!(fragmented.fragments, 17);
    assert!(fragmented.header_magic);
    assert_eq!((fragmented.chunks, fragmented.records), (1, 7));
    assert!(fragmented.parsed_as_evtx());

    let compressed = file(
        &report,
        "Microsoft-Windows-HelloForBusiness%4Operational.evtx",
    );
    assert!(compressed.compressed);
    assert_eq!(compressed.size, 69632);
    assert_eq!((compressed.chunks, compressed.records), (1, 6));

    let deleted = file(&report, "MSExchange_Management_wec.evtx");
    assert!(!deleted.allocated);
    assert!(deleted.path.contains("Deleted"), "{}", deleted.path);
    assert_eq!(deleted.records, 1);
    // Its clusters were freed and nothing took them since.
    assert_eq!(deleted.clusters_now_in_use, Some(0));
    assert!(deleted.notes.iter().any(|n| n.starts_with("deleted")));

    let whole = file(&report, "new-user-security.evtx");
    assert_eq!(whole.fragments, 1);
    // 4 records and 3 more in its chunk's slack.
    assert_eq!(whole.records, 7);
}

#[test]
fn file_system_and_carved_records_are_merged_and_attributed() {
    let (report, out) = run(fixture_bytes("ntfs.raw"), &RecoverOptions::default());

    // Only the carve finds the chunk in free clusters.
    let carved = log(
        &report,
        "Microsoft-Windows-LanguagePackSetup/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(carved.sources.found, 16);
    assert_eq!(carved.sources.carved_only, 16);
    assert_eq!(carved.sources.carved_only_outside_evtx_files, 16);
    assert_eq!(carved.sources.file_system_only + carved.sources.both, 0);
    assert_eq!(carved.records_written, 16);
    assert_eq!(carved.files.len(), 1);
    assert_eq!(
        record_ids(&out.path().join(&carved.files[0])),
        (1..=16).collect::<Vec<_>>()
    );

    // The log in one piece is found both ways, and written once.
    let both = log(&report, "Security", "IE8Win7");
    assert_eq!((both.sources.found, both.sources.both), (4, 4));
    assert_eq!(both.records_written, 4);
    assert_eq!(
        record_ids(&out.path().join(&both.files[0])),
        vec![111, 112, 113, 116]
    );

    // The deleted log is in free clusters: the carve finds it too.
    let deleted = log(&report, "MSExchange Management", "WEC.ave.local");
    assert_eq!((deleted.sources.found, deleted.sources.both), (1, 1));

    // The compressed log's chunk is decoded by the carve as well.
    let compressed = log(
        &report,
        "Microsoft-Windows-HelloForBusiness/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!((compressed.sources.found, compressed.sources.both), (5, 5));

    // The carve holds only the first fragment of the fragmented log's chunk; the records past
    // it come only from the file system.
    let fragmented = log(&report, "Security", "temporal");
    assert_eq!(fragmented.sources.found, 7);
    assert!(fragmented.sources.file_system_only > 0, "{fragmented:#?}");
    assert_eq!(fragmented.records_written, 7);

    let carve = report.carve.as_ref().unwrap();
    assert_eq!(carve.compressed_chunks, 1);
    assert!(carve.chunks >= 4, "{carve:#?}");
    assert!(report.rebuild.duplicates > 0);

    // Totals are the sum of the logs.
    let sum = |f: fn(&LogReport) -> u64| report.logs.iter().map(f).sum::<u64>();
    assert_eq!(report.records.found, sum(|l| l.sources.found));
    assert_eq!(report.records.both, sum(|l| l.sources.both));
    assert_eq!(
        report.records.found,
        report.records.both + report.records.file_system_only + report.records.carved_only
    );
    assert_eq!(report.rebuild.records_written, sum(|l| l.records_written));

    // Both reports are written; the rebuild's leaves out its own count of sources.
    let recover_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.path().join(RECOVER_REPORT)).unwrap()).unwrap();
    assert_eq!(recover_json["records"]["found"], report.records.found);
    let rebuild_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.path().join(REBUILD_REPORT)).unwrap()).unwrap();
    let logs = rebuild_json["logs"].as_array().unwrap();
    assert_eq!(logs.len() as u64, report.rebuild.files_written);
    assert!(logs.iter().all(|l| l.get("sources").is_none()));
}

#[test]
fn without_carving_only_the_files_are_read() {
    let options = RecoverOptions {
        carve: false,
        ..RecoverOptions::default()
    };
    let (report, _out) = run(fixture_bytes("ntfs.raw"), &options);
    assert!(report.carve.is_none());
    assert_eq!(report.records.carved_only + report.records.both, 0);
    assert!(
        report.logs.iter().all(
            |l| l.channel.as_deref() != Some("Microsoft-Windows-LanguagePackSetup/Operational")
        )
    );
    assert_eq!(log(&report, "Security", "temporal").records_written, 7);
}

#[test]
fn the_volume_in_a_vmdk_partition_gives_the_same_logs() {
    let dir = tempfile::tempdir().unwrap();
    let vmdk = dir.path().join("disk.vmdk");
    std::fs::write(&vmdk, fixture_bytes("disk.vmdk")).unwrap();
    let out = dir.path().join("out");
    let from_vmdk = recover_path(&vmdk, &out, &RecoverOptions::default()).unwrap();
    let (from_raw, _out) = run(fixture_bytes("ntfs.raw"), &RecoverOptions::default());

    assert_eq!(from_vmdk.volumes.len(), 1);
    assert_eq!(from_vmdk.volumes[0].offset, 1 << 20);
    assert_eq!(
        from_vmdk.volumes[0].location,
        VolumeLocation::MbrPartition {
            index: 0,
            partition_type: 0x07
        }
    );
    let summary = |r: &Report| {
        r.logs
            .iter()
            .map(|l| (l.channel.clone(), l.records_written, l.sources))
            .collect::<Vec<_>>()
    };
    assert_eq!(summary(&from_vmdk), summary(&from_raw));
    assert_eq!(from_vmdk.records, from_raw.records);
}

/// The volume behind a GPT, made here.
#[test]
fn the_volume_in_a_gpt_partition_is_found() {
    let volume = fixture_bytes("ntfs.raw");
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
    header[88..92].copy_from_slice(&crc32(&array).to_le_bytes());
    let crc = crc32(&header);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    disk[512..512 + 92].copy_from_slice(&header);
    disk[1024..1024 + array.len()].copy_from_slice(&array);
    let start = first_lba as usize * 512;
    disk[start..start + volume.len()].copy_from_slice(&volume);

    let (report, _out) = run(disk, &RecoverOptions::default());
    assert_eq!(report.volumes.len(), 1);
    assert_eq!(report.volumes[0].offset, first_lba * 512);
    assert!(matches!(
        report.volumes[0].status,
        VolumeStatus::Read { evtx_files: 4, .. }
    ));
    assert_eq!(log(&report, "Security", "temporal").sources.found, 7);
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[test]
fn an_image_without_ntfs_is_carved_only() {
    // A chunk of a log in bytes that are no file system, as in a memory dump.
    let volume = fixture_bytes("ntfs.raw");
    let chunk_at = 7 * 1024 * 1024 - 256 * 1024;
    let mut image = vec![0x5au8; 1 << 20];
    image[300_000..300_000 + 65536].copy_from_slice(&volume[chunk_at..chunk_at + 65536]);

    let (report, _out) = run(image, &RecoverOptions::default());
    assert!(report.volumes.is_empty());
    assert!(report.files.is_empty());
    assert_eq!(report.carve.as_ref().unwrap().chunks, 1);
    let carved = log(
        &report,
        "Microsoft-Windows-LanguagePackSetup/Operational",
        "DESKTOP-1N4R894",
    );
    assert_eq!(carved.sources.carved_only, 16);
    assert_eq!(carved.records_written, 16);
}

#[test]
fn an_image_with_nothing_writes_no_log_and_is_no_error() {
    let (report, out) = run(vec![0u8; 1 << 20], &RecoverOptions::default());
    assert!(report.logs.is_empty());
    assert_eq!(report.rebuild.files_written, 0);
    assert!(out.path().join(RECOVER_REPORT).exists());
}

#[test]
fn a_volume_whose_mft_cannot_be_read_is_reported_and_the_image_still_carved() {
    let mut volume = fixture_bytes("ntfs.raw");
    // `$MFT` starts at the cluster that the boot sector names at 0x30.
    let mft_lcn = u64::from_le_bytes(volume[0x30..0x38].try_into().unwrap()) as usize;
    let mft = mft_lcn * 4096;
    volume[mft..mft + 4096].fill(0);

    let (report, _out) = run(volume, &RecoverOptions::default());
    assert!(
        matches!(report.volumes[0].status, VolumeStatus::Failed { .. }),
        "{:?}",
        report.volumes[0].status
    );
    assert!(report.files.is_empty());
    // The carve still finds every log but the fragmented one's records past its first fragment.
    assert_eq!(
        log(
            &report,
            "Microsoft-Windows-LanguagePackSetup/Operational",
            "DESKTOP-1N4R894"
        )
        .sources
        .carved_only,
        16
    );
    assert_eq!(log(&report, "Security", "IE8Win7").sources.carved_only, 4);
}

#[test]
fn limits_on_files_and_bytes_are_reported() {
    let options = RecoverOptions {
        carve: false,
        max_files: 1,
        ..RecoverOptions::default()
    };
    let (report, _out) = run(fixture_bytes("ntfs.raw"), &options);
    assert_eq!(report.files.len(), 1);
    assert_eq!(report.files_over_limit, 3);

    let options = RecoverOptions {
        carve: false,
        max_file_bytes: Some(4096),
        ..RecoverOptions::default()
    };
    let (report, _out) = run(fixture_bytes("ntfs.raw"), &options);
    assert_eq!(report.files.len(), 4);
    assert!(report.files.iter().all(|f| f.records == 0 && f.chunks == 0));
    assert!(report.files.iter().all(|f| {
        f.notes
            .iter()
            .any(|n| n.contains("limit on the bytes read"))
    }));
    assert_eq!(report.records.found, 0);
}

#[test]
fn files_in_the_output_directory_are_not_replaced_unless_asked() {
    let out = tempfile::tempdir().unwrap();
    let image = || -> Arc<dyn ReadAt> { Arc::new(Mem(fixture_bytes("ntfs.raw"))) };
    recover(image(), out.path(), &RecoverOptions::default()).unwrap();
    let err = recover(image(), out.path(), &RecoverOptions::default()).unwrap_err();
    assert!(matches!(err, Error::Output { .. }), "{err:?}");
    let options = RecoverOptions {
        overwrite: true,
        ..RecoverOptions::default()
    };
    recover(image(), out.path(), &options).unwrap();
}
