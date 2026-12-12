//! The `evtx-recover` command.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use assert_cmd::Command;
use flate2::read::GzDecoder;

#[allow(dead_code)]
#[path = "../../ntfs/tests/common/synth.rs"]
mod synth;

use synth::{ATTR_DATA, ATTR_FILE_NAME, Record, SynthVolume, file_name_value, resident_attr};

fn unpack(name: &str, dir: &std::path::Path) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/evtx-recover")
        .join(format!("{name}.gz"));
    let mut bytes = Vec::new();
    GzDecoder::new(File::open(&path).unwrap())
        .read_to_end(&mut bytes)
        .unwrap();
    let out = dir.join(name);
    std::fs::write(&out, bytes).unwrap();
    out
}

#[test]
fn help_explains_full_recovery_and_the_file_only_option() {
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("fragmented chunks"), "{help}");
    assert!(help.contains("--no-carve"), "{help}");
    assert!(help.contains("--no-recover-records"), "{help}");
    assert!(!help.contains("--carve <"), "{help}");
}

#[test]
fn file_only_recovery_still_includes_slack_unless_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    // new-user-security.evtx has three additional records in its chunk slack.
    for (args, expected) in [(&[][..], 21), (&["--no-recover-records"][..], 18)] {
        let out = Command::cargo_bin("evtx-recover")
            .unwrap()
            .arg(&image)
            .args(["--json", "--no-carve"])
            .args(args)
            .arg("-o")
            .arg(dir.path().join(expected.to_string()))
            .assert()
            .success();
        let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        let files = json["rebuild"]["files"].as_array().unwrap();
        let records: u64 = files.iter().map(|f| f["records"].as_u64().unwrap()).sum();
        assert_eq!(records, expected);
    }
}

#[test]
fn prints_a_summary_and_writes_the_logs() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    let out_dir = dir.path().join("out");
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .arg("-o")
        .arg(&out_dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("2 records left out"), "{stdout}");
    assert!(
        stdout.contains("MBR partition 0 at offset 1048576: NTFS, 4 .evtx files"),
        "{stdout}"
    );
    assert!(stdout.contains("(3 allocated, 1 deleted)"), "{stdout}");
    assert!(
        stdout.contains("unknown channel on DESKTOP-1N4R894"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Microsoft-Windows-LanguagePackSetup/Operational on DESKTOP-1N4R894: 16 records in \
             1 files, 0 from files, 16 from the carve"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("1 put together from pieces"), "{stdout}");
    assert!(out_dir.join("Security_temporal.evtx").exists());
}

#[test]
fn skipping_files_makes_the_location_of_carved_data_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    let out_dir = dir.path().join("out");
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(image)
        .args(["--max-files", "0", "-o"])
        .arg(&out_dir)
        .output()
        .unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join(evtx_recover::RECOVER_REPORT)).unwrap())
            .unwrap();
    assert_eq!(json["files_over_limit"], 4);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(json["incomplete"], true);
    let carve = &json["carve"];
    assert_eq!(carve["chunks"], 6);
    assert_eq!(carve["lone_records"], 8);
    assert!(carve["chunks_by_place"].is_null());
    assert!(carve["lone_records_by_place"].is_null());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("allocation map is incomplete"), "{stdout}");
    assert!(!stdout.contains("outside the clusters"), "{stdout}");
}

#[test]
fn prints_the_report_as_json() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vhdx", dir.path());
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .args(["--json", "--no-carve", "-o"])
        .arg(dir.path().join("out"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let report = &json["recover"];
    assert_eq!(report["incomplete"], false);
    assert_eq!(report["files"].as_array().unwrap().len(), 4);
    assert_eq!(report["carve"], serde_json::Value::Null);
    assert_eq!(report["volumes"][0]["location"]["kind"], "mbr_partition");
    assert_eq!(report["volumes"][0]["status"], "read");
    assert_eq!(json["rebuild"]["inputs"].as_array().unwrap().len(), 4);
    assert!(
        json["rebuild"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["log"]["channel"] == "")
    );
}

#[test]
fn partial_json_distinguishes_rebuild_loss_from_a_skipped_file() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    let output = dir.path().join("out");
    for (args, rebuild_lost_records) in [
        (&[][..], true),
        (
            &["--overwrite", "--no-carve", "--max-files", "1"][..],
            false,
        ),
    ] {
        let out = Command::cargo_bin("evtx-recover")
            .unwrap()
            .arg(&image)
            .args(args)
            .args(["--json", "-o"])
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["recover"]["incomplete"], true);
        assert_eq!(json["rebuild"]["incomplete"], rebuild_lost_records);
        let stderr = String::from_utf8(out.stderr).unwrap();
        if args.is_empty() {
            assert!(!stderr.contains("other .evtx"), "{stderr}");
        } else {
            assert!(stderr.contains("7 other .evtx"), "{stderr}");
            assert_eq!(json["rebuild"]["files"].as_array().unwrap().len(), 1);
            let logs = output
                .read_dir()
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "evtx"));
            assert_eq!(logs.count(), 8);
        }
    }
}

#[test]
fn a_damaged_mft_record_makes_the_scan_partial() {
    let mut bytes = SynthVolume::new(256, 32).into_image();
    let at = synth::MFT_LCN as usize * synth::CLUSTER_SIZE + 20 * synth::MFT_RECORD_SIZE;
    bytes[at..at + 4].copy_from_slice(b"BAD!");
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("damaged.raw");
    std::fs::write(&image, bytes).unwrap();
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(image)
        .arg("-o")
        .arg(dir.path().join("out"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("1 unreadable"), "{stdout}");
    assert!(stdout.contains("allocation map is incomplete"), "{stdout}");
}

#[test]
fn a_clean_image_without_logs_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("blank.raw");
    for size in [0, 4096] {
        std::fs::write(&image, vec![0; size]).unwrap();
        Command::cargo_bin("evtx-recover")
            .unwrap()
            .arg(&image)
            .arg("-o")
            .arg(dir.path().join(size.to_string()))
            .assert()
            .success();
    }
}

#[test]
fn fails_with_a_message_when_the_image_cannot_be_opened() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(dir.path().join("missing.E01"))
        .arg("-o")
        .arg(dir.path().join("out"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to open the image"), "{stderr}");
}

#[test]
fn summary_escapes_control_and_direction_characters_of_names_from_the_image() {
    // A file name that would set the terminal's colour and reverse the text after it.
    let name = "\u{1b}[31mevil\u{202e}gol.evtx";
    let mut volume = SynthVolume::new(256, 32);
    volume.set_record(
        20,
        Record::file()
            .attr(resident_attr(
                ATTR_FILE_NAME,
                "",
                0,
                &file_name_value(5, name),
            ))
            .attr(resident_attr(ATTR_DATA, "", 1, b"x")),
    );
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("volume.raw");
    std::fs::write(&image, volume.into_image()).unwrap();

    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .args(["--no-carve", "-o"])
        .arg(dir.path().join("out"))
        .output()
        .unwrap();
    // The resident file is too small to contain an EVTX chunk and was skipped.
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains(['\u{1b}', '\u{202e}']), "{stdout:?}");
    assert!(
        stdout.contains("\\u{1b}[31mevil\\u{202e}gol.evtx"),
        "{stdout}"
    );
}
