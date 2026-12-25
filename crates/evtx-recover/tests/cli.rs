//! The `evtx-recover` command.

use assert_cmd::Command;
use forensic_image::ReadAt;

mod common;
use common::unpack;

#[allow(dead_code)]
#[path = "../../ntfs/tests/common/synth.rs"]
mod synth;

use synth::{ATTR_DATA, ATTR_FILE_NAME, Record, SynthVolume, file_name_value, resident_attr};

fn rebuilt_files(json: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    json["rebuild"]["logs"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|log| log["files"].as_array().unwrap())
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
        let records: u64 = rebuilt_files(&json)
            .map(|f| f["records"].as_u64().unwrap())
            .sum();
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
             1 file, 0 from files, 16 from the carve, 0 found by both"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("1 put together from pieces"), "{stdout}");
    assert!(
        stdout.contains("4 from files, 0 from the carve, 4 found by both"),
        "{stdout}"
    );
    assert!(!stdout.contains("1 files,"), "{stdout}");
    assert!(!stdout.contains("rebuild-report.json"));
    assert!(out_dir.join("Security_temporal.evtx").exists());
}

#[test]
fn a_carve_that_gives_up_on_a_cut_chunk_is_partial_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    // A chunk of `sysmon.evtx`, which the volume at 1 MiB holds in two halves outside any file
    // (`make_fixtures.sh`).
    let disk = disk_image::Image::open(unpack("disk.vmdk", dir.path())).unwrap();
    let mut chunk = vec![0; 64 * 1024];
    let (first, second) = chunk.split_at_mut(32 * 1024);
    disk.read_exact_at((8 << 20) - (512 << 10), first).unwrap();
    disk.read_exact_at((8 << 20) - (128 << 10), second).unwrap();
    // Its first 8 KiB, then 48 pieces that each continue it a little and do not complete it. That
    // is more than the carve tries.
    let (start, rest) = chunk.split_at(8 * 1024);
    let changed = rest.windows(4).position(|w| w == b"**\0\0").unwrap() + 16;
    let mut image = vec![0; 4096];
    image.extend_from_slice(start);
    for n in 1..=48 {
        image.resize(image.len().next_multiple_of(4096) + 4096, 0);
        let piece = image.len();
        image.extend_from_slice(&rest[..2048 + n * 600]);
        image[piece + changed] ^= 0x20;
    }
    let path = dir.path().join("cut.raw");
    std::fs::write(&path, image).unwrap();

    let out_dir = dir.path().join("out");
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&path)
        .arg("-o")
        .arg(&out_dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(
        stdout.contains("The search for the rest of 1 cut chunk stopped at its limit"),
        "{stdout}"
    );
    let report = std::fs::read(out_dir.join("recover-report.json")).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["rebuild"]["inputs"][0]["searches_stopped"], 1);
    assert_eq!(report["recover"]["incomplete"], true);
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
    let json = &json["recover"];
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
    assert_eq!(
        std::fs::read(dir.path().join("out/recover-report.json")).unwrap(),
        out.stdout
    );
    assert!(!dir.path().join("out/rebuild-report.json").exists());
    let report = &json["recover"];
    assert_eq!(report["incomplete"], false);
    assert_eq!(report["files"].as_array().unwrap().len(), 4);
    assert_eq!(report["carve"], serde_json::Value::Null);
    assert_eq!(report["volumes"][0]["location"]["kind"], "mbr_partition");
    assert_eq!(report["volumes"][0]["status"], "read");
    assert_eq!(json["rebuild"]["inputs"].as_array().unwrap().len(), 4);
    assert!(
        json["rebuild"]["logs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|log| log["name"]["channel"] == "")
    );
}

#[test]
fn a_fatal_rebuild_preserves_the_same_partial_report_on_disk_and_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    let output = dir.path().join("out");
    std::fs::create_dir(&output).unwrap();
    let conflict = output.join("Security_IE8Win7.evtx");
    std::fs::write(&conflict, b"older log").unwrap();
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .args(["--no-carve", "--json", "-o"])
        .arg(&output)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read(&conflict).unwrap(), b"older log");
    assert_eq!(
        std::fs::read(output.join("recover-report.json")).unwrap(),
        out.stdout
    );
    assert!(!output.join("rebuild-report.json").exists());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["recover"]["incomplete"], true);
    assert_eq!(json["rebuild"]["incomplete"], true);
    assert!(
        json["rebuild"]["error"]
            .as_str()
            .unwrap()
            .contains("Security_IE8Win7.evtx")
    );
    assert_eq!(json["recover"]["files"].as_array().unwrap().len(), 4);
    let files: Vec<_> = rebuilt_files(&json).collect();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["file_name"], "Security_temporal.evtx");
    assert_eq!(files[0]["records"], 7);
    assert!(output.join("Security_temporal.evtx").is_file());
    assert!(String::from_utf8_lossy(&out.stderr).contains("after writing 1 file:"));
}

#[test]
fn a_report_hard_link_to_the_image_is_rejected_before_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vmdk", dir.path());
    let report = dir.path().join(evtx_recover::RECOVER_REPORT);
    std::fs::hard_link(&image, &report).unwrap();
    let bytes = std::fs::read(&image).unwrap();
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .args(["--json", "--overwrite", "-o"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(std::fs::read(&report).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn missing_arguments_are_a_usage_error() {
    Command::cargo_bin("evtx-recover").unwrap().assert().code(2);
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
        assert_eq!(
            std::fs::read(output.join(evtx_recover::RECOVER_REPORT)).unwrap(),
            out.stdout
        );
        assert!(!output.join("rebuild-report.json").exists());
        let stderr = String::from_utf8(out.stderr).unwrap();
        if args.is_empty() {
            assert!(!stderr.contains("other .evtx"), "{stderr}");
        } else {
            assert!(stderr.contains("7 other .evtx"), "{stderr}");
            assert_eq!(rebuilt_files(&json).count(), 1);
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
