//! The `evtx-recover` command.

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use assert_cmd::Command;
use flate2::read::GzDecoder;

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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("MBR partition 0 at offset 1048576: NTFS, 4 .evtx files"),
        "{stdout}"
    );
    assert!(stdout.contains("(3 allocated, 1 deleted)"), "{stdout}");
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
fn prints_the_report_as_json() {
    let dir = tempfile::tempdir().unwrap();
    let image = unpack("disk.vhdx", dir.path());
    let out = Command::cargo_bin("evtx-recover")
        .unwrap()
        .arg(&image)
        .args(["--json", "--carve", "off", "-o"])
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
    assert_eq!(report["files"].as_array().unwrap().len(), 4);
    assert_eq!(report["carve"], serde_json::Value::Null);
    assert_eq!(report["volumes"][0]["location"]["kind"], "mbr_partition");
    assert_eq!(report["volumes"][0]["status"], "read");
    assert_eq!(json["rebuild"]["inputs"].as_array().unwrap().len(), 4);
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
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to open the image"), "{stderr}");
}
