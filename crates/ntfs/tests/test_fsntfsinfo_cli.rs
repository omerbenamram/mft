use assert_cmd::cargo::cargo_bin_cmd;
use predicates::str::contains;
use std::path::Path;

/// Runs `ntfs-info -B <output> <image>`, and checks that the bodyfile has the root directory.
fn assert_bodyfile_is_written(image: &Path, output: &Path) {
    cargo_bin_cmd!("ntfs-info")
        .arg("-B")
        .arg(output)
        .arg(image)
        .assert()
        .success();
    let body = std::fs::read_to_string(output).unwrap();
    assert!(body.contains("|\\|"), "expected root path in bodyfile");
}
mod common;

#[test]
fn ntfsinfo_volume_subcommand_works() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg(&img_path).arg("volume");
    cmd.assert()
        .success()
        .stdout(contains("bytes_per_sector: 512"))
        .stdout(contains("cluster_size: 1024"));
}

#[test]
fn ntfsinfo_c_style_e_single_entry_works() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-E").arg("32").arg(&img_path);
    cmd.assert()
        .success()
        .stdout(contains("record_number: 32"))
        .stdout(contains("best_name: mult1.dat"));
}

#[test]
fn ntfsinfo_c_style_hierarchy_prints_and_does_not_panic() {
    let img_path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-H").arg(&img_path);
    cmd.assert()
        .success()
        .stdout(contains("File system hierarchy:"))
        .stdout(contains("\\$MFT"));
}

#[test]
fn ntfsinfo_c_style_bodyfile_writes_file() {
    let img_path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    assert_bodyfile_is_written(&img_path, &tmp.path().join("bodyfile.txt"));
}

/// `$Bitmap` of this volume is 752 bytes without a line break, so standard output still holds all
/// of it when the command ends.
#[cfg(target_os = "linux")]
#[test]
fn ntfsinfo_read_reports_a_last_write_to_standard_output_that_fails() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    // Not `assert_cmd`, which gives the command a pipe as its standard output.
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_ntfs-info"))
        .arg(&img_path)
        .args(["read", "6"])
        .stdout(std::fs::File::create("/dev/full").unwrap())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error: No space left on device"),
        "{stderr}"
    );
}

/// The bodyfile of this small volume fits in the tool's buffer, so its only write is the last one.
/// A file size limit of zero makes that write fail, like a full disk.
#[cfg(unix)]
#[test]
fn ntfsinfo_bodyfile_reports_a_last_write_that_fails() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("bodyfile.txt");
    assert_bodyfile_is_written(&img_path, &output);
    assert!(std::fs::metadata(&output).unwrap().len() < 8192);
    std::fs::remove_file(&output).unwrap();

    // Without the `trap`, the signal for a file that is too large would end the tool.
    let limited = "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\"";
    assert_cmd::Command::new("sh")
        .args(["-c", limited, env!("CARGO_BIN_EXE_ntfs-info"), "-B"])
        .arg(&output)
        .arg(&img_path)
        .assert()
        .code(1)
        .stderr(contains("error: File too large"));
}

#[test]
fn ntfsinfo_c_style_f_strict_fails_for_deleted_paths() {
    // On the undelete fixture, these files are deleted and typically not present in directory indexes,
    // so strict -F should fail.
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-F").arg("\\mult1.dat").arg(&img_path);
    cmd.assert().failure().stderr(contains("Not found"));
}

#[test]
fn ntfsinfo_c_style_f_strict_is_case_insensitive_for_ascii_names() {
    // `$MFT` exists on all NTFS volumes. Root is typically case-insensitive, so `$mft` should
    // resolve to the same entry.
    let img_path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-F").arg("\\$mft").arg(&img_path);
    cmd.assert().success().stdout(contains("mft_entry: 0"));
}

#[test]
fn ntfsinfo_usn_n_a_is_success() {
    // Most small fixtures do not contain a USN journal; tool should report N/A and exit 0.
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-U").arg(&img_path);
    cmd.assert()
        .success()
        .stdout(contains("USN change journal: N/A"));
}

/// Runs `ntfs-info` with `args`, and checks that it refuses to write to `output` and leaves it as
/// it was.
fn assert_output_is_refused(args: &[&str], output: &Path, before: &[u8]) {
    let assert = cargo_bin_cmd!("ntfs-info").args(args).assert();
    // Not `assert_eq!`, which would print the whole image.
    assert!(
        std::fs::read(output).unwrap() == before,
        "{args:?} changed {}",
        output.display()
    );
    assert
        .failure()
        .stderr(contains(output.to_str().unwrap()))
        .stderr(contains("already holds data"));
}

#[test]
fn ntfsinfo_c_style_bodyfile_does_not_overwrite_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, before)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let path = image.to_str().unwrap();
    assert_output_is_refused(&["-B", path, path], &image, &before);
}

#[test]
fn ntfsinfo_hierarchy_bodyfile_does_not_overwrite_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, before)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let path = image.to_str().unwrap();
    let args = [path, "hierarchy", "--bodyfile", path];
    assert_output_is_refused(&args, &image, &before);
}

#[test]
fn ntfsinfo_read_out_does_not_overwrite_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, before)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let path = image.to_str().unwrap();
    assert_output_is_refused(&[path, "read", "4", "--out", path], &image, &before);
}

#[test]
fn ntfsinfo_read_refuses_an_output_with_data_before_it_reads_the_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, _)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let output = tmp.path().join("old.bin");
    std::fs::write(&output, b"earlier").unwrap();
    // The image has no such entry, so an error about the output shows that it was checked first.
    let args = [
        image.to_str().unwrap(),
        "read",
        "99999999",
        "--out",
        output.to_str().unwrap(),
    ];
    assert_output_is_refused(&args, &output, b"earlier");
}

#[test]
fn ntfsinfo_read_that_fails_creates_no_output() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, _)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let output = tmp.path().join("stream.bin");
    cargo_bin_cmd!("ntfs-info")
        .arg(&image)
        .args(["read", "99999999", "--out"])
        .arg(&output)
        .assert()
        .failure();
    assert!(!output.exists());
}

#[test]
fn ntfsinfo_read_out_writes_the_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, _)) = common::copy_raw_image(&tmp) else {
        return;
    };
    let output = tmp.path().join("stream.bin");
    let stdout = cargo_bin_cmd!("ntfs-info")
        .arg(&image)
        .args(["read", "4"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    cargo_bin_cmd!("ntfs-info")
        .arg(&image)
        .args(["read", "4", "--out"])
        .arg(&output)
        .assert()
        .success();
    assert!(!stdout.is_empty());
    assert!(std::fs::read(&output).unwrap() == stdout);
}

#[test]
fn ntfsinfo_c_style_bodyfile_writes_to_an_existing_empty_file() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let output = tempfile::NamedTempFile::new().unwrap();
    assert_bodyfile_is_written(&img_path, output.path());
}

#[test]
fn ntfsinfo_c_style_bodyfile_does_not_overwrite_another_file() {
    let img_path = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("old.txt");
    std::fs::write(&output, b"earlier").unwrap();
    let args = ["-B", output.to_str().unwrap(), img_path.to_str().unwrap()];
    assert_output_is_refused(&args, &output, b"earlier");
}
