use assert_cmd::cargo::cargo_bin_cmd;
use predicates::str::contains;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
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
    let out_path = tmp.path().join("bodyfile.txt");

    let mut cmd = cargo_bin_cmd!("ntfs-info");
    cmd.arg("-B").arg(&out_path).arg(&img_path);
    cmd.assert().success();

    let body = std::fs::read_to_string(out_path).unwrap();
    assert!(body.contains("|\\|"), "expected root path in bodyfile");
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

/// Copies the raw image fixture into `dir`, so that a test never points an output at the fixture.
/// Returns the copy and its bytes, or `None` when the fixture is missing.
fn copy_raw_image(dir: &tempfile::TempDir) -> Option<(PathBuf, Vec<u8>)> {
    let fixture = common::undelete7_fixture_path("7-ntfs-undel.dd");
    if !common::ensure_fixture(&fixture) {
        return None;
    }
    let bytes = std::fs::read(fixture).unwrap();
    let copy = dir.path().join("img.dd");
    std::fs::write(&copy, &bytes).unwrap();
    Some((copy, bytes))
}

/// Runs `ntfs-info` with `args`, and checks that it refuses to write to `output` and leaves it as
/// it was.
fn assert_output_is_refused(args: &[&OsStr], output: &Path, before: &[u8]) {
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
    let Some((image, before)) = copy_raw_image(&tmp) else {
        return;
    };
    let path = image.as_os_str();
    assert_output_is_refused(&["-B".as_ref(), path, path], &image, &before);
}

#[test]
fn ntfsinfo_hierarchy_bodyfile_does_not_overwrite_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, before)) = copy_raw_image(&tmp) else {
        return;
    };
    let path = image.as_os_str();
    let args = [path, "hierarchy".as_ref(), "--bodyfile".as_ref(), path];
    assert_output_is_refused(&args, &image, &before);
}

#[test]
fn ntfsinfo_read_out_does_not_overwrite_the_image() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, before)) = copy_raw_image(&tmp) else {
        return;
    };
    let path = image.as_os_str();
    let args = [path, "read".as_ref(), "4".as_ref(), "--out".as_ref(), path];
    assert_output_is_refused(&args, &image, &before);
}

#[test]
fn ntfsinfo_read_refuses_an_output_with_data_before_it_reads_the_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, _)) = copy_raw_image(&tmp) else {
        return;
    };
    let output = tmp.path().join("old.bin");
    std::fs::write(&output, b"earlier").unwrap();
    // The image has no such entry, so an error about the output shows that it was checked first.
    let args = [
        image.as_os_str(),
        "read".as_ref(),
        "99999999".as_ref(),
        "--out".as_ref(),
        output.as_os_str(),
    ];
    assert_output_is_refused(&args, &output, b"earlier");
}

#[test]
fn ntfsinfo_read_that_fails_creates_no_output() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((image, _)) = copy_raw_image(&tmp) else {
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
    let Some((image, _)) = copy_raw_image(&tmp) else {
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
    let img_path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let output = tempfile::NamedTempFile::new().unwrap();
    cargo_bin_cmd!("ntfs-info")
        .arg("-B")
        .arg(output.path())
        .arg(&img_path)
        .assert()
        .success();
    let body = std::fs::read_to_string(output.path()).unwrap();
    assert!(body.contains("|\\|"), "expected root path in bodyfile");
}

#[test]
fn ntfsinfo_c_style_bodyfile_does_not_overwrite_another_file() {
    let img_path = common::ntfs_fixture_path("ntfs1-gen0.aff");
    if !common::ensure_fixture(&img_path) {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("old.txt");
    std::fs::write(&output, b"earlier").unwrap();
    let args = ["-B".as_ref(), output.as_os_str(), img_path.as_os_str()];
    assert_output_is_refused(&args, &output, b"earlier");
}
