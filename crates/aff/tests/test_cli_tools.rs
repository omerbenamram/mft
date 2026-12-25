use assert_cmd::Command;
use predicates::prelude::*;

mod common;

#[cfg(feature = "crypto")]
#[test]
fn test_aff_cat_decrypts_afflib_fixture() {
    let aff_path = common::afflib_fixture_path("encrypted.aff");
    let raw_path = common::afflib_fixture_path("encrypted.raw");
    if !common::ensure_fixture(&aff_path) || !common::ensure_fixture(&raw_path) {
        return;
    }
    let raw = std::fs::read(&raw_path).unwrap();

    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("aff-cat"));
    cmd.arg(&aff_path).arg("--passphrase").arg("password");

    cmd.assert().success().stdout(predicate::eq(raw));
}

#[test]
fn test_aff_info_runs_and_reports_len() {
    let aff_path = common::afflib_fixture_path("encrypted.aff");
    if !common::ensure_fixture(&aff_path) {
        return;
    }

    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("aff-info"));
    cmd.arg(&aff_path);

    cmd.assert()
        .success()
        .stdout(predicate::str::contains("len: 32"));
}

#[cfg(feature = "crypto")]
#[test]
fn test_aff_cat_unseals_with_a_key_file() {
    Command::new(assert_cmd::cargo::cargo_bin!("aff-cat"))
        .arg(common::aff_fixture_path("sealed.bin"))
        .arg("--unseal-keyfile")
        .arg(common::aff_fixture_path("recipient-2048.key"))
        .assert()
        .success()
        .stdout(predicate::eq(common::aff_fixture("content.raw")));
}

/// Runs `aff-verify` on an image that is one file.
#[cfg(feature = "crypto")]
fn aff_verify(image: &[u8]) -> assert_cmd::assert::Assert {
    Command::new(assert_cmd::cargo::cargo_bin!("aff-verify"))
        .arg(common::temp_file(image).path())
        .assert()
}

#[cfg(feature = "crypto")]
#[test]
fn test_aff_verify_exits_nonzero_on_bad_signature() {
    let mut image = common::aff_fixture("signed.bin");
    aff_verify(&image).success();

    common::damage(&mut image, b"affconvert");
    aff_verify(&image)
        .failure()
        .stdout(predicate::str::contains("Bad\tacquisition_commandline\n"));
}

#[cfg(feature = "crypto")]
#[test]
fn test_aff_verify_exits_nonzero_on_a_page_or_a_size_without_a_signature() {
    let signed = common::aff_fixture("signed.bin");
    let without = |signature: &str| {
        let mut segments = common::aff1_segments(&signed);
        segments.retain(|(name, ..)| *name != signature);
        common::aff1_file(&segments)
    };

    // `affverify` accepts the sizes without a signature. A changed size changes the content.
    for name in ["page1", "pagesize", "imagesize"] {
        aff_verify(&without(&format!("{name}/sha256")))
            .failure()
            .stdout(predicate::str::contains(format!(
                "MissingSignature\t{name}\n"
            )));
    }
    // Like `affverify`, this accepts other segments without a signature.
    aff_verify(&without("md5/sha256"))
        .success()
        .stdout(predicate::str::contains("MissingSignature\tmd5\n"));
}
