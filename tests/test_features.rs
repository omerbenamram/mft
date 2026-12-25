//! The features of the crate are part of its API: a manifest that names one stops resolving
//! when the feature goes.

use std::collections::BTreeSet;
use std::process::Command;

/// Cargo makes a feature of an optional dependency, under the dependency's name, unless
/// every feature that turns the dependency on writes `dep:` before it. Such a feature
/// disappears with the dependency, which breaks a manifest that names it.
#[test]
fn an_optional_dependency_is_not_a_feature() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .arg("--manifest-path")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .expect("cargo metadata should run");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let features: BTreeSet<&str> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == env!("CARGO_PKG_NAME"))
        .expect("the metadata should list this package")["features"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();

    assert_eq!(features, BTreeSet::from(["default", "mft_dump"]));
}
