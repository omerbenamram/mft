#!/bin/bash
# Runs the tests and the doc tests of the workspace as CI does: with the two test images of
# AFFLIBv3, which the repository does not hold, and failing when a fixture is missing. Arguments go
# to both cargo commands: CI passes --all-features on Linux.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=$(<external/refs/repos/sshock__AFFLIBv3.commit)
dest="external/refs/repos/sshock__AFFLIBv3@$commit/tests"
mkdir -p "$dest"
for name in encrypted.aff encrypted.raw; do
    [ -f "$dest/$name" ] || curl -sSfL --retry 3 -o "$dest/$name" \
        "https://raw.githubusercontent.com/sshock/AFFLIBv3/$commit/tests/$name"
done

# Without this, a test whose fixture is missing is skipped without a word.
export NTFS_TESTDATA_REQUIRED=1
# `${1+"$@"}`: the bash of macOS fails on an empty "$@" under `set -u`.
cargo test --workspace --exclude ntfs-explorer-gui --all-targets ${1+"$@"}
# `--all-targets` leaves out the doc tests, which include the examples of each README.md.
cargo test --workspace --exclude ntfs-explorer-gui --doc ${1+"$@"}
