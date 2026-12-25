#!/bin/bash
# Builds the macOS release binaries of mft_dump and evtx-recover for the targets given, into
# dist/.
#
# release.yml runs this on GitHub's Macs, one target on each. RELEASING.md says when to run it on
# another Mac. A Mac with Apple silicon builds both targets: Rosetta runs the Intel build for its
# profile.
set -euo pipefail

# The shell of the caller must not change what is built. An empty RUSTFLAGS also makes cargo
# pass over the flags of its config files. build_pgo.sh sets its own for mft_dump.
unset MACOSX_DEPLOYMENT_TARGET
export RUSTFLAGS=

# A folder of its own for the profile, so that two builds at once on one Mac do not share one.
PGO_DATA_DIR=$(mktemp -d)
export PGO_DATA_DIR
trap 'rm -rf "$PGO_DATA_DIR"' EXIT

# release.yml builds the other binaries with `stable` too: change the two together.
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-stable}

targets=$(IFS=,; echo "$*")
rustup toolchain install "$RUSTUP_TOOLCHAIN" --no-self-update --component llvm-tools --target "$targets"

version="v$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
mkdir -p dist
for target in "$@"; do
    TARGET=$target ./build_pgo.sh
    cargo build --release -p evtx-recover --target "$target"
    # release.yml has the same list for the other targets: change the two together.
    for tool in mft_dump evtx-recover; do
        cp "target/$target/release/$tool" "dist/$tool-$version-$target"
    done
done
