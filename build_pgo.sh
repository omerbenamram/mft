#!/bin/bash
# Builds a profile-guided-optimized `mft_dump`.
#
# Needs `llvm-profdata` of rustc's LLVM version: `rustup component add llvm-tools`.
set -euo pipefail

get_default_target() {
    case "$(uname -sm)" in
    "Darwin x86_64") echo "x86_64-apple-darwin" ;;
    "Darwin arm64") echo "aarch64-apple-darwin" ;;
    "Linux x86_64") echo "x86_64-unknown-linux-gnu" ;;
    "Linux aarch64") echo "aarch64-unknown-linux-gnu" ;;
    *) echo "unknown" ;;
    esac
}

TARGET=${TARGET:-$(get_default_target)}
if [ "$TARGET" = "unknown" ]; then
    echo "Error: Unable to determine default target. Please specify TARGET explicitly."
    exit 1
fi

# The profile is kept in the build folder of this checkout. In a folder that checkouts share, such
# as /tmp, two builds at the same time mix their profiles.
PGO_DATA_DIR="$PWD/target/$TARGET/pgo-data"
# LLVM reads a % in this path as a pattern, such as %p for the id of the process, and the
# instrumented mft_dump then writes its profile to another folder.
if [[ $PGO_DATA_DIR == *%* ]]; then
    echo "Error: LLVM reads the % in $PGO_DATA_DIR as a pattern. Build in another folder." >&2
    exit 1
fi
BIN="./target/$TARGET/release/mft_dump"

# llvm-profdata must match rustc's LLVM, so the one of rustup's llvm-tools component comes first.
LLVM_TOOLS="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/bin"
if [ -x "$LLVM_TOOLS/llvm-profdata" ]; then
    PATH="$LLVM_TOOLS:$PATH"
fi

echo "Using target: $TARGET"
echo "Using llvm-profdata at: $(which llvm-profdata) ($(llvm-profdata --version | head -2 | tail -1))"

echo "Cleaning up previous profile data"
rm -rf "$PGO_DATA_DIR"

# Both builds are this command, with a different flag for rustc and nothing else. A profile names
# each function by its symbol, and the symbols of a crate change with its features: a profile from
# a build with other features matches no function of `mft`.
#
# Cargo splits RUSTFLAGS at spaces, which the path of the checkout may have. It does not split
# CARGO_ENCODED_RUSTFLAGS there.
build() {
    CARGO_ENCODED_RUSTFLAGS="$1" cargo build --release --bin mft_dump --target "$TARGET"
}

echo "Building instrumented binary"
build "-Cprofile-generate=$PGO_DATA_DIR"

echo "Running instrumented binary"
for format in jsonl json csv bodyfile; do
    "$BIN" samples/MFT -o "$format" -f /dev/null --no-confirm-overwrite
done

echo "Merging profile data"
llvm-profdata merge -o "$PGO_DATA_DIR/merged.profdata" "$PGO_DATA_DIR"

echo "Building binary with profile data"
build "-Cprofile-use=$PGO_DATA_DIR/merged.profdata"

echo "PGO-optimized binary written to: $BIN"
