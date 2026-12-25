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

PGO_DATA_DIR=${PGO_DATA_DIR:-/tmp/mft-pgo-data}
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

echo "Building instrumented binary"
RUSTFLAGS="-Cprofile-generate=$PGO_DATA_DIR" \
    cargo build --release --bin mft_dump --target "$TARGET"

echo "Running instrumented binary"
for format in jsonl json csv bodyfile; do
    "$BIN" samples/MFT -o "$format" -f /dev/null --no-confirm-overwrite
done

echo "Merging profile data"
llvm-profdata merge -o "$PGO_DATA_DIR/merged.profdata" "$PGO_DATA_DIR"

echo "Building binary with profile data"
RUSTFLAGS="-Cprofile-use=$PGO_DATA_DIR/merged.profdata" \
    cargo build --release --bin mft_dump --target "$TARGET"

echo "PGO-optimized binary written to: $BIN"
