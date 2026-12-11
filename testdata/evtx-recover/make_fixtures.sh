#!/usr/bin/env bash
# Regenerates the fixtures of the `evtx-recover` tests in this directory.
#
# Made for this repository (MIT/Apache-2.0, like the rest of it). Needs `mkntfs` and `ntfs-3g`
# (ntfs-3g 2022.10.3 was used), FUSE, `qemu-img` (QEMU 8.2 was used), `python3` and `gzip`, and
# the sample logs of an `evtx` checkout (MIT/Apache-2.0, same owner), whose `samples/` directory
# is the first argument. Every image is stored gzipped (`gzip -9n`).
#
# `ntfs.raw` is an 8 MiB NTFS volume (4 KiB clusters) with:
#   - \Windows\System32\winevt\Logs\Security.evtx: `Security_short_selected.evtx`, written into
#     the holes left by deleting every other one of a run of one-cluster files, so that its
#     clusters are in several fragments;
#   - \Windows\System32\winevt\Logs\new-user-security.evtx: `new-user-security.evtx`, in one
#     piece;
#   - \Compressed\Microsoft-Windows-HelloForBusiness%4Operational.evtx: the sample of that name,
#     in a directory that NTFS compresses, so that it is stored as LZNT1 compression units;
#   - \Deleted\MSExchange_Management_wec.evtx: the sample of that name, deleted with `rm`, so
#     that its MFT record is free but keeps its data runs, and its clusters are free;
#   - the chunk of `Microsoft-Windows-LanguagePackSetup%4Operational.evtx` (without its file
#     header) written into free clusters near the end of the volume, outside any file;
#   - the first chunk of `sysmon.evtx`, also outside any file, in two pieces of 32 KiB, as a
#     fragmented file leaves a chunk: its first half at 7 MiB - 512 KiB, its second at
#     7 MiB - 128 KiB. The break is inside one of its records.
# The one-cluster filler files that are left are full of 0xA5 bytes.
#
# `disk.vmdk` is a VMDK (monolithicSparse) and `disk.vhdx` a VHDX (dynamic, 1 MiB blocks) of
# one disk with an MBR whose one partition, at 1 MiB, holds `ntfs.raw`. The tests read the
# volume out of `disk.vmdk`, so `ntfs.raw` itself is not kept.
set -euo pipefail

samples="${1:?usage: make_fixtures.sh <evtx samples dir>}"
samples="$(cd "$samples" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
cleanup() {
  fusermount -u "$work/mnt" 2>/dev/null || umount "$work/mnt" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

truncate -s 8M ntfs.raw
mkntfs -q -F -f -s 512 -c 4096 -L evtxtest ntfs.raw >/dev/null 2>&1
mkdir mnt
ntfs-3g -o compression ntfs.raw mnt

logs=mnt/Windows/System32/winevt/Logs
mkdir -p "$logs" mnt/Compressed mnt/Deleted mnt/Filler

# Fragments for Security.evtx: one-cluster fillers, then a file of zeros over all the free space
# left, then every other filler deleted. Security.evtx can only go into the one-cluster holes.
python3 -c 'import sys; sys.stdout.buffer.write(b"\xa5" * 4096)' > filler
for i in $(seq 0 39); do cp filler "mnt/Filler/f$i"; done
dd if=/dev/zero of=mnt/Filler/rest bs=4096 2>/dev/null || true
sync
for i in $(seq 0 2 39); do rm "mnt/Filler/f$i"; done
sync
cp --sparse=never "$samples/Security_short_selected.evtx" "$logs/Security.evtx"
sync
rm mnt/Filler/rest
sync
cp --sparse=never "$samples/new-user-security.evtx" "$logs/new-user-security.evtx"

# 0x810: FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_COMPRESSED. Files made in it are compressed.
python3 -c 'import os; os.setxattr("mnt/Compressed", "system.ntfs_attrib_be", (0x810).to_bytes(4, "big"))'
cp --sparse=never "$samples/Microsoft-Windows-HelloForBusiness%4Operational.evtx" mnt/Compressed/

cp --sparse=never "$samples/MSExchange_Management_wec.evtx" mnt/Deleted/
sync
rm mnt/Deleted/MSExchange_Management_wec.evtx
sync
fusermount -u mnt 2>/dev/null || umount mnt

# The carved-only chunks, in clusters that the files above don't reach.
python3 - "$samples" <<'PY'
import os, sys
def chunk(name):
    data = open(os.path.join(sys.argv[1], name), "rb").read()[4096:4096 + 65536]
    assert data[:8] == b"ElfChnk\0"
    return data
language = chunk("Microsoft-Windows-LanguagePackSetup%4Operational.evtx")
sysmon = chunk("sysmon.evtx")
with open("ntfs.raw", "r+b") as f:
    for offset, piece in [
        (7 * 1024 * 1024 - 256 * 1024, language),
        (7 * 1024 * 1024 - 512 * 1024, sysmon[:32768]),
        (7 * 1024 * 1024 - 128 * 1024, sysmon[32768:]),
    ]:
        f.seek(offset)
        assert f.read(len(piece)) == bytes(len(piece)), "the clusters are in use"
        f.seek(offset)
        f.write(piece)
PY

python3 - <<'PY'
import struct
volume = open("ntfs.raw", "rb").read()
start = 2048  # sectors: 1 MiB
mbr = bytearray(512)
mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x07, b"\0\0\0", start, len(volume) // 512)
mbr[510:512] = b"\x55\xaa"
disk = bytes(mbr) + bytes(start * 512 - 512) + volume
open("disk.raw", "wb").write(disk)
PY
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse disk.raw disk.vmdk
qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M disk.raw disk.vhdx

rm -f "$here"/*.gz
gzip -9nc disk.vmdk > "$here/disk.vmdk.gz"
gzip -9nc disk.vhdx > "$here/disk.vhdx.gz"
ls -l "$here"
