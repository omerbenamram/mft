#!/usr/bin/env bash
# Regenerates the virtual disk fixtures in this directory.
#
# Made for this repository (MIT/Apache-2.0, like the rest of it). Needs `qemu-img` (QEMU 8.2 was
# used), `mkntfs` (ntfs-3g), `python3` and `gzip`. Every image is stored gzipped (`gzip -9n`, so
# the output does not depend on the time it was made): the images are mostly empty space, and the
# tests unpack them into a temporary directory.
#
# `disk.raw` is the logical content that every image must read back as: 6 MiB + 1536 bytes,
# zero except for
#   - [0, 64 KiB)                  each 512-byte sector stamped with its own offset;
#   - [1 MiB - 2 KiB, 1 MiB + 2 KiB) stamped sectors across the first 1 MiB boundary;
#   - [3 MiB + 512, 3 MiB + 8.5 KiB) pseudo-random bytes (fixed seed);
#   - the last 5 KiB                stamped sectors, up to the end of the disk.
# The size is not a multiple of a VHDX block, a VHD block or a VMDK grain, so the last block or
# grain is partial.
#
# `ntfs.raw` is a 4 MiB NTFS volume made with `mkntfs`; only its VMDK and VHDX forms are kept.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

python3 - <<'PY'
import random
size = 6 * 1024 * 1024 + 1536
buf = bytearray(size)
def stamp(start, end):
    for off in range(start, end, 512):
        text = (b"sector@%012x " % off) * 32
        buf[off:off + 512] = text[:512]
stamp(0, 64 * 1024)
stamp(1024 * 1024 - 2048, 1024 * 1024 + 2048)
rng = random.Random(0x5eed)
start = 3 * 1024 * 1024 + 512
buf[start:start + 8192] = bytes(rng.getrandbits(8) for _ in range(8192))
stamp(size - 5 * 1024, size)
open("disk.raw", "wb").write(buf)
PY

qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse disk.raw disk-monolithic-sparse.vmdk
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse,zeroed_grain=on disk.raw disk-zeroed-grain.vmdk
qemu-img convert -f raw -O vmdk -o subformat=streamOptimized disk.raw disk-stream-optimized.vmdk
qemu-img convert -f raw -O vmdk -o subformat=twoGbMaxExtentSparse disk.raw disk-2gb-sparse.vmdk
qemu-img convert -f raw -O vmdk -o subformat=monolithicFlat disk.raw disk-monolithic-flat.vmdk
qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M disk.raw disk-dynamic.vhdx
qemu-img convert -f raw -O vhdx -o subformat=fixed,block_size=1M disk.raw disk-fixed.vhdx
qemu-img convert -f raw -O vpc -o subformat=dynamic,force_size=on disk.raw disk-dynamic.vhd
qemu-img convert -f raw -O vpc -o subformat=fixed,force_size=on disk.raw disk-fixed.vhd

# A VMDK snapshot: the child holds 4 KiB of 0x43 at offset 512 and reads everything else from its
# parent through parentFileNameHint.
qemu-img create -q -f vmdk -b disk-monolithic-sparse.vmdk -F vmdk disk-child.vmdk
qemu-io -f vmdk -c "write -P 0x43 512 4096" disk-child.vmdk >/dev/null

truncate -s 4M ntfs.raw
mkntfs -q -F -f -s 512 -c 4096 -L vmtest ntfs.raw >/dev/null 2>&1
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse ntfs.raw ntfs.vmdk
qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M ntfs.raw ntfs.vhdx

rm -f "$here"/*.gz
for f in disk.raw disk-*.vmdk disk-*.vhdx disk-*.vhd ntfs.vmdk ntfs.vhdx; do
  gzip -9nc "$f" > "$here/$f.gz"
done
ls -l "$here"
