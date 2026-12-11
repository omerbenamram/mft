# vmdk

Read-only reader for VMware virtual disks (VMDK). `VmdkImage` implements the workspace's
`forensic_image::ReadAt`, so a VMDK can be read like a raw disk image.

## What it reads

- Flat extents: `monolithicFlat`, `twoGbMaxExtentFlat`, and ESXi `vmfs` disks (the descriptor
  `.vmdk` with its `-flat.vmdk`).
- Hosted sparse extents (`KDMV`): `monolithicSparse` and `twoGbMaxExtentSparse`, including
  zeroed grains and the redundant grain directory.
- `streamOptimized` disks: compressed grains, with the grain directory in the header or found
  through the footer.
- `ZERO` extents.
- Snapshots (`parentCID`, `parentFileNameHint`): unallocated grains are read from the parent,
  after the parent's `CID` is checked. The parent is looked for at the hinted path and then by its
  file name next to the snapshot; a candidate that does not open or has another `CID` is skipped.

## Where extent files are looked for

A descriptor names its extent files. A name relative to the descriptor's directory, without
`..`, is joined to it, as VMware and qemu do. An absolute name, or one with `..`, is looked for by
its file name beside the descriptor, with a warning in the log; libvmdk does this with every name.
qemu would follow such a name, but evidence is rarely where the virtual machine kept it, and a
crafted descriptor must not make a file of the examining machine read as the disk. Only regular
files are opened, so a name that points at a FIFO or a device is refused.

Anything else is an error, not a guess: a file that is neither a sparse extent nor a descriptor
returns `Error::Unrecognized`, ESXi `VMFSSPARSE` (`COWD`) and `SESPARSE` extents and raw
device mappings return `Error::Unsupported`, and a damaged table returns `Error::Corrupt` with the
file and offset. A grain directory entry of 1 in an extent with zeroed-grain entries is
`Error::Corrupt`: VMware's specification defines 1 only for a grain table entry.

## Example

```rust,no_run
use forensic_image::ReadAt;
use vmdk::VmdkImage;

let disk = VmdkImage::open("server.vmdk")?;
println!("{} bytes, {}", disk.len(), disk.descriptor().create_type);
let mut sector0 = [0u8; 512];
disk.read_exact_at(0, &mut sector0)?;
# Ok::<(), vmdk::Error>(())
```
