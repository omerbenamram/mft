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

A descriptor names its extent files. A relative name whose parts are all plain file names (no
`..`, and no `:`, so no drive letter in any part) is joined to the descriptor's directory, as
VMware and qemu do. Any other name, such as an absolute one or one with `..`, is looked for by
its file name beside the descriptor, with a warning in the log; libvmdk does this with every name.
qemu would follow such a name, but evidence is rarely where the virtual machine kept it, and a
crafted descriptor must not make a file of the examining machine read as the disk. The same
names are accepted on every host. Only regular files are opened, so a name that points at a FIFO
or a device is refused.

Every extent file must exist when the disk is opened, and the header of each sparse extent is
checked then. A file is only opened when it is first read, and its grain directory is loaded
then. At most 32 extent files of a disk and its parents are open at one time, and the grain
directories and caches held for them are kept to about 256 MiB; the least recently read are
closed first. So a split disk with many snapshots does not run out of file descriptors.

Anything else is an error, not a guess: a file that is neither a sparse extent nor a descriptor
returns `Error::Unrecognized`. ESXi `VMFSSPARSE` (`COWD`) and `SESPARSE` extents, VMware
change-tracking files (`-ctk.vmdk`, told by that name, since no reference documents how they
start) and raw device mappings return `Error::Unsupported`, and a damaged table returns `Error::Corrupt` with the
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
