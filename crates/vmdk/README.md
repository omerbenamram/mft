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
  file name next to the snapshot.

Anything else is an error, not a guess: ESXi `VMFSSPARSE` (`COWD`) and `SESPARSE` extents and raw
device mappings return `Error::Unsupported`, and a damaged table returns `Error::Corrupt` with the
file and offset.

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
