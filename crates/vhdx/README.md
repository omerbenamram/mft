# vhdx

Read-only readers for Hyper-V and Virtual PC virtual disks. `VhdxImage` (`.vhdx`, `.avhdx`) and
`VhdImage` (`.vhd`, `.avhd`) implement the workspace's `forensic_image::ReadAt`, so a virtual
disk can be read like a raw disk image.

## What it reads

- VHDX ([MS-VHDX]): fixed, dynamic and differencing disks, 512- and 4096-byte logical sectors.
  A file that was not closed cleanly has its log replayed in memory first, as Hyper-V would on
  open; the file is not changed. Unknown required regions or metadata items are refused.
- VHD (Virtual Hard Disk Image Format Specification 1.0): fixed, dynamic and differencing disks,
  with the per-block sector bitmaps.
- Differencing disks open their parent chain. A parent is looked for at the paths its child
  records and then by its file name next to the child, and is used only when its identity
  matches: the `DataWriteGuid` for VHDX, the unique ID for VHD.

Anything else is an error, not a guess: `Error::Unsupported` for a feature this crate does not
read, `Error::Corrupt` with the file and offset for damaged structures.

## Example

```rust,no_run
use forensic_image::ReadAt;
use vhdx::VhdxImage;

let disk = VhdxImage::open("dc01.vhdx")?;
println!("{} bytes, log replayed: {}", disk.len(), disk.log_replayed());
let mut sector0 = [0u8; 512];
disk.read_exact_at(0, &mut sector0)?;
# Ok::<(), vhdx::Error>(())
```
