# disk-image

Opens a disk image of any format that this workspace reads, and reads it as one byte array
through `forensic_image::ReadAt`: raw images, EWF (`.E01`, `.S01`, `.Ex01`), AFF, VMDK, VHD and
VHDX.

`Image::open` chooses the format by the file's content: the signature at its start, or a VHD
footer at its end. The file's extension decides only when no signature matches. A `.vmdk`
without a signature is opened as a descriptor when it is one, and as raw data otherwise (an ESXi
`-flat.vmdk`). An ESXi `SESPARSE` extent (under any name) and a change-tracking file
(`-ctk.vmdk`) are refused as unsupported, not read as raw data. A file with the extension of
another format, but without its signature, gets that format's error. Anything else is a raw
image.

The crate exists so that a tool can open any image without depending on a file system crate.
The `ntfs` crate re-exports it as `ntfs::image`.

## Example

```rust,no_run
use disk_image::{Image, ReadAt};

let image = Image::open("evidence/server.vmdk")?;
let mut sector0 = [0u8; 512];
image.read_exact_at(0, &mut sector0)?;
# Ok::<(), std::io::Error>(())
```
