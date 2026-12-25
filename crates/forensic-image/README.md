# `forensic-image` — shared random-access trait

This crate provides a tiny abstraction (`ReadAt`) for random-access reads over disk-image-like
sources (raw files, AFF, EWF, etc.). It also holds what the image readers share: `RawImage`,
`ReadAtCursor` (which reads any `ReadAt` as `Read + Seek`), the `Error` type of the VMDK, VHD
and VHDX readers, and the `linked` module, which finds and checks the files that an image names
by path (the parent of a differencing disk, a VMDK extent) and opens a chain of parents.
The `output` module is for the tools that read images: it opens an output file only where no data
is, so that a tool cannot write over its evidence.

## Example

```rust,no_run
use forensic_image::ReadAt;
use std::sync::Arc;

# fn open_some_image() -> Arc<dyn ReadAt> { todo!() }
let img = open_some_image();
let mut sector0 = [0u8; 512];
img.read_exact_at(0, &mut sector0)?;
# Ok::<(), std::io::Error>(())
```


