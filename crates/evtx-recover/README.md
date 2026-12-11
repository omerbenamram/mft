# `evtx-recover` — event logs from a disk image, in one step

`evtx-recover` takes a disk image and recovers the Windows event logs (EVTX) on it, from two
sources at once:

- **The file system.** Each NTFS volume of the image (the image itself, or a partition of its MBR
  or GPT) has its MFT read, and every `.evtx` file it names is read through NTFS: allocated files,
  and deleted files whose MFT record still holds their data runs. Following the data runs gives a
  fragmented or NTFS-compressed log whole, which a signature carver can't.
- **Carving.** The whole image is carved for EVTX chunks and for records outside any chunk, with
  the carver of the [`evtx`](https://github.com/omerbenamram/evtx) crate. This covers slack,
  unallocated space, areas outside any volume, and logs whose file is gone.

The records of both are written as one `.evtx` file for each log (computer and channel), each
record once, by `evtx::rebuild`. The report says, for each log, how many records came only from
files read through the file system, how many only from carving, and how many from both.

The image is read in place, in any format the workspace opens: raw, E01 (EWF), AFF, VMDK, VHD
or VHDX. Nothing is converted or copied.

## Command line

```text
evtx-recover disk.E01 -o recovered
```

It prints a summary and writes into `recovered/`:

- one rebuilt `.evtx` file for each log, named `<channel>_<computer>.evtx` (with `_gen2` and on
  for a log that was cleared, and `unknown-log.evtx` for records that name no log);
- `rebuild-report.json`: for each file written, its records, its first and last record, and the
  record IDs missing from it (see `evtx::rebuild`);
- `recover-report.json`: the volumes found, each `.evtx` file found (volume, MFT record, path,
  allocated or deleted, size, whether it is compressed or fragmented, how many records it gave,
  and why it was not read if it was not), what carving found, and for each log where its records
  were found.

`--json` prints `recover-report.json` instead of the summary. `--no-carve` reads only the files,
`--no-lone-records` carves only whole chunks, and `--no-recover-records` leaves out the old
records in the slack of each chunk. It refuses to replace a file in the output directory unless
given `--overwrite`. It exits with status 1 and a message when the image can't be opened or the
output can't be written. An image with no NTFS volume, or with no logs, is no error: the summary
says what was found.

## Library

```rust,no_run
use evtx_recover::{RecoverOptions, recover_path};

let report = recover_path("evidence/disk.E01", "recovered", &RecoverOptions::default())?;
println!(
    "{} records: {} through the file system only, {} carved only, {} both",
    report.records.found,
    report.records.file_system_only,
    report.records.carved_only,
    report.records.both,
);
# Ok::<(), evtx_recover::Error>(())
```

`recover` takes an image already opened, as an `Arc<dyn forensic_image::ReadAt>`.

## What to know

- **Which records are the same.** A record found twice is one record when its log, record ID,
  timestamp and XML rendering are the same, as `evtx::rebuild` compares them. A record carved
  outside its chunk whose template was not found comes out with a template made up from its
  values: it renders differently from the same record read with its chunk, so it is counted as
  one more record, under the unknown log. `carved_only_outside_evtx_files` counts the records
  carved only outside the clusters of allocated `.evtx` files, which leaves out such records of
  a fragmented log.
- **Deleted files.** A deleted file is read from the clusters its MFT record names. Those
  clusters are free, and may hold another file's data since: `clusters_now_in_use` says how many
  of them `$Bitmap` marks in use now, and only what parses as EVTX is kept.
- **What is not read.** EFS-encrypted files and BitLocker volumes are not decrypted, and are
  reported as not read. Volume shadow copies are not read as such (carving finds their chunks).
  A volume that no partition table names is not looked for through NTFS (carving covers it), nor
  is a file system other than NTFS. Partitions are found with 512-byte sectors in an MBR, and with
  512- or 4096-byte sectors in a GPT.
- **Limits.** At most 65,536 `.evtx` files are read (`--max-files`), each up to 4 GiB (the most an
  EVTX file holds), and at most 16 times the image's size plus 4 GiB from all files together. What
  a limit leaves out is reported.
- **The rebuild's own source counts.** `evtx::rebuild` is given the chunks of the files and the
  carved ones as one EVTX source, so its count of where each record was found can't tell carved
  chunks from others. That count (`sources`) is left out of `rebuild-report.json`; the counts of
  `recover-report.json` take its place.
