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

Each file, read through NTFS as it is needed, and the carve are inputs of their own to
`evtx::rebuild`, which writes each record once, into a set of `.evtx` files for each log
(computer and channel), and reports how many records of each file came from each input.

The image is read in place, in any format the workspace opens: raw, E01 (EWF), AFF, VMDK, VHD
or VHDX. Nothing is converted or copied.

## Command line

```text
evtx-recover disk.E01 -o recovered
```

It prints a summary and writes into `recovered/`:

- the rebuilt `.evtx` files of each log, named `<channel>_<computer>.evtx` (with `_gen2` and on
  for a log that was cleared, and `unknown-log.evtx` for records that name no log);
- `rebuild-report.json`, the report of `evtx::rebuild`: for each file written, its records, how
  many came from each input, where they were found (chunk, compressed chunk, slack, lone record)
  and the record IDs missing; and for each input, what it held and what was lost;
- `recover-report.json`, this tool's own report: the volumes and partition tables found, each
  `.evtx` file found (volume, MFT record, path, allocated or deleted, size, how it is stored,
  fragments, and its number among the rebuild's inputs, or why it was not read), and what
  carving found, with the carve's number among the inputs. The inputs are numbered in the order
  of the files, and the carve comes last.

`--json` prints both reports as one JSON object, `{"recover": ..., "rebuild": ...}`, instead of
the summary. `--carve off` reads only the files; `--carve chunks`, `lone-records` or
`lone-records-and-manifests` (the default) say what the image is carved for.
The carver uses lone records to locate parts of fragmented chunks. `--carve chunks` skips
that search and can miss records from those chunks too. A blank channel appears as
`unknown channel` in the summary and stays empty in JSON.
`--no-slack-records` leaves out the old records in the slack of each chunk. It refuses to
replace a file in the output directory unless given `--overwrite`, and never replaces the image.
If other `.evtx` files are present, it leaves them untouched and warns on standard error. Use
the files listed in `rebuild-report.json` to identify the logs from this run.

The exit status also applies to `--json`.

- **0** means recovery completed, even if no NTFS volumes or logs were found. Gaps in record
  IDs alone do not indicate a read failure.
- **1** means the image could not be opened or carved, or the output could not be written.
- **2** means the command-line arguments were invalid.
- **3** means partial results were written. The scan skipped a volume or file, a read failed,
  or the rebuild lost data. Check `incomplete` in `recover-report.json` for the whole run.
  The same field in `rebuild-report.json` covers only the inputs passed to the rebuild.

## Library

```rust,no_run
use evtx_recover::{Carving, RecoverOptions, Scan, recover_path};

let options = RecoverOptions::new().carving(Carving::Scan(Scan::LoneRecords));
let report = recover_path("evidence/disk.E01", "recovered", &options)?;
for log in report.logs() {
    println!(
        "{:?}: {} records, {} from files read through NTFS, {} from the carve",
        log.log, log.records, log.from_files, log.from_carve,
    );
}
# Ok::<(), evtx_recover::Error>(())
```

`recover` takes an image already opened, as an `Arc<dyn forensic_image::ReadAt>`.

## What to know

- **Which records are the same.** Two records of a log with the same record ID, timestamp and
  XML rendering are one record found twice, as `evtx::rebuild` compares them. A record carved
  outside its chunk whose template was not found comes out with a synthetic template: it renders
  differently from the same record read with its chunk, so it is written as one more record,
  under the unknown log.
- **Files or carve.** Of copies of a record, the rebuild writes the one from the most certain
  place, and of copies from the same kind of place, the one from the first input: the files
  come before the carve. So `from_files` counts the records that a file holds in a chunk, which
  carving often found too, and `from_carve` the records found in no file, or found in a file
  only in a chunk's slack while the carve found them in a chunk. How many records both found
  is not reported: `evtx::rebuild` does not say.
- **Inside or outside the files.** For each carved chunk and each record carved outside a
  chunk, `recover-report.json` says whether its bytes lie inside the clusters of the allocated
  `.evtx` files, partly, or outside them (in free clusters, deleted files among them, in other
  files, or outside any volume read). When a file limit or a read failure leaves the map of
  allocated files incomplete, `chunks_by_place` and `lone_records_by_place` are `null`. The
  totals still count all chunks and lone records found.
- **Deleted files.** A deleted file is read from the clusters its MFT record names. Those
  clusters are free, and may hold another file's data since: `clusters_now_in_use` says how many
  of them `$Bitmap` marks in use now, and the rebuild keeps only what reads as EVTX chunks. Of
  the extension records its attribute list names, only those that still point back at it are
  read: another file may have reused the rest. `clusters_missing` counts the clusters that no
  record maps any more, which read as zeros.
- **A file whose header is gone.** Each file is read with a file header made by this tool in
  place of its own first 4 KiB, which holds no records: its chunks are at fixed offsets. So a
  file whose header was overwritten still gives its chunks; `file_header` says what was there.
- **What is not read.** EFS-encrypted files and BitLocker volumes are not decrypted, and are
  reported as not read. Volume shadow copies are not read as such (carving finds their chunks).
  A volume that no partition table names is not looked for through NTFS (carving covers it), nor
  is a file system other than NTFS. Partitions are found with 512-byte sectors in an MBR, and with
  512- or 4096-byte sectors in a GPT.
- **Limits.** At most 65,535 `.evtx` files are read (`--max-files`; the rebuild takes 65,536
  inputs, one of which is the carve), each up to the most an EVTX file holds (a header and
  65,535 chunks), and at most 16 times the image's size plus 4 GiB from all files together. What
  a limit leaves out is reported.
