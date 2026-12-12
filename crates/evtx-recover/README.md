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

The command writes a set of `.evtx` files and one `recover-report.json` in `recovered/`.
Files are named `<channel>_<computer>.evtx`. A log that was cleared can have later generations
such as `_gen2`. Records that name no log go into `unknown-log.evtx`.

The report has two sections. Pass `--json` to print that same object in place of the summary.

- `recover` describes the volumes and partition tables, each allocated or deleted file that
  NTFS named, its MFT record, path, storage and fragments, and what the whole-image scan found.
  A file's `input` is its index in `rebuild.inputs`. A file skipped before the rebuild has a
  reason instead. The carve is the last input.
- `rebuild` lists each input with its label and losses. Each file under `rebuild.logs[].files`
  includes its records, missing IDs, chosen inputs (`from_inputs`) and how many records the
  file scan and the carve both found (`found_in.both`).

The default scan searches for chunks, lone records and template manifests.
It also uses lone records to reassemble fragmented chunks. Use `--no-carve` to read only files
found through NTFS. Both paths include old records from chunk slack unless you pass
`--no-recover-records`. A blank channel appears as `unknown channel` in the summary and stays
empty in JSON.

Recovery prepares its report in the output directory before it opens the image. An existing
report stops the scan unless you pass `--overwrite`. A report that appears during the scan
is left alone even with `--overwrite`. The input path and hard links to it are protected.
If other `.evtx` files are present, it leaves them untouched and warns on standard error. Use
only the files listed under `rebuild.logs[].files` to identify the logs from this run.
A report left by an older version under another name stays untouched.

The exit status also applies to `--json`.

- **0** means recovery completed, even if no NTFS volumes or logs were found. Gaps in record
  IDs alone do not indicate a read failure.
- **1** means the image could not be opened or carved, or the output could not be written.
  If the rebuild stops, the command still tries to save the partial report with the error
  and completed files. `--json` prints that report even when it could not be saved.
- **2** means the command-line arguments were invalid.
- **3** means partial results were written. The scan skipped a volume or file, a read failed,
  or the rebuild lost data. Check `recover.incomplete` for the whole run.
  `rebuild.incomplete` covers only the inputs passed to the rebuild.

## Library

```rust,no_run
use evtx_recover::{RecoverOptions, recover_path};

let options = RecoverOptions::new();
let report = recover_path("evidence/disk.E01", "recovered", &options)?;
for log in &report.rebuild.logs {
    let found = log.found_in();
    println!(
        "{:?} — {} only in files, {} only in the carve, {} in both",
        log.name, found.evtx_only, found.carve_only, found.both,
    );
}
# Ok::<(), evtx_recover::Error>(())
```

`recover` takes an image already opened, as an `Arc<dyn forensic_image::ReadAt>`.
`recover_path` also protects the input path and hard links to it against replacement.
By default an existing report stops the run before it reads the image. Use
`RecoverOptions::on_existing(evtx_recover::OnExisting::Replace)` to replace regular files.
On failure, `Error::report()` returns the partial report when one is available.

## What to know

- **Which records are the same.** The rebuild compares log identity, record ID, timestamp
  and rendered content. If a lone record lacks its template, its rendering can differ from
  that of a record in a whole chunk. A shared ID and time alone do not establish a match.
  The carve's synthetic template count describes discovery, before the rebuild drops copies.
- **Which copy was written.** The rebuild prefers a record from an intact chunk, then a
  compressed chunk, then slack, then a lone record. Among equally good copies it takes the
  first input. Allocated files come first, then deleted files, then the carve. The file list
  in `recover` stays in MFT order. The summary's `from files` and `from the carve` are the
  chosen copies. A record `found by both` is already included in one of those counts.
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
- **A file whose header is gone.** The rebuild reads the original bytes. When the header
  cannot be parsed, it still looks for chunks at their fixed offsets. The scan's
  `file_header` describes the first eight bytes. The rebuild input's `damaged_file_header`
  tells you whether the engine had to read past a damaged header.
- **What is not read.** EFS-encrypted files and BitLocker volumes are not decrypted, and are
  reported as not read. Volume shadow copies are not read as such (carving finds their chunks).
  A volume that no partition table names is not looked for through NTFS (carving covers it), nor
  is a file system other than NTFS. Partitions are found with 512-byte sectors in an MBR, and with
  512- or 4096-byte sectors in a GPT.
- **Limits.** At most 65,535 `.evtx` files are read (`--max-files`; the rebuild takes 65,536
  inputs, one of which is the carve), each up to the most an EVTX file holds (a header and
  65,535 chunks). The combined input size is limited to 16 times the image's size plus 4 GiB.
  The rebuild may read each input more than once. What a limit leaves out is reported.
