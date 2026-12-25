mod fixtures;

use fixtures::*;

use assert_cmd::cargo::cargo_bin_cmd;
use std::ffi::OsStr;
use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use tempfile::tempdir;

#[test]
fn it_respects_directory_output() {
    let d = tempdir().unwrap();
    let f = d.as_ref().join("test.out");

    let sample = mft_sample();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-f").arg(f.as_os_str()).arg(sample.as_os_str());

    assert!(
        cmd.output().unwrap().stdout.is_empty(),
        "Expected output to be printed to file, but was printed to stdout"
    );

    let mut expected = vec![];

    File::open(&f).unwrap().read_to_end(&mut expected).unwrap();
    assert!(
        !expected.is_empty(),
        "Expected output to be printed to file"
    )
}

#[test]
fn test_it_refuses_to_overwrite_directory() {
    let d = tempdir().unwrap();

    let sample = mft_sample();
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-f").arg(d.path()).arg(sample.as_os_str());

    cmd.assert().failure().code(1);
}

/// Runs `cmd`, checks that it exits with 1, and gives what it printed to stderr.
fn stderr_of_failed_run(cmd: &mut assert_cmd::Command) -> String {
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{cmd:?}: {output:?}");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn it_refuses_to_overwrite_a_file_it_reads() {
    let d = tempdir().unwrap();
    let mft = d.path().join("x.mft");
    let evidence = fs::read(mft_sample()).unwrap()[..0x10000].to_vec();
    fs::write(&mft, &evidence).unwrap();
    let journal = testdata_dir().join("usn").join("narcos-head.J");

    let hard_link = d.path().join("hard-link.mft");
    fs::hard_link(&mft, &hard_link).unwrap();
    #[cfg(unix)]
    let symlink = d.path().join("symlink.mft");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&mft, &symlink).unwrap();

    for output in [
        &mft,
        &d.path().join(".").join("x.mft"),
        &hard_link,
        #[cfg(unix)]
        &symlink,
    ] {
        let output = output.as_os_str();
        for inputs in [
            &[mft.as_os_str()][..],
            &["--mft".as_ref(), mft.as_os_str(), journal.as_os_str()],
        ] {
            // Without the flag it is refused too, before the question that a "yes" would answer.
            for flags in [
                &["--no-confirm-overwrite".as_ref(), "-f".as_ref()][..],
                &["-f".as_ref()],
            ] {
                let args = [flags, &[output], inputs].concat();
                let stderr = stderr_of_failed_run(cargo_bin_cmd!("mft_dump").args(&args));
                assert!(
                    stderr.contains("which this run reads: refusing to overwrite it"),
                    "{args:?}: {stderr}"
                );
                assert!(fs::read(&mft).unwrap() == evidence, "{args:?}");
            }
        }
    }
}

/// On Unix, `new/../x.mft` names no file until `new` exists, so the check of the output can't
/// see what it leads to.
#[test]
fn it_refuses_a_file_behind_a_directory_that_the_run_creates() {
    let d = tempdir().unwrap();
    let mft = d.path().join("x.mft");
    let evidence = fs::read(mft_sample()).unwrap()[..0x10000].to_vec();
    fs::write(&mft, &evidence).unwrap();

    // The run creates the directory for its output, or for the streams that `-e` exports.
    for (new_dir, export) in [("a", false), ("b", true)] {
        let new_dir = d.path().join(new_dir);
        let mut cmd = cargo_bin_cmd!("mft_dump");
        cmd.args(["--no-confirm-overwrite", "-f"])
            .arg(new_dir.join("..").join("x.mft"));
        if export {
            cmd.arg("-e").arg(&new_dir);
        }
        let stderr = stderr_of_failed_run(cmd.arg(&mft));
        assert!(stderr.contains("refusing to overwrite it"), "{stderr}");
        assert!(fs::read(&mft).unwrap() == evidence, "{stderr}");
    }
}

/// The run creates a file only where it saw none, and opening through a link would create one
/// at a place that it has not compared with its inputs.
#[test]
#[cfg(unix)]
fn it_refuses_a_symbolic_link_that_leads_nowhere() {
    let d = tempdir().unwrap();
    let target = d.path().join("target.csv");
    let link = d.path().join("link.csv");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["--no-confirm-overwrite", "-f"]).arg(&link);
    let stderr = stderr_of_failed_run(cmd.arg(mft_sample()));
    assert!(
        stderr.contains("a symbolic link that leads nowhere"),
        "{stderr}"
    );
    assert!(!target.exists());
}

#[test]
fn it_keeps_an_existing_output_when_the_run_cannot_start() {
    let d = tempdir().unwrap();
    let existing = d.path().join("out.csv");
    fs::write(&existing, "earlier results").unwrap();
    let new_dir = d.path().join("new");
    let new = new_dir.join("out.csv");
    let missing = d.path().join("missing");
    let junk = d.path().join("junk");
    fs::write(&junk, "I'm a file!").unwrap();
    let mft = mft_sample();
    let journal = testdata_dir().join("usn").join("narcos-head.J");

    let [missing, junk, mft, journal] = [&missing, &junk, &mft, &journal].map(|p| p.as_os_str());
    let arg = OsStr::new;
    for args in [
        &[arg("-r"), arg("5-x"), mft][..],
        &[missing],
        &[arg("--input-type"), arg("i30"), missing],
        &[junk],
        &[arg("-o"), arg("bodyfile"), journal],
        &[arg("--mft"), missing, journal],
        &[arg("--input-type"), arg("mft"), arg("--mft"), mft, mft],
    ] {
        for output in [&existing, &new] {
            let mut cmd = cargo_bin_cmd!("mft_dump");
            cmd.args(["--no-confirm-overwrite", "-f"]).arg(output);
            stderr_of_failed_run(cmd.args(args));
        }
        assert_eq!(
            fs::read_to_string(&existing).unwrap(),
            "earlier results",
            "{args:?}"
        );
        assert!(!new_dir.exists(), "{args:?}");
    }
}

/// `mft_dump -o format` for so few records that all of the output is still in its buffers at the
/// end of the run. Unlike `cargo_bin_cmd!`, this lets a test choose the standard output.
#[cfg(unix)]
fn short_dump(format: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("mft_dump"));
    cmd.args(["-o", format, "-r", "0-3"]).arg(mft_sample());
    cmd
}

#[test]
#[cfg(target_os = "linux")]
fn it_fails_when_the_last_write_fails() {
    for format in ["csv", "json", "jsonl", "bodyfile"] {
        let mut to_stdout = short_dump(format);
        to_stdout.stdout(File::create("/dev/full").unwrap());
        let mut to_file = short_dump(format);
        to_file.args(["--no-confirm-overwrite", "-f", "/dev/full"]);

        for mut cmd in [to_stdout, to_file] {
            let output = cmd.output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{cmd:?}: {output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.contains("Failed to write the output"), "{stderr}");
            assert!(stderr.contains("No space left on device"), "{stderr}");
        }
    }
}

#[test]
#[cfg(unix)]
fn it_fails_when_the_reader_has_gone_before_the_last_write() {
    for format in ["csv", "json", "jsonl", "bodyfile"] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = short_dump(format).stdout(writer).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{format}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("Failed to write the output"), "{stderr}");
    }
}

#[test]
#[cfg(unix)]
fn it_writes_to_a_named_pipe() {
    let d = tempdir().unwrap();
    let pipe = d.path().join("pipe");
    let mkfifo = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(mkfifo.unwrap().success());
    let reader = std::thread::spawn({
        let pipe = pipe.clone();
        move || fs::read(pipe).unwrap()
    });

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv", "-r", "0-3", "--no-confirm-overwrite", "-f"])
        .arg(&pipe)
        .arg(mft_sample())
        .timeout(std::time::Duration::from_secs(60));
    cmd.assert().success();
    assert!(reader.join().unwrap() == short_dump("csv").output().unwrap().stdout);
}

#[test]
fn test_non_mft_file_is_error() {
    let d = tempdir().unwrap();

    let f = d.as_ref().join("test.out");

    let mut file = File::create(&f).unwrap();
    file.write_all(b"I'm a file!").unwrap();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg(f.as_os_str());

    cmd.assert().failure().code(1);
}

#[test]
fn test_it_exports_resident_streams() {
    let d = tempdir().unwrap();

    let sample = mft_sample();
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-e").arg(d.path()).arg(sample.as_os_str());

    cmd.assert().success();

    // 2142 resident streams, 92 of which are empty and are not exported.
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2050);
    for f in fs::read_dir(d.path()).unwrap() {
        assert!(f.unwrap().metadata().unwrap().len() > 0);
    }
}

/// Runs `mft_dump -e dir` with `args`, and gives the names of the files in `dir`, sorted.
fn export_streams(dir: &Path, args: &[&OsStr]) -> Vec<String> {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv", "-e"]).arg(dir).args(args);
    cmd.assert().success();
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The one resident stream of record 12938 of the sample, whose sequence number is 3.
const ZONE_IDENTIFIER: &str = "[Orphaned]_winzip120[1].exe__12938-3_0_Zone.Identifier.dontrun";

#[test]
fn exported_streams_have_the_same_names_on_every_run() {
    let d = tempdir().unwrap();
    let sample = mft_sample();
    let first = export_streams(&d.path().join("first"), &[sample.as_os_str()]);
    let second = export_streams(&d.path().join("second"), &[sample.as_os_str()]);
    assert!(first == second);
    assert!(first.iter().any(|name| name == ZONE_IDENTIFIER));
}

#[test]
fn a_record_that_is_named_twice_exports_its_streams_once() {
    let d = tempdir().unwrap();
    let sample = mft_sample();
    let ranges = ["-r".as_ref(), "12938,12937-12938".as_ref()];
    let names = export_streams(d.path(), &[&ranges[..], &[sample.as_os_str()]].concat());
    assert_eq!(names, [ZONE_IDENTIFIER]);
}

#[test]
fn a_second_export_does_not_overwrite_the_first() {
    let d = tempdir().unwrap();
    let sample = mft_sample();
    let args = ["-r".as_ref(), "12938".as_ref(), sample.as_os_str()];
    export_streams(d.path(), &args);
    let stream = d.path().join(ZONE_IDENTIFIER);
    fs::write(&stream, "changed since").unwrap();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    let stderr = stderr_of_failed_run(cmd.arg("-e").arg(d.path()).args(args));
    assert!(
        stderr.contains(&format!("Failed to write stream to {}", stream.display())),
        "{stderr}"
    );
    assert_eq!(fs::read_to_string(&stream).unwrap(), "changed since");
}

#[test]
fn an_extension_record_that_its_base_does_not_list_exports_under_its_own_number() {
    // Record 12938 of the sample as record 1, which says that it extends the root directory.
    let mut mft = fs::read(mft_sample()).unwrap();
    mft.copy_within(12938 * 1024..12939 * 1024, 1024);
    mft.truncate(16 * 1024);
    mft[1024 + 0x20..1024 + 0x28].copy_from_slice(&0x0005_0000_0000_0005u64.to_le_bytes());
    let d = tempdir().unwrap();
    let path = d.path().join("x.mft");
    fs::write(&path, mft).unwrap();

    let names = export_streams(&d.path().join("streams"), &[path.as_os_str()]);
    let expected = "winzip120[1].exe__1-3_0_Zone.Identifier.dontrun";
    assert!(
        names.iter().any(|name| name.ends_with(expected)),
        "{names:?}"
    );
}

#[test]
fn test_bodyfile_output() {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-o")
        .arg("bodyfile")
        .arg("-r")
        .arg("0,8671,11600")
        .arg(mft_sample());
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let thumbs =
        "/Documents and Settings/All Users/Documents/My Pictures/Sample Pictures/Thumbs.db";
    let gif = "/Documents and Settings/Donald Blake/Local Settings/Temporary Internet Files/Content.IE5/B70NJDCZ/online[1].gif";
    // Same layout as `fls -m /`: a `$FILE_NAME` line, then one line per `$DATA` stream.
    let expected = [
        "0|/$MFT ($FILE_NAME)|0-48-3|r/rr-xr-xr-x|0|0|74|1183207852|1183207852|1183207852|1183207852".to_string(),
        "0|/$MFT|0-128-1|r/rr-xr-xr-x|0|0|13402112|1183207852|1183207852|1183207852|1183207852".to_string(),
        format!("0|{thumbs} ($FILE_NAME)|8671-48-2|r/rr-xr-xr-x|0|0|84|1183244062|1183244062|1183244062|1183244062"),
        format!("0|{thumbs}|8671-128-3|r/rr-xr-xr-x|0|0|7680|1183244062|1183244062|1183244062|1183244062"),
        format!("0|{thumbs}:encryptable|8671-128-4|r/rr-xr-xr-x|0|0|0|1183244062|1183244062|1183244062|1183244062"),
        format!("0|{gif} ($FILE_NAME) (deleted)|11600-48-2|-/rrwxrwxrwx|0|0|92|1232382084|1232382084|1232382084|1232382084"),
        format!("0|{gif} (deleted)|11600-128-1|-/rrwxrwxrwx|0|0|84|1232382084|1232382084|1232382084|1232382084"),
    ];

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().collect::<Vec<_>>(), expected);
}

#[test]
fn test_bodyfile_lines_have_eleven_fields() {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-o").arg("bodyfile").arg(mft_sample());
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.lines().count() > 10_000);
    for line in stdout.lines() {
        assert_eq!(
            line.split('|').count(),
            11,
            "malformed bodyfile line: {line}"
        );
    }
}

#[test]
fn test_json_output_includes_full_path() {
    for format in ["json", "jsonl"] {
        let mut cmd = cargo_bin_cmd!("mft_dump");
        cmd.arg("-o")
            .arg(format)
            .arg("-r")
            .arg("0,8671")
            .arg(mft_sample());
        let output = cmd.output().unwrap();
        assert!(output.status.success());

        let stdout = String::from_utf8(output.stdout).unwrap();
        let paths: Vec<String> = serde_json::Deserializer::from_str(&stdout)
            .into_iter::<serde_json::Value>()
            .map(|entry| entry.unwrap()["full_path"].as_str().unwrap().to_owned())
            .collect();

        assert_eq!(
            paths,
            [
                "$MFT",
                r"Documents and Settings\All Users\Documents\My Pictures\Sample Pictures\Thumbs.db"
            ],
            "unexpected paths for -o {format}"
        );
    }
}

#[test]
fn test_bodyfile_follows_extension_records() {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-o")
        .arg("bodyfile")
        .arg("-r")
        .arg("47,48")
        .arg(mft_sample_name("ntfs1-gen2.MFT"));
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    // `$DATA` of both files lives in extension records (48's `$ATTRIBUTE_LIST` is non-resident).
    // Sizes match `fls -m` on `testdata/ntfs/ntfs1-gen2.E01`. `fls` renumbers the attribute ids
    // of merged attributes; these are the ids on disk.
    let stdout = String::from_utf8(output.stdout).unwrap();
    let data_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("-128-"))
        .map(|l| l.rsplitn(5, '|').last().unwrap())
        .collect();
    assert_eq!(
        data_lines,
        [
            "0|/RAW/logfile1.txt|47-128-0|r/rrwxrwxrwx|0|0|21888890",
            "0|/Compressed/logfile1.txt|48-128-0|r/rrwxrwxrwx|0|0|21888890",
        ]
    );
}

#[test]
fn it_dumps_a_usn_journal() {
    let sample = testdata_dir().join("usn").join("narcos-head.J");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("-o").arg("jsonl").arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    let mut records: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 248);
    for record in &records {
        // The zeros in front of the sample stand in for the first 67108864 - 8192 bytes of `$J`.
        assert_eq!(
            record["usn"].as_i64().unwrap() - 67_108_864 + 8192,
            record["offset"].as_i64().unwrap()
        );
    }
    // evtx-recover enables serde_json's preserve_order in workspace builds.
    records[0].sort_all_objects();
    insta::assert_snapshot!(serde_json::to_string_pretty(&records[0]).unwrap());
}

#[test]
fn it_dumps_a_usn_journal_as_csv() {
    let sample = testdata_dir().join("usn").join("narcos-head.J");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv", "--input-type", "usn"])
        .arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let csv = String::from_utf8(output.stdout).unwrap();
    insta::assert_snapshot!(csv.lines().take(3).collect::<Vec<_>>().join("\n"));
}

#[test]
fn it_dumps_i30_entries_with_slack() {
    let sample = testdata_dir().join("i30").join("narcos-windows.I30");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    let csv = String::from_utf8(output.stdout).unwrap();
    let mut reader = csv::Reader::from_reader(csv.as_bytes());
    let headers = reader.headers().unwrap().clone();
    let column = |name: &str| headers.iter().position(|h| h == name).unwrap();
    let (from_slack, name) = (column("FromSlack"), column("Name"));
    let rows: Vec<csv::StringRecord> = reader.records().map(Result::unwrap).collect();
    let (slack, live): (Vec<_>, Vec<_>) = rows.iter().partition(|row| &row[from_slack] == "true");
    assert_eq!(live.len(), 99);
    // The deleted names: in slack, but no longer in the index.
    let live_names: std::collections::BTreeSet<_> = live.iter().map(|row| &row[name]).collect();
    let deleted: std::collections::BTreeSet<_> = slack
        .iter()
        .map(|row| &row[name])
        .filter(|name| !live_names.contains(name))
        .collect();
    insta::assert_debug_snapshot!(deleted);
}

#[test]
fn it_dumps_a_boot_sector() {
    let sample = testdata_dir().join("boot").join("narcos.Boot");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "jsonl"]).arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    insta::assert_snapshot!(String::from_utf8(output.stdout).unwrap());
}

#[test]
fn it_dumps_security_descriptors() {
    let sample = testdata_dir().join("secure").join("narcos-head.SDS");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    insta::assert_snapshot!(String::from_utf8(output.stdout).unwrap());
}

#[test]
fn it_reads_a_damaged_first_security_descriptor_from_the_copy() {
    // The sample is the start of the first block: fill the block up and add its copy.
    let mut sds = fs::read(testdata_dir().join("secure").join("narcos-head.SDS")).unwrap();
    sds.resize(0x40000, 0);
    sds.extend_from_within(..);
    sds[..64].fill(0);
    let d = tempdir().unwrap();
    let path = d.as_ref().join("$SDS");
    fs::write(&path, &sds).unwrap();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(path.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let csv = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<&str> = csv.lines().collect();
    assert!(rows.len() > 16, "{csv}");
    // The first entry is read from the copy, the others where they are.
    assert!(rows[1].starts_with("0,true,256,0x32fec6cb,true,"), "{csv}");
    assert!(
        rows[2].starts_with("128,false,257,0x3414c8f7,true,"),
        "{csv}"
    );
}

#[test]
fn it_rejects_mft_for_inputs_without_paths() {
    for (dir, file, kind) in [
        ("boot", "narcos.Boot", "$Boot"),
        ("secure", "narcos-head.SDS", "$SDS"),
    ] {
        let sample = testdata_dir().join(dir).join(file);

        let mut cmd = cargo_bin_cmd!("mft_dump");
        cmd.arg("--mft").arg(mft_sample()).arg(sample.as_os_str());
        let output = cmd.output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains(&format!("`--mft` doesn't apply to a `{kind}` input")),
            "{stderr}"
        );
    }
}

#[test]
fn it_dumps_a_boot_sector_as_csv() {
    let sample = testdata_dir().join("boot").join("narcos.Boot");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    insta::assert_snapshot!(String::from_utf8(output.stdout).unwrap());
}

#[test]
fn it_detects_an_sds_whose_first_entry_is_damaged() {
    let mut sds = fs::read(testdata_dir().join("secure").join("narcos-head.SDS")).unwrap();
    // Wipe the first entry's header.
    sds[..20].fill(0xFF);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("damaged.SDS");
    fs::write(&path, &sds).unwrap();

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(&path);
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("Offset,FromMirror,SecurityId,"),
        "{stdout}"
    );
    assert!(stdout.contains("\n128,false,257,"), "{stdout}");
}
/// Runs `mft_dump -o jsonl` with `args`, and gives its records.
fn usn_jsonl(args: &[&std::ffi::OsStr]) -> Vec<serde_json::Value> {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "jsonl"]).args(args);
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn mft_option_reads_a_damaged_usn_journal() {
    // Garbage in place of the first record, which auto-detection would take for an `$MFT`.
    let mut j = fs::read(testdata_dir().join("usn").join("narcos-head.J")).unwrap();
    j[8192..8200].fill(0xFF);
    let d = tempdir().unwrap();
    let path = d.path().join("damaged.J");
    fs::write(&path, j).unwrap();

    let mft = mft_sample();
    let records = usn_jsonl(&["--mft".as_ref(), mft.as_os_str(), path.as_os_str()]);
    assert_eq!(records.len(), 247);
}

#[test]
fn usn_record_with_a_128_bit_file_id_has_no_full_path() {
    // A v3 record with the high 64 bits of its file id set (ReFS), in the root directory.
    let name: Vec<u8> = "x.txt".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let length = 76 + name.len();
    let mut r = vec![0u8; length.next_multiple_of(8)];
    r[0..4].copy_from_slice(&(length as u32).to_le_bytes());
    r[4..6].copy_from_slice(&3u16.to_le_bytes());
    r[8..16].copy_from_slice(&0x0001_0000_0000_0041u64.to_le_bytes());
    r[16..24].copy_from_slice(&1u64.to_le_bytes());
    r[24..32].copy_from_slice(&0x0005_0000_0000_0005u64.to_le_bytes());
    r[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
    r[74..76].copy_from_slice(&76u16.to_le_bytes());
    r[76..76 + name.len()].copy_from_slice(&name);
    let d = tempdir().unwrap();
    let path = d.path().join("refs.J");
    fs::write(&path, &r).unwrap();

    let mft = mft_sample();
    let records = usn_jsonl(&["--mft".as_ref(), mft.as_os_str(), path.as_os_str()]);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["name"], "x.txt");
    assert!(records[0].get("full_path").is_none(), "{:?}", records[0]);

    // Without the high bits, the same record resolves.
    r[16..24].fill(0);
    fs::write(&path, &r).unwrap();
    let records = usn_jsonl(&["--mft".as_ref(), mft.as_os_str(), path.as_os_str()]);
    assert_eq!(records[0]["full_path"], "x.txt");
}

#[test]
fn mft_option_still_detects_an_i30() {
    let sample = fs::read(testdata_dir().join("i30").join("narcos-windows.I30")).unwrap();
    let d = tempdir().unwrap();
    let mft = mft_sample();
    // As is, and with its first index record allocated but never used: all zeros.
    let mut zeroed = sample.clone();
    zeroed[..4096].fill(0);
    for (name, bytes) in [("as-is.I30", sample), ("zeroed.I30", zeroed)] {
        let path = d.path().join(name);
        fs::write(&path, bytes).unwrap();
        let records = usn_jsonl(&["--mft".as_ref(), mft.as_os_str(), path.as_os_str()]);
        assert!(!records.is_empty(), "{name}");
        assert!(
            records.iter().all(|r| r.get("record_vcn").is_some()),
            "{name} wasn't read as an `$I30`"
        );
    }
}

#[test]
fn it_dumps_log_records() {
    let sample = testdata_dir()
        .join("logfile")
        .join("narcos-sysreserved-head.LogFile");

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.args(["-o", "csv"]).arg(sample.as_os_str());
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    let csv = String::from_utf8(output.stdout).unwrap();
    let mut lines = csv.lines();
    let header = lines.next().unwrap();
    // The records that add or remove a directory entry, with the names they log.
    let named: Vec<&str> = lines.filter(|line| !line.ends_with(',')).collect();
    insta::assert_snapshot!(format!("{header}\n{}", named.join("\n")));
}

#[test]
fn it_detects_a_log_whose_first_restart_page_is_damaged() {
    let sample = testdata_dir()
        .join("logfile")
        .join("narcos-sysreserved-head.LogFile");
    let dump = |path: &std::path::Path| {
        let mut cmd = cargo_bin_cmd!("mft_dump");
        cmd.args(["-o", "csv"]).arg(path.as_os_str());
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let intact = dump(&sample);
    assert!(intact.starts_with("Offset,Lsn,"));

    let d = tempdir().unwrap();
    let path = d.as_ref().join("$LogFile");
    let log = fs::read(&sample).unwrap();
    // Zeros, bytes that are no page at all, and such bytes with what reads as a page size where
    // a restart page has its own. The second restart page is a copy of the first.
    for (fill, page_size) in [(0u8, None), (0xA5, None), (0xA5, Some(512u32))] {
        let mut damaged = log.clone();
        damaged[..0x1000].fill(fill);
        if let Some(page_size) = page_size {
            damaged[0x10..0x14].copy_from_slice(&page_size.to_le_bytes());
        }
        fs::write(&path, &damaged).unwrap();
        assert!(
            dump(&path) == intact,
            "filled with {fill:#x}, page size {page_size:?}"
        );
    }
}

#[test]
fn it_reads_a_usn_journal_with_a_stray_restart_signature_as_one() {
    // A `$J` without its sparse start, with `RSTR` in a file name at 0x800, where a second
    // restart page after one of 2 KiB would start. No restart page is there, so it is no
    // `$LogFile`.
    let mut j = fs::read(testdata_dir().join("usn").join("narcos-head.J")).unwrap();
    j.drain(..0x2000);
    j[0x800..0x804].copy_from_slice(b"RSTR");
    let d = tempdir().unwrap();
    let path = d.as_ref().join("$J");
    fs::write(&path, &j).unwrap();

    let detected = usn_jsonl(&[path.as_os_str()]);
    let usn = usn_jsonl(&["--input-type".as_ref(), "usn".as_ref(), path.as_os_str()]);
    assert!(!detected.is_empty());
    assert_eq!(detected, usn);
}

/// Runs `mft_dump --slack-names` with `args` on `mft`, and gives its stdout and stderr.
fn slack_names(args: &[&str], mft: &std::path::Path) -> (String, String) {
    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("--slack-names").args(args).arg(mft);
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn it_dumps_the_names_in_the_slack_of_records() {
    let (csv, stderr) = slack_names(&["-o", "csv"], &mft_sample());
    // The sample's zeroed records have no slack to read, which isn't worth a message.
    assert_eq!(stderr, "");
    assert_eq!(csv.lines().count(), 1 + 1006);

    // A directory that was deleted with its files. The first name lost its parent.
    let (rows, _) = slack_names(&["-o", "csv", "--ranges", "12995"], &mft_sample());
    assert!(rows.lines().all(|row| csv.contains(row)));
    insta::assert_snapshot!(rows);

    let (jsonl, _) = slack_names(&["-o", "jsonl"], &mft_sample());
    assert_eq!(jsonl.lines().count(), 1006);
    let (json, _) = slack_names(&["-o", "json", "--ranges", "12995"], &mft_sample());
    let mut names: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&json)
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(names.len(), 4);
    // evtx-recover enables serde_json's preserve_order in workspace builds.
    names[1].sort_all_objects();
    insta::assert_snapshot!(serde_json::to_string_pretty(&names[1]).unwrap());
}

#[test]
fn slack_names_skips_and_reports_a_record_with_a_damaged_size() {
    let sample = fs::read(mft_sample()).unwrap();
    let d = tempdir().unwrap();
    let path = d.path().join("$MFT");
    let mut damaged = sample.clone();
    // A size in use of zero, which would make the record's own names look like slack.
    damaged[12995 * 1024 + 0x18..][..4].fill(0);
    fs::write(&path, damaged).unwrap();

    let (csv, stderr) = slack_names(&["-o", "csv"], &path);
    assert_eq!(csv.lines().count(), 1 + 1006 - 4);
    assert_eq!(
        stderr,
        "Can't read the slack of entry 12995: its size in use (0) ends before its attributes do \
         (460)\n"
    );
}

#[test]
fn slack_names_rejects_what_does_not_apply() {
    let d = tempdir().unwrap();
    let out = d.path().join("out");
    fs::write(&out, "kept").unwrap();
    let streams = d.path().join("streams");

    let i30 = testdata_dir().join("i30").join("narcos-windows.I30");
    for args in [
        &["-o", "bodyfile"][..],
        &["-e", streams.to_str().unwrap()],
        &["-o", "csv", "--hard-link-rows"],
        &["-o", "csv", "--stream-rows"],
    ] {
        let mut cmd = cargo_bin_cmd!("mft_dump");
        cmd.args(["--slack-names", "--no-confirm-overwrite", "-f"])
            .arg(&out)
            .args(args)
            .arg(mft_sample());
        let output = cmd.output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("`--slack-names` doesn't apply"), "{stderr}");
        assert_eq!(fs::read_to_string(&out).unwrap(), "kept");
        assert!(!streams.exists());
    }

    let mut cmd = cargo_bin_cmd!("mft_dump");
    cmd.arg("--slack-names").arg(i30);
    let output = cmd.output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("`--slack-names` only apply to an `$MFT` input"),
        "{stderr}"
    );
}
