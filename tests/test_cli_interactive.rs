/// The interactive tests are in a separate file,
/// since they use `rexpect`, which internally uses quirky fork semantics to open a pty.
/// They will fail if tried to be executed concurrently any other CLI test.
mod fixtures;

#[cfg(target_os = "windows")]
mod tests {}

#[cfg(not(target_os = "windows"))]
mod tests {
    use super::fixtures::*;

    use rexpect::spawn;
    use std::fs::File;
    use std::io::{Read, Write};
    use tempfile::tempdir;

    fn mft_dump_path() -> &'static std::path::Path {
        assert_cmd::cargo_bin!("mft_dump")
    }

    // It should behave the same on windows, but interactive testing relies on unix pty internals.
    #[test]
    #[cfg(not(target_os = "windows"))]
    fn test_it_confirms_before_overwriting_a_file() {
        let d = tempdir().unwrap();
        let f = d.as_ref().join("test.out");

        let mut file = File::create(&f).unwrap();
        file.write_all(b"I'm a file!").unwrap();

        let sample = mft_sample();

        let cmd_string = format!(
            "{bin} -f {output_file} {sample}",
            bin = mft_dump_path().display(),
            output_file = f.to_string_lossy(),
            sample = sample.to_str().unwrap()
        );

        let mut p = spawn(&cmd_string, Some(1000)).unwrap();
        p.exp_regex(r#"Are you sure you want to override.*"#)
            .unwrap();
        p.send_line("y").unwrap();
        p.flush().unwrap();
        // .expect_eof doesn't work any more :(
        // Poll instead of sleeping for a fixed time, slow CI runners can take a while to write.
        let mut expected = vec![];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            expected.clear();
            File::open(&f).unwrap().read_to_end(&mut expected).unwrap();
            if expected.len() > 100 || std::time::Instant::now() > deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            expected.len() > 100,
            "Expected output to be printed to file"
        )
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    fn test_it_confirms_before_overwriting_a_file_and_quits() {
        let d = tempdir().unwrap();
        let f = d.as_ref().join("test.out");

        let mut file = File::create(&f).unwrap();
        file.write_all(b"I'm a file!").unwrap();

        let sample = mft_sample();

        let cmd_string = format!(
            "{bin} -f {output_file} {sample}",
            bin = mft_dump_path().display(),
            output_file = f.to_string_lossy(),
            sample = sample.to_str().unwrap()
        );

        let mut p = spawn(&cmd_string, Some(10000)).unwrap();
        p.exp_regex(r#"Are you sure you want to override.*"#)
            .unwrap();
        p.send_line("n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));

        let mut expected = vec![];

        File::open(&f).unwrap().read_to_end(&mut expected).unwrap();
        assert!(
            !expected.len() > 100,
            "Expected output to be printed to file"
        )
    }

    #[test]
    fn test_it_keeps_the_file_after_a_yes_when_the_input_cannot_be_opened() {
        let d = tempdir().unwrap();
        let f = d.as_ref().join("test.out");
        std::fs::write(&f, "I'm a file!").unwrap();

        let cmd_string = format!(
            "{bin} -f {output_file} {missing}",
            bin = mft_dump_path().display(),
            output_file = f.display(),
            missing = d.as_ref().join("missing").display()
        );

        let mut p = spawn(&cmd_string, Some(10000)).unwrap();
        p.exp_string("Are you sure you want to override").unwrap();
        p.send_line("y").unwrap();
        p.exp_string("No such file or directory").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "I'm a file!");
    }
}
