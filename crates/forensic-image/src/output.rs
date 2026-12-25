//! Output files that cannot destroy evidence.
//!
//! An image can be many files (segments, extents, parents, key files), and no reader lists the
//! files that it opens, so a tool cannot tell whether an output path names one of them. This
//! module has a rule that does not need to know: **an output is written only where no data is.**
//! What a run reads exists before the run starts, so a run that writes over no existing data
//! cannot destroy it.
//!
//! An output path may name:
//!
//! - nothing: the file is created;
//! - an empty regular file, such as one that `mktemp` made;
//! - on Unix, a named pipe, which is also what `/dev/stdout` is when the output is piped.
//!
//! Everything else is refused and left as it is: a file with data, a directory, a disk or another
//! device, and a symbolic link to a file that does not exist.
//!
//! A partial output is data too, and the rule would refuse the next run onto it. [`write`] takes
//! back what a failed run wrote.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// Why an output file was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path names a file that is not empty.
    #[error(
        "refusing to write to `{}`: the file already holds data. Choose another name, or remove \
         the file if you do not need it",
        .0.display()
    )]
    HasData(PathBuf),

    /// The path names something that is not a regular file, such as a directory or a disk.
    #[error(
        "refusing to write to `{}`: it exists and is not a regular file. Choose another name",
        .0.display()
    )]
    NotAFile(PathBuf),

    /// The path is a symbolic link to a file that does not exist.
    #[error(
        "refusing to write to `{}`: it is a symbolic link to a file that does not exist. \
         Choose another name or remove the link",
        .0.display()
    )]
    DanglingLink(PathBuf),

    /// Looking at the path or opening it failed.
    #[error("cannot write to `{}`: {error}", .path.display())]
    Io {
        /// The output path.
        path: PathBuf,
        /// What the operating system reported.
        error: io::Error,
    },
}

impl From<Error> for io::Error {
    fn from(err: Error) -> Self {
        let kind = match &err {
            Error::Io { error, .. } => error.kind(),
            Error::HasData(_) | Error::NotAFile(_) | Error::DanglingLink(_) => {
                io::ErrorKind::AlreadyExists
            }
        };
        io::Error::new(kind, err)
    }
}

/// Checks that [`create`] would accept `path`, without creating or opening anything.
///
/// Use it to refuse a path before long work whose result goes there. [`create`] checks again.
pub fn check(path: impl AsRef<Path>) -> Result<(), Error> {
    exists(path.as_ref()).map(|_| ())
}

/// Opens `path` for writing if no data is there, and creates the file if it does not exist.
///
/// Opening a named pipe waits until a process opens it for reading.
pub fn create(path: impl AsRef<Path>) -> Result<File, Error> {
    create_or_open(path.as_ref()).map(|(file, _)| file)
}

/// Opens `path` as [`create`] does, and fills the file with `write`.
///
/// When `write` fails, nothing that it wrote stays at `path`: a partial file would look like the
/// whole output, and the next run onto it would be refused. A file that this call created is
/// removed, and one that was there before, which was empty, is emptied again.
pub fn write<T, E: From<Error>>(
    path: impl AsRef<Path>,
    write: impl FnOnce(&mut File) -> Result<T, E>,
) -> Result<T, E> {
    let path = path.as_ref();
    let (mut file, is_new) = create_or_open(path)?;
    let written = write(&mut file);
    if written.is_err() {
        // The error of `write` is the one to report, whatever happens here.
        if is_new {
            // Windows removes no file that is open.
            drop(file);
            let _ = fs::remove_file(path);
        } else {
            let _ = file.set_len(0);
        }
    }
    written
}

/// The file that [`create`] opens, and whether this call created it.
fn create_or_open(path: &Path) -> Result<(File, bool), Error> {
    // With `create_new`, the open fails when a file has appeared since the check.
    let is_new = !exists(path)?;
    let file = open(path, OpenOptions::new().write(true).create_new(is_new))?;
    Ok((file, is_new))
}

/// Looks at what is at `path`, without opening it: whether an empty file or a pipe is there
/// (`true`) or nothing is (`false`). Anything else is an error.
fn exists(path: &Path) -> Result<bool, Error> {
    #[cfg(windows)]
    if names_a_device(path) {
        return Err(Error::NotAFile(path.to_path_buf()));
    }
    match fs::metadata(path) {
        Ok(metadata) => {
            check_metadata(path, &metadata)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if fs::symlink_metadata(path).is_ok() {
                return Err(Error::DanglingLink(path.to_path_buf()));
            }
            Ok(false)
        }
        Err(error) => Err(io_error(path, error)),
    }
}

/// Whether `path` is in a device namespace of Windows, where the raw disks and volumes are, such
/// as `\\.\PhysicalDrive0`, `\\.\C:` and `\\?\Volume{…}`.
///
/// The metadata cannot be trusted to refuse these: on Windows `is_file` only means "neither a
/// directory nor a link". So every path there is refused by its name, a file under
/// `\\?\Volume{…}\` too. `\\?\C:\…` and `\\?\UNC\…` name files and are not refused.
#[cfg(windows)]
fn names_a_device(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_))
    )
}

/// Opens `path` and checks the opened file, which may not be the one that `exists` saw.
///
/// `options` never truncate, so a file that is refused here is as it was.
fn open(path: &Path, options: &OpenOptions) -> Result<File, Error> {
    let file = options.open(path).map_err(|error| io_error(path, error))?;
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    check_metadata(path, &metadata)?;
    Ok(file)
}

/// Accepts an empty regular file and a named pipe.
fn check_metadata(path: &Path, metadata: &Metadata) -> Result<(), Error> {
    #[cfg(unix)]
    if std::os::unix::fs::FileTypeExt::is_fifo(&metadata.file_type()) {
        return Ok(());
    }
    // The length of a device is 0 too, whatever it holds.
    if !metadata.is_file() {
        return Err(Error::NotAFile(path.to_path_buf()));
    }
    if metadata.len() != 0 {
        return Err(Error::HasData(path.to_path_buf()));
    }
    Ok(())
}

fn io_error(path: &Path, error: io::Error) -> Error {
    Error::Io {
        path: path.to_path_buf(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn creates_a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        check(&path).unwrap();
        assert!(!path.exists(), "a check creates nothing");
        create(&path).unwrap().write_all(b"out").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"out");
    }

    #[test]
    fn writes_to_an_empty_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        check(file.path()).unwrap();
        create(file.path()).unwrap().write_all(b"out").unwrap();
        assert_eq!(fs::read(file.path()).unwrap(), b"out");
    }

    /// Writes a part of an output and then fails, as a run does whose input ends early.
    fn write_a_part_and_fail(file: &mut File) -> io::Result<()> {
        file.write_all(b"a part")?;
        Err(io::Error::other("the input ended early"))
    }

    #[test]
    fn a_write_returns_what_its_writer_returns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        let written = write(&path, |file| file.write_all(b"out").map(|()| 3));
        assert_eq!(written.unwrap(), 3);
        assert_eq!(fs::read(&path).unwrap(), b"out");
    }

    #[test]
    fn a_failed_write_removes_the_file_that_it_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        let error = write(&path, write_a_part_and_fail).unwrap_err();
        assert_eq!(error.to_string(), "the input ended early");
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_write_empties_again_the_empty_file_that_was_there() {
        let file = tempfile::NamedTempFile::new().unwrap();
        write(file.path(), write_a_part_and_fail).unwrap_err();
        assert_eq!(fs::read(file.path()).unwrap(), b"");
    }

    #[test]
    fn a_write_refuses_a_file_with_data_before_its_writer_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"evidence").unwrap();
        let error = write(&path, |_| -> io::Result<()> {
            panic!("the writer must not run")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"evidence");
    }

    #[test]
    fn refuses_a_file_with_data_and_leaves_it_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"evidence").unwrap();
        assert!(matches!(check(&path), Err(Error::HasData(_))));
        let error = create(&path).unwrap_err();
        assert!(matches!(&error, Error::HasData(p) if *p == path));
        let error = io::Error::from(error);
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(error.to_string().contains(path.to_str().unwrap()));
        assert_eq!(fs::read(&path).unwrap(), b"evidence");
    }

    #[test]
    fn refuses_a_file_with_data_that_appears_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image");
        fs::write(&path, b"evidence").unwrap();
        // As `create` opens a path that was an empty file, and one that did not exist.
        let error = open(&path, OpenOptions::new().write(true)).unwrap_err();
        assert!(matches!(error, Error::HasData(_)));
        let error = open(&path, OpenOptions::new().write(true).create_new(true)).unwrap_err();
        assert!(matches!(error, Error::Io { error, .. }
            if error.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(&path).unwrap(), b"evidence");
    }

    #[test]
    fn refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(check(dir.path()), Err(Error::NotAFile(_))));
        assert!(matches!(create(dir.path()), Err(Error::NotAFile(_))));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_device() {
        // Its length is 0, like that of a raw disk.
        assert!(matches!(create("/dev/null"), Err(Error::NotAFile(_))));
    }

    #[cfg(windows)]
    #[test]
    fn refuses_a_path_in_a_device_namespace() {
        // Refused by name, before anything is asked about the disk or opened.
        for path in [
            r"\\.\PhysicalDrive0",
            r"\\.\C:",
            r"//./C:",
            r"\\.\NUL",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}",
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0",
        ] {
            assert!(matches!(check(path), Err(Error::NotAFile(_))), "{path}");
            assert!(matches!(create(path), Err(Error::NotAFile(_))), "{path}");
        }
        // A file under a drive letter is not in a device namespace, in the long form either.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("new");
        assert!(path.to_str().unwrap().starts_with(r"\\?\"), "{path:?}");
        create(&path).unwrap().write_all(b"out").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"out");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_file_with_data_through_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("image");
        let link = dir.path().join("link");
        fs::write(&target, b"evidence").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(create(&link), Err(Error::HasData(_))));
        assert_eq!(fs::read(&target).unwrap(), b"evidence");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symbolic_link_to_a_file_that_does_not_exist() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(check(&link), Err(Error::DanglingLink(_))));
        assert!(matches!(create(&link), Err(Error::DanglingLink(_))));
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn writes_to_a_named_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        check(&path).unwrap();
        // Each side waits in its open for the other one.
        let reader = std::thread::spawn({
            let path = path.clone();
            move || fs::read(path).unwrap()
        });
        create(&path).unwrap().write_all(b"out").unwrap();
        assert_eq!(reader.join().unwrap(), b"out");
    }
}
