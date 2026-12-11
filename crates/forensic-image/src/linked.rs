//! Files that an image names by path: the parent of a differencing disk or snapshot, and the
//! extent files of a VMDK.
//!
//! Such a path was written on the machine that made the image, and evidence is rarely in the
//! same place. It can also be crafted. So a named file is only ever opened when it is a regular
//! file (never a FIFO or a device, which can block or read another disk), and a parent is only
//! used when it has the identity that the child records for it.
//!
//! [`open_chain`] opens a file and the chain of parents under it, for any format that implements
//! [`Layer`].

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::{RawImage, ReadAt};

/// Longest chain of parents followed to the base disk.
pub const MAX_CHAIN_DEPTH: usize = 32;

/// Most candidate parents opened (to read their identity) while one chain is opened. Each level
/// tries a few paths, so a real chain stays far below this; a crafted set of files that name
/// each other stops here.
pub const MAX_CHAIN_OPENS: usize = 128;

/// One file of a chain of differencing disks or snapshots.
pub trait Layer: ReadAt + Sized {
    /// Reads the identity that a child records for this file as its parent (a VMDK content ID,
    /// a VHD unique ID, a VHDX data write GUID), without opening the rest of the file.
    fn identity(path: &Path) -> Result<String>;

    /// Opens one file, without its parent. Returns what its parent must be, or `None` when the
    /// file is a base disk.
    fn open_layer(path: &Path) -> Result<(Self, Option<ParentLink>)>;

    /// Attaches the parent that [`open_chain`] found.
    fn set_parent(&mut self, parent: Self);
}

/// What a differencing disk records about its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentLink {
    /// Where to look for the parent, in order; see [`parent_candidates`].
    pub candidates: Vec<PathBuf>,
    /// The identities that the parent may have, as [`Layer::identity`] spells them. They are
    /// compared without regard to ASCII case.
    pub identities: Vec<String>,
    /// What the identity is called in the format, for error messages (`"CID"`).
    pub identity_name: &'static str,
}

/// Opens the image at `path` and, when it is a differencing disk, its chain of parents.
///
/// For each parent, the candidates are tried in order. A candidate that is not a regular file,
/// that does not open, or whose identity differs is skipped, and the reason is kept for the
/// [`Error::MissingParent`] that is returned when none fits. A candidate's own parents are only
/// looked for once its identity matches. The chain is at most [`MAX_CHAIN_DEPTH`] files deep,
/// and at most [`MAX_CHAIN_OPENS`] candidates are opened.
pub fn open_chain<L: Layer>(path: &Path) -> Result<L> {
    let (layer, link) = L::open_layer(path)?;
    attach_parent(layer, link, path, 0, &mut Search::default())
}

/// The state of one [`open_chain`].
#[derive(Default)]
struct Search {
    /// Candidates opened so far.
    opened: usize,
    /// Set when a limit was reached: the error then ends the whole search.
    stopped: bool,
}

fn attach_parent<L: Layer>(
    mut layer: L,
    link: Option<ParentLink>,
    path: &Path,
    depth: usize,
    search: &mut Search,
) -> Result<L> {
    let Some(link) = link else {
        return Ok(layer);
    };
    if depth + 1 >= MAX_CHAIN_DEPTH {
        search.stopped = true;
        return Err(Error::Unsupported(format!(
            "{}: chain of parents longer than {MAX_CHAIN_DEPTH} files",
            path.display()
        )));
    }
    let mut tried = Vec::new();
    let mut seen: Vec<&PathBuf> = Vec::new();
    for candidate in &link.candidates {
        if seen.contains(&candidate) {
            continue;
        }
        seen.push(candidate);
        if let Err(why) = check_regular_file(candidate) {
            tried.push(why);
            continue;
        }
        if search.opened == MAX_CHAIN_OPENS {
            search.stopped = true;
            return Err(Error::Unsupported(format!(
                "{}: more than {MAX_CHAIN_OPENS} files opened while looking for parents",
                path.display()
            )));
        }
        search.opened += 1;
        let found = L::identity(candidate).and_then(|id| {
            if link.identities.iter().any(|x| x.eq_ignore_ascii_case(&id)) {
                let (parent, parent_link) = L::open_layer(candidate)?;
                attach_parent(parent, parent_link, candidate, depth + 1, search).map(Some)
            } else {
                tried.push(format!(
                    "{} has {} {id}, not {}",
                    candidate.display(),
                    link.identity_name,
                    link.identities.join(" or ")
                ));
                Ok(None)
            }
        });
        match found {
            Ok(Some(parent)) => {
                layer.set_parent(parent);
                return Ok(layer);
            }
            Ok(None) => {}
            Err(e) if search.stopped => return Err(e),
            Err(e) => tried.push(format!("{}: {e}", candidate.display())),
        }
    }
    Err(Error::MissingParent {
        child: path.to_path_buf(),
        reason: if tried.is_empty() {
            "the file names no path to it".to_string()
        } else {
            tried.join("; ")
        },
    })
}

/// Reads what `parent` holds at `offset` into `buf`. Without a parent, and past the parent's end
/// (a child larger than its parent), the bytes are zeros.
pub fn read_parent<P: ReadAt>(parent: Option<&P>, offset: u64, buf: &mut [u8]) -> Result<()> {
    let available = parent.map_or(0, |p| {
        p.len().saturating_sub(offset).min(buf.len() as u64) as usize
    });
    if let Some(parent) = parent
        && available > 0
    {
        parent.read_exact_at(offset, &mut buf[..available])?;
    }
    buf[available..].fill(0);
    Ok(())
}

/// Opens a file that an image names (a VMDK extent), after [`check_linked_file`].
pub fn open_linked_file(path: &Path) -> Result<RawImage> {
    check_linked_file(path)?;
    Ok(RawImage::open(path)?)
}

/// Checks, without opening it, that a file that an image names is a regular file. Anything else
/// is refused with [`Error::Unsupported`]; a missing file is an [`Error::Io`] of kind `NotFound`
/// that names it.
pub fn check_linked_file(path: &Path) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err(Error::Unsupported(format!(
            "{} is not a regular file",
            path.display()
        ))),
        Err(e) => Err(Error::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", path.display()),
        ))),
    }
}

/// Why `path` is not a regular file that can be opened, or nothing when it is one.
fn check_regular_file(path: &Path) -> std::result::Result<(), String> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err(format!("{} is not a regular file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{} does not exist", path.display()))
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Lists the paths at which to look for a file that an image names by `hint`, such as the parent
/// of a differencing disk.
///
/// `hint` is the path as the image stores it (VMDK `parentFileNameHint`, a VHD or VHDX parent
/// locator). It was written on the machine that made the image, so it can be a Windows path
/// (`..\base.vhdx`, `C:\VMs\base.vhd`, `\\?\D:\base.vhdx`) or an ESXi path
/// (`/vmfs/volumes/ds1/vm/base.vmdk`). `\` and `/` are both taken as separators.
///
/// The candidates are, in order:
///
/// 1. For a relative hint, the hint joined to the child's directory. It is left out when a part
///    of the hint is not a plain file name on this host (see [`stays_in_directory`]; `..` is
///    allowed here), because on Windows a part such as `D:` replaces the path built so far.
/// 2. For an absolute hint written for the kind of host this runs on, the hint itself: a path
///    with a drive letter (`C:\...`), a UNC path or a `\`-rooted path on Windows, whose parts are
///    all plain file names there; a `/`-rooted path elsewhere. An absolute hint of the other kind
///    is left out: on Linux, `C:\VMs\base.vhdx` would be a relative path in the process's
///    current directory. A `\\?\` path to a drive or a UNC share is taken in its plain form; any
///    other `\\?\` or `\\.\` path (a volume, a device) gives only the next candidate.
/// 3. The hint's file name in the child's directory. On Windows a drive letter in front of it is
///    left out, so `C:base.vhd` gives `base.vhd`. When the file name is not a plain file name on
///    this host (`..`, or on Windows `D:` or `NUL`), there are no candidates at all.
///
/// With `file_name_only`, only the last is given: for a path that cannot name a file on this
/// host, such as a VHDX `volume_path` (`\\?\Volume{GUID}\...`). Duplicates are left out. A
/// candidate is only a place to look: [`open_chain`] checks the parent's identity before it uses
/// the file.
///
/// ## Example
///
/// ```
/// use forensic_image::linked::parent_candidates;
/// use std::path::Path;
///
/// let found = parent_candidates(Path::new("/cases/1/child.avhdx"), r"C:\VMs\base.vhdx", false);
/// assert_eq!(found.last().unwrap(), Path::new("/cases/1/base.vhdx"));
/// ```
pub fn parent_candidates(child: &Path, hint: &str, file_name_only: bool) -> Vec<PathBuf> {
    candidates_on(Host::CURRENT, child, hint, file_name_only)
}

/// Tells whether `name`, a path that an image stores, stays in the directory that it is read
/// from: it is relative, and each of its parts (split at `\` and `/`) is a plain file name, not
/// `..`. On Windows a plain file name also has no `:` (a drive letter or a stream name), is not
/// only dots and spaces (which Windows trims, so that `...` is `..` there), and is not a device
/// name such as `NUL` or `COM1.vmdk`.
///
/// ## Example
///
/// ```
/// use forensic_image::linked::stays_in_directory;
///
/// assert!(stays_in_directory(r"disks\base-s001.vmdk"));
/// assert!(!stays_in_directory("../base.vmdk"));
/// assert!(!stays_in_directory(r"C:\VMs\base.vmdk"));
/// ```
pub fn stays_in_directory(name: &str) -> bool {
    stays_in_directory_on(Host::CURRENT, name)
}

/// The kind of host whose file-name rules apply. The functions that take it are pure, so the
/// rules of both kinds are tested on every host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    Windows,
    Other,
}

impl Host {
    const CURRENT: Host = if cfg!(windows) {
        Host::Windows
    } else {
        Host::Other
    };
}

fn candidates_on(host: Host, child: &Path, hint: &str, file_name_only: bool) -> Vec<PathBuf> {
    let dir = child.parent().unwrap_or_else(|| Path::new(""));
    let (hint, other_namespace) = plain_form(hint);
    let parts = path_parts(&hint);
    let sibling = parts
        .last()
        .map(|last| match host {
            Host::Windows if parts.len() == 1 => strip_drive(last),
            _ => last,
        })
        .filter(|name| is_plain_name(host, name))
        .map(|name| dir.join(name));
    let Some(sibling) = sibling else {
        return Vec::new();
    };
    if file_name_only || other_namespace {
        return vec![sibling];
    }

    let first = if is_rooted(host, &hint) {
        let host_absolute = match host {
            Host::Windows => {
                (hint.starts_with('\\') || has_drive_and_separator(&hint))
                    && path_parts(strip_drive(&hint))
                        .iter()
                        .all(|part| *part == ".." || is_plain_name(host, part))
            }
            Host::Other => hint.starts_with('/'),
        };
        host_absolute.then(|| PathBuf::from(&*hint))
    } else if parts
        .iter()
        .all(|part| *part == ".." || is_plain_name(host, part))
    {
        let mut relative = dir.to_path_buf();
        relative.extend(&parts);
        Some(relative)
    } else {
        None
    };
    match first {
        Some(first) if first != sibling => vec![first, sibling],
        _ => vec![sibling],
    }
}

fn stays_in_directory_on(host: Host, name: &str) -> bool {
    let parts = path_parts(name);
    !is_rooted(host, name) && !parts.is_empty() && parts.iter().all(|p| is_plain_name(host, p))
}

/// Rewrites a Win32 `\\?\` path to a drive or a UNC share in its plain form (`D:\...`,
/// `\\server\...`). Returns `true` with it for any other `\\?\` or `\\.\` path, which names a
/// volume or a device rather than a file by its path.
fn plain_form(hint: &str) -> (Cow<'_, str>, bool) {
    let Some(rest) = hint
        .strip_prefix(r"\\?\")
        .or_else(|| hint.strip_prefix(r"\\.\"))
    else {
        return (Cow::Borrowed(hint), false);
    };
    if has_drive_and_separator(rest) {
        return (Cow::Borrowed(rest), false);
    }
    match rest.get(..4) {
        Some(unc) if unc.eq_ignore_ascii_case(r"UNC\") => {
            (Cow::Owned(format!(r"\\{}", &rest[4..])), false)
        }
        _ => (Cow::Borrowed(rest), true),
    }
}

/// The parts of a stored path, split at `\` and `/`, without empty parts and `.`.
fn path_parts(path: &str) -> Vec<&str> {
    path.split(['\\', '/'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect()
}

/// Whether a stored path starts at a root or a drive: `/...`, `\...` or `C:\...` on every host,
/// and also `C:...` (relative to a drive's current directory) on Windows.
fn is_rooted(host: Host, path: &str) -> bool {
    path.starts_with(['/', '\\'])
        || has_drive_and_separator(path)
        || (host == Host::Windows && strip_drive(path).len() != path.len())
}

/// Whether a stored path starts with a drive letter and a separator (`C:\`, `C:/`).
fn has_drive_and_separator(path: &str) -> bool {
    matches!(path.as_bytes(), [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic())
}

/// `path` without a drive letter and its colon in front.
fn strip_drive(path: &str) -> &str {
    match path.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &path[2..],
        _ => path,
    }
}

/// Whether `part` names a file in a directory on `host`: not empty, not `..`, no separator or
/// NUL; and on Windows no `:`, not only dots and spaces, and not a device name.
fn is_plain_name(host: Host, part: &str) -> bool {
    if part.is_empty() || part == ".." || part.contains(['\0', '/', '\\']) {
        return false;
    }
    match host {
        Host::Other => true,
        Host::Windows => {
            !part.contains(':')
                && !part.trim_end_matches([' ', '.']).is_empty()
                && !is_windows_device_name(part)
        }
    }
}

/// Whether Windows opens `part` as a device in any directory: `CON`, `PRN`, `AUX`, `NUL`,
/// `COM0` to `COM9`, `LPT0` to `LPT9` (with the superscript digits 1 to 3 too), `CONIN$` and
/// `CONOUT$`, in any case, with or without an extension and trailing spaces.
fn is_windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_uppercase();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&upper.as_str()) {
        return true;
    }
    let mut chars = upper.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: String = chars.collect();
    (prefix == "COM" || prefix == "LPT")
        && matches!(
            rest.as_str(),
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    use Host::{Other, Windows};

    fn on(host: Host, child: &str, hint: &str) -> Vec<PathBuf> {
        candidates_on(host, Path::new(child), hint, false)
    }

    #[test]
    fn relative_windows_path_is_joined_to_the_child_directory() {
        for host in [Windows, Other] {
            assert_eq!(
                on(host, "/e/vm/child.vhdx", r"..\base\parent.vhdx"),
                vec![
                    PathBuf::from("/e/vm/../base/parent.vhdx"),
                    PathBuf::from("/e/vm/parent.vhdx"),
                ]
            );
        }
    }

    #[test]
    fn plain_file_name_gives_one_candidate() {
        let found = parent_candidates(Path::new("/e/vm/child.vmdk"), "base.vmdk", false);
        assert_eq!(found, vec![PathBuf::from("/e/vm/base.vmdk")]);
    }

    #[test]
    fn file_name_only_gives_the_sibling() {
        for host in [Windows, Other] {
            let found = candidates_on(
                host,
                Path::new("/e/vm/child.vhdx"),
                r"\\?\Volume{0d0e}\VMs\base.vhdx",
                true,
            );
            assert_eq!(found, vec![PathBuf::from("/e/vm/base.vhdx")]);
        }
    }

    #[test]
    fn absolute_paths_of_the_host_kind_are_tried_before_the_sibling() {
        let unix = "/vmfs/volumes/ds/vm/base.vmdk";
        assert_eq!(
            on(Other, "child.vmdk", unix),
            vec![PathBuf::from(unix), PathBuf::from("base.vmdk")]
        );
        assert_eq!(
            on(Windows, "child.vmdk", unix),
            vec![PathBuf::from("base.vmdk")]
        );
        for (hint, plain) in [
            (r"\\?\D:\vms\base.vhdx", r"D:\vms\base.vhdx"),
            (r"D:\vms\base.vhdx", r"D:\vms\base.vhdx"),
            (r"\\?\UNC\srv\share\base.vhdx", r"\\srv\share\base.vhdx"),
            (r"\\srv\share\base.vhdx", r"\\srv\share\base.vhdx"),
            (r"\vms\base.vhdx", r"\vms\base.vhdx"),
        ] {
            assert_eq!(
                on(Windows, "/e/child.vhdx", hint),
                vec![PathBuf::from(plain), PathBuf::from("/e/base.vhdx")],
                "{hint}"
            );
            assert_eq!(
                on(Other, "/e/child.vhdx", hint),
                vec![PathBuf::from("/e/base.vhdx")],
                "{hint}"
            );
        }
    }

    #[test]
    fn device_and_volume_paths_give_only_the_sibling() {
        for hint in [
            r"\\.\PhysicalDrive0\base.vhdx",
            r"\\?\GLOBALROOT\Device\x\base.vhdx",
            r"\\.\C:\vms\base.vhdx",
        ] {
            let found = on(Windows, "/e/child.vhdx", hint);
            let expected = if hint.starts_with(r"\\.\C:") {
                vec![
                    PathBuf::from(r"C:\vms\base.vhdx"),
                    PathBuf::from("/e/base.vhdx"),
                ]
            } else {
                vec![PathBuf::from("/e/base.vhdx")]
            };
            assert_eq!(found, expected, "{hint}");
        }
    }

    #[test]
    fn drive_relative_hint_gives_the_file_name_on_windows_and_is_a_name_elsewhere() {
        assert_eq!(
            on(Windows, "/e/child.vhdx", "C:base.vhdx"),
            vec![PathBuf::from("/e/base.vhdx")]
        );
        // `Path::join` follows the real host's rules, and on Windows a part with a drive letter
        // replaces the path, so the other hosts' result can only be built off Windows.
        if !cfg!(windows) {
            assert_eq!(
                on(Other, "/e/child.vhdx", "C:base.vhdx"),
                vec![PathBuf::from("/e/C:base.vhdx")]
            );
        }
    }

    #[test]
    fn a_colon_is_part_of_a_file_name_except_on_windows() {
        let name = "backup-2024-01-01T12:30:00-flat.vmdk";
        assert_eq!(
            on(Other, "/e/child.vmdk", name),
            vec![PathBuf::from("/e").join(name)]
        );
        assert!(on(Windows, "/e/child.vmdk", name).is_empty());
        assert!(stays_in_directory_on(Other, name));
        assert!(!stays_in_directory_on(Windows, name));
        // A part `D:` would replace the path built so far on Windows.
        assert_eq!(
            on(Windows, "/e/child.vmdk", "x/D:/cases/base.vmdk"),
            vec![PathBuf::from("/e/base.vmdk")]
        );
        // As above: `Path::join` on Windows would let `D:` replace the path.
        if !cfg!(windows) {
            assert_eq!(
                on(Other, "/e/child.vmdk", "x/D:/cases/base.vmdk"),
                vec![
                    PathBuf::from("/e/x/D:/cases/base.vmdk"),
                    PathBuf::from("/e/base.vmdk")
                ]
            );
        }
    }

    #[test]
    fn file_names_that_are_not_plain_give_no_candidates() {
        assert!(on(Other, "/e/child.vmdk", "x/..").is_empty());
        for hint in [
            "x/..",
            "x/...",
            "x/D:",
            "x/. .",
            "x/NUL",
            "x/com1.vmdk",
            "x/LPT¹",
        ] {
            assert!(on(Windows, "/e/child.vmdk", hint).is_empty(), "{hint}");
        }
        // Names that are only special on Windows are names elsewhere.
        for hint in ["x/...", "x/NUL", "x/com1.vmdk"] {
            assert_eq!(on(Other, "/e/child.vmdk", hint).len(), 2, "{hint}");
        }
    }

    #[test]
    fn windows_device_names_are_recognised_in_any_case_and_with_an_extension() {
        for name in [
            "CON", "nul", "Aux.vmdk", "COM1", "com9.txt", "LPT1 ", "lpt3.x.y", "CONIN$", "COM²",
        ] {
            assert!(is_windows_device_name(name), "{name}");
        }
        for name in [
            "CONSOLE",
            "COM10",
            "LPT",
            "nul-flat.vmdk",
            "xNUL",
            "base.vmdk",
        ] {
            assert!(!is_windows_device_name(name), "{name}");
        }
    }

    #[test]
    fn names_stay_in_the_directory_only_when_every_part_is_a_plain_file_name() {
        for host in [Windows, Other] {
            for inside in ["base.vmdk", r"disks\base.vmdk", "./a/b.vmdk", "a//b.vmdk"] {
                assert!(stays_in_directory_on(host, inside), "{host:?} {inside}");
            }
            for outside in [
                "",
                "/abs/base.vmdk",
                r"\abs\base.vmdk",
                r"\\server\share\base.vmdk",
                r"C:\base.vmdk",
                "C:/base.vmdk",
                "../base.vmdk",
                r"a\..\..\base.vmdk",
            ] {
                assert!(!stays_in_directory_on(host, outside), "{host:?} {outside}");
            }
        }
        for outside in [
            "C:base.vmdk",
            "x/D:/cases/other/secret.raw",
            r"x\D:\secret.raw",
            "a/.../base.vmdk",
            "a/. ./base.vmdk",
            "file.vmdk:stream",
            "disks/NUL",
            "CON.vmdk",
        ] {
            assert!(!stays_in_directory_on(Windows, outside), "{outside}");
            assert!(stays_in_directory_on(Other, outside), "{outside}");
        }
    }

    #[test]
    fn empty_hint_gives_no_candidates() {
        for host in [Windows, Other] {
            assert!(on(host, "/e/child.vmdk", "").is_empty());
            assert!(candidates_on(host, Path::new("/e/child.vmdk"), r"\\?\", true).is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_regular_files_are_opened() {
        let dir = tempfile::tempdir().unwrap();
        let err = open_linked_file(dir.path()).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        let err = open_linked_file(&dir.path().join("missing")).unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound),
            "{err}"
        );
    }
}
