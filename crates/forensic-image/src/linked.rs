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

/// Opens a file that an image names (a VMDK extent). Anything but a regular file is refused with
/// [`Error::Unsupported`]; a missing file is an [`Error::Io`] of kind `NotFound` that names it.
pub fn open_linked_file(path: &Path) -> Result<RawImage> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(RawImage::open(path)?),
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
/// (`/vmfs/volumes/ds1/vm/base.vmdk`).
///
/// The candidates are, in order: the hint as a path relative to the child's directory (when it is
/// relative, with `\` and `/` both taken as separators), the hint as an absolute path on this
/// host (when it is absolute), and the hint's file name in the child's directory. With
/// `file_name_only`, only the last is given: for a path that cannot name a file on this host,
/// such as a VHDX `volume_path` (`\\?\Volume{GUID}\...`). Duplicates are left out. A candidate is
/// only a place to look: [`open_chain`] checks the parent's identity before it uses the file.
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
    let dir = child.parent().unwrap_or_else(|| Path::new(""));
    let hint = hint.strip_prefix(r"\\?\").unwrap_or(hint);
    let parts: Vec<&str> = hint
        .split(['\\', '/'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let Some(file_name) = parts.last() else {
        return Vec::new();
    };
    let sibling = dir.join(file_name);
    if file_name_only {
        return vec![sibling];
    }

    let has_drive = hint.len() >= 2 && hint.as_bytes()[1] == b':';
    let first = if has_drive || hint.starts_with(['\\', '/']) {
        PathBuf::from(hint)
    } else {
        let mut relative = dir.to_path_buf();
        relative.extend(&parts);
        relative
    };
    if first == sibling {
        vec![sibling]
    } else {
        vec![first, sibling]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_windows_path_is_joined_to_the_child_directory() {
        let found = parent_candidates(Path::new("/e/vm/child.vhdx"), r"..\base\parent.vhdx", false);
        assert_eq!(
            found,
            vec![
                PathBuf::from("/e/vm/../base/parent.vhdx"),
                PathBuf::from("/e/vm/parent.vhdx"),
            ]
        );
    }

    #[test]
    fn plain_file_name_gives_one_candidate() {
        let found = parent_candidates(Path::new("/e/vm/child.vmdk"), "base.vmdk", false);
        assert_eq!(found, vec![PathBuf::from("/e/vm/base.vmdk")]);
    }

    #[test]
    fn file_name_only_gives_the_sibling() {
        let found = parent_candidates(
            Path::new("/e/vm/child.vhdx"),
            r"\\?\Volume{0d0e}\VMs\base.vhdx",
            true,
        );
        assert_eq!(found, vec![PathBuf::from("/e/vm/base.vhdx")]);
    }

    #[test]
    fn absolute_paths_are_tried_before_the_sibling() {
        let found = parent_candidates(
            Path::new("child.vmdk"),
            "/vmfs/volumes/ds/vm/base.vmdk",
            false,
        );
        assert_eq!(
            found,
            vec![
                PathBuf::from("/vmfs/volumes/ds/vm/base.vmdk"),
                PathBuf::from("base.vmdk"),
            ]
        );
        let found = parent_candidates(Path::new("/e/child.vhdx"), r"\\?\D:\vms\base.vhdx", false);
        assert_eq!(
            found,
            vec![
                PathBuf::from(r"D:\vms\base.vhdx"),
                PathBuf::from("/e/base.vhdx")
            ]
        );
    }

    #[test]
    fn empty_hint_gives_no_candidates() {
        assert!(parent_candidates(Path::new("/e/child.vmdk"), "", false).is_empty());
        assert!(parent_candidates(Path::new("/e/child.vmdk"), r"\\?\", true).is_empty());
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
