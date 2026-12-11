use std::path::{Path, PathBuf};

/// Lists the paths at which to look for the parent of a differencing or snapshot image.
///
/// `hint` is the parent's path as the child stores it (VMDK `parentFileNameHint`, a VHD or VHDX
/// parent locator). It was written on the machine that made the image, so it can be a Windows
/// path (`..\base.vhdx`, `C:\VMs\base.vhd`, `\\?\D:\base.vhdx`) or an ESXi path
/// (`/vmfs/volumes/ds1/vm/base.vmdk`), and evidence is rarely in the same place.
///
/// The candidates are, in order: the hint as a path relative to the child's directory (when it is
/// relative, with `\` and `/` both taken as separators), the hint as an absolute path on this
/// host (when it is absolute), and the hint's file name in the child's directory. Duplicates are
/// left out. A candidate is only a place to look: the caller must check the identity that the
/// format records for the parent (a VMDK content ID, a VHD unique ID, a VHDX data write GUID)
/// before it uses the file.
///
/// ## Example
///
/// ```
/// use forensic_image::parent_candidates;
/// use std::path::Path;
///
/// let found = parent_candidates(Path::new("/cases/1/child.avhdx"), r"C:\VMs\base.vhdx");
/// assert_eq!(found.last().unwrap(), Path::new("/cases/1/base.vhdx"));
/// ```
pub fn parent_candidates(child: &Path, hint: &str) -> Vec<PathBuf> {
    let dir = child.parent().unwrap_or_else(|| Path::new(""));
    let hint = hint.strip_prefix(r"\\?\").unwrap_or(hint);
    let parts: Vec<&str> = hint
        .split(['\\', '/'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let mut out = Vec::new();
    if parts.is_empty() {
        return out;
    }

    let has_drive = hint.len() >= 2 && hint.as_bytes()[1] == b':';
    let absolute = has_drive || hint.starts_with(['\\', '/']);
    if absolute {
        out.push(PathBuf::from(hint));
    } else {
        let mut relative = dir.to_path_buf();
        relative.extend(&parts);
        out.push(relative);
    }

    let sibling = dir.join(parts[parts.len() - 1]);
    if !out.contains(&sibling) {
        out.push(sibling);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_windows_path_is_joined_to_the_child_directory() {
        let found = parent_candidates(Path::new("/e/vm/child.vhdx"), r"..\base\parent.vhdx");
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
        let found = parent_candidates(Path::new("/e/vm/child.vmdk"), "base.vmdk");
        assert_eq!(found, vec![PathBuf::from("/e/vm/base.vmdk")]);
    }

    #[test]
    fn absolute_paths_are_tried_before_the_sibling() {
        let found = parent_candidates(Path::new("child.vmdk"), "/vmfs/volumes/ds/vm/base.vmdk");
        assert_eq!(
            found,
            vec![
                PathBuf::from("/vmfs/volumes/ds/vm/base.vmdk"),
                PathBuf::from("base.vmdk"),
            ]
        );
        let found = parent_candidates(Path::new("/e/child.vhdx"), r"\\?\D:\vms\base.vhdx");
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
        assert!(parent_candidates(Path::new("/e/child.vmdk"), "").is_empty());
        assert!(parent_candidates(Path::new("/e/child.vmdk"), r"\\?\").is_empty());
    }
}
