//! The extent files of a disk and its parents that are open at one time.
//!
//! A split disk has one file per 2 GiB (`twoGbMaxExtentSparse`, `twoGbMaxExtentFlat`), and each
//! snapshot adds as many again. Keeping all of them open would run out of file descriptors (256
//! by default on macOS), and keeping every sparse extent's grain directory and caches would
//! multiply memory. So an extent file is opened when it is first read. When another file is
//! opened, idle files (ones that no read is using) are closed, least recently read first, until
//! at most [`MAX_OPEN_FILES`] files are open and the open sparse extents hold at most
//! [`MAX_HELD_BYTES`] in grain directories and caches. Files that reads in progress use are not
//! closed, so while they run there can be more: a read through a chain of snapshots uses one file
//! of each.

use std::path::Path;
use std::sync::{Arc, Mutex};

use forensic_image::linked::open_linked_file;
use forensic_image::{Error, RawImage, Result};
use lru::LruCache;

use crate::sparse::{SparseExtent, SparseLayout};

/// Most idle extent files kept open, for a disk and all its parents.
pub(crate) const MAX_OPEN_FILES: usize = 32;
/// Most memory that idle sparse extents keep (grain directories and caches, as they are filled).
pub(crate) const MAX_HELD_BYTES: u64 = 256 * 1024 * 1024;

/// An open extent file.
#[derive(Clone)]
enum Opened {
    Flat(Arc<RawImage>),
    Sparse(Arc<SparseExtent>),
}

impl Opened {
    fn held_bytes(&self) -> u64 {
        match self {
            Opened::Flat(_) => 0,
            Opened::Sparse(sparse) => sparse.memory_bytes(),
        }
    }

    /// Whether only the cache holds the file: no read is using it.
    fn is_idle(&self) -> bool {
        match self {
            Opened::Flat(file) => Arc::strong_count(file) == 1,
            Opened::Sparse(sparse) => Arc::strong_count(sparse) == 1,
        }
    }
}

/// An extent file is opened as flat or as sparse; the same file can be both in a crafted disk.
type Key = (Arc<Path>, bool);

/// The extent files that are open, shared by a disk and its parents.
pub(crate) struct ExtentFiles {
    files: Mutex<LruCache<Key, Opened>>,
}

impl Default for ExtentFiles {
    fn default() -> Self {
        ExtentFiles {
            files: Mutex::new(LruCache::unbounded()),
        }
    }
}

impl ExtentFiles {
    /// The flat extent file at `path`, opened when it is not open.
    pub(crate) fn flat(&self, path: &Arc<Path>) -> Result<Arc<RawImage>> {
        match self.get((Arc::clone(path), false), || {
            Ok(Opened::Flat(Arc::new(open_linked_file(path)?)))
        })? {
            Opened::Flat(file) => Ok(file),
            Opened::Sparse(_) => unreachable!("flat key"),
        }
    }

    /// The sparse extent file at `path`, whose header gave `layout`, opened when it is not open.
    /// Two extents of a crafted disk can name one file and have read different headers from it:
    /// the second is [`Error::Corrupt`].
    pub(crate) fn sparse(
        &self,
        path: &Arc<Path>,
        layout: SparseLayout,
    ) -> Result<Arc<SparseExtent>> {
        let sparse = match self.get((Arc::clone(path), true), || {
            let file = open_linked_file(path)?;
            Ok(Opened::Sparse(Arc::new(SparseExtent::load(
                file, path, layout,
            )?)))
        })? {
            Opened::Sparse(sparse) => sparse,
            Opened::Flat(_) => unreachable!("sparse key"),
        };
        if sparse.layout() != layout {
            return Err(Error::Corrupt(format!(
                "{}: the sparse header changed between two reads of the file",
                path.display()
            )));
        }
        Ok(sparse)
    }

    /// Returns the open file for `key`, or opens it with `open` and keeps it. The lock is not
    /// held while a file is opened, so two threads can open the same file; the second one is
    /// kept.
    fn get(&self, key: Key, open: impl FnOnce() -> Result<Opened>) -> Result<Opened> {
        if let Some(opened) = self.files.lock().expect("poisoned").get(&key) {
            return Ok(opened.clone());
        }
        let opened = open()?;
        let mut files = self.files.lock().expect("poisoned");
        files.push(key, opened.clone());
        // What the extents hold now, not what they could hold: caches fill as they are read.
        let mut bytes: u64 = files.iter().map(|(_, o)| o.held_bytes()).sum();
        while files.len() > MAX_OPEN_FILES || bytes > MAX_HELD_BYTES {
            // A file that a read uses is skipped: closing it would free nothing until the read
            // ends, and the next read would open it again.
            let Some(idle) = files
                .iter()
                .rev()
                .find(|(_, o)| o.is_idle())
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            let closed = files.pop(&idle).expect("listed");
            bytes = bytes.saturating_sub(closed.held_bytes());
        }
        Ok(opened)
    }

    /// How many extent files are open.
    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        self.files.lock().expect("poisoned").len()
    }
}
