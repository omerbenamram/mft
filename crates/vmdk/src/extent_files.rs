//! The extent files of a disk and its parents that are open at one time.
//!
//! A split disk has one file per 2 GiB (`twoGbMaxExtentSparse`, `twoGbMaxExtentFlat`), and each
//! snapshot adds as many again. Keeping all of them open would run out of file descriptors (256
//! by default on macOS), and keeping every sparse extent's grain directory and caches would
//! multiply memory. So an extent file is opened when it is first read, and at most
//! [`MAX_OPEN_FILES`] files and about [`MAX_HELD_BYTES`] of grain directories and caches are held
//! across the whole chain; the least recently read are closed first.

use std::path::Path;
use std::sync::{Arc, Mutex};

use forensic_image::linked::open_linked_file;
use forensic_image::{RawImage, Result};
use lru::LruCache;

use crate::sparse::{SparseExtent, SparseLayout};

/// Most extent files open at one time, for a disk and all its parents.
pub(crate) const MAX_OPEN_FILES: usize = 32;
/// Most memory held for open sparse extents (grain directories and full caches). The extent that
/// is being read is always kept, whatever it holds.
pub(crate) const MAX_HELD_BYTES: u64 = 256 * 1024 * 1024;

/// An open extent file.
#[derive(Clone)]
pub(crate) enum Opened {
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
}

/// An extent file is opened as flat or as sparse; the same file can be both in a crafted disk.
type Key = (Arc<Path>, bool);

struct Held {
    files: LruCache<Key, (Opened, u64)>,
    bytes: u64,
}

/// The extent files that are open, shared by a disk and its parents.
pub(crate) struct ExtentFiles {
    held: Mutex<Held>,
}

impl Default for ExtentFiles {
    fn default() -> Self {
        ExtentFiles {
            held: Mutex::new(Held {
                files: LruCache::unbounded(),
                bytes: 0,
            }),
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
    pub(crate) fn sparse(
        &self,
        path: &Arc<Path>,
        layout: SparseLayout,
    ) -> Result<Arc<SparseExtent>> {
        match self.get((Arc::clone(path), true), || {
            let file = open_linked_file(path)?;
            Ok(Opened::Sparse(Arc::new(SparseExtent::load(
                file, path, layout,
            )?)))
        })? {
            Opened::Sparse(sparse) => Ok(sparse),
            Opened::Flat(_) => unreachable!("sparse key"),
        }
    }

    /// Returns the open file for `key`, or opens it with `open` and holds it. The lock is not held
    /// while a file is opened, so two threads can open the same file; the second one is kept.
    fn get(&self, key: Key, open: impl FnOnce() -> Result<Opened>) -> Result<Opened> {
        if let Some((opened, _)) = self.held.lock().expect("poisoned").files.get(&key) {
            return Ok(opened.clone());
        }
        let opened = open()?;
        let bytes = opened.held_bytes();
        let mut held = self.held.lock().expect("poisoned");
        if let Some((_, (_, old))) = held.files.push(key, (opened.clone(), bytes)) {
            held.bytes -= old;
        }
        held.bytes += bytes;
        while held.files.len() > MAX_OPEN_FILES
            || (held.bytes > MAX_HELD_BYTES && held.files.len() > 1)
        {
            let (_, (_, old)) = held.files.pop_lru().expect("more than one");
            held.bytes -= old;
        }
        Ok(opened)
    }

    /// How many extent files are open.
    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        self.held.lock().expect("poisoned").files.len()
    }
}
