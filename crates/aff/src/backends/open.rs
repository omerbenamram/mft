use crate::backends::aff1::Aff1File;
use crate::backends::reader::{PageReader, page_size};
use crate::backends::segments::{Segment, Segments};
use crate::backends::{afd, afm};
use crate::format::{AFF1_HEADER, page_number};
use crate::{Error, Result};
use forensic_image::ReadAt;
use std::fs::File;
use std::io::{self, Read as _};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;

/// The kind of container that an [`AffImage`] was opened from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    /// AFF1 single-file (`.aff`).
    Aff1,
    /// AFM metadata file (`.afm`) + split-raw payload.
    Afm,
    /// AFD directory container.
    Afd,
}

/// Open options for AFF containers.
///
/// This type will expand as more AFFLIB-compatible features are ported (AFM/AFD, crypto, etc.).
#[derive(Debug, Clone)]
pub struct AffOpenOptions {
    /// Optional passphrase for decrypting `affkey_aes256` + `/aes256` segments.
    pub passphrase: Option<String>,

    /// Optional path of a PEM file with an unencrypted RSA private key, used to unseal
    /// `affkey_evp%d` segments. The file can hold certificates and other text too.
    pub unseal_keyfile: Option<std::path::PathBuf>,

    /// If true, enable auto-decryption of `/aes256` segments (when a key is available). The size of
    /// the image is decrypted in any case.
    pub auto_decrypt: bool,

    /// Number of decompressed pages to cache in memory for page-based containers (AFF1/AFD).
    ///
    /// This is a performance knob; it does not affect correctness.
    pub page_cache_pages: usize,
}

impl AffOpenOptions {
    /// Creates a new set of open options.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffOpenOptions;
    ///
    /// let opts = AffOpenOptions::new();
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn new() -> Self {
        Self {
            passphrase: None,
            unseal_keyfile: None,
            auto_decrypt: true,
            page_cache_pages: 2,
        }
    }

    /// Opens an AFF-like container from a path and returns an [`AffImage`].
    ///
    /// The backend is determined from the on-disk content and/or extension.
    ///
    /// ## Examples
    ///
    /// ```no_run
    /// use aff::AffOpenOptions;
    ///
    /// let img = AffOpenOptions::new().open("image.aff")?;
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn open(&self, path: impl AsRef<Path>) -> Result<AffImage> {
        AffImage::open_with(path, self)
    }
}

impl Default for AffOpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// A read-only random-access view over an AFF-like container.
///
/// The kind of container is found automatically on open.
#[derive(Clone)]
pub struct AffImage {
    kind: ContainerKind,
    page_size: usize,
    pub(super) segments: Arc<Segments>,
    content: Arc<Content>,
}

/// Where the content of the disk comes from.
enum Content {
    /// The page segments of an AFF1 file or an AFD directory.
    Pages(PageReader),
    /// The raw files of an AFM container.
    Raw(afm::RawPages),
}

impl Content {
    fn reader(&self) -> &dyn ReadAt {
        match self {
            Content::Pages(pages) => pages,
            Content::Raw(raw) => &raw.files,
        }
    }
}

impl std::fmt::Debug for AffImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AffImage")
            .field("kind", &self.kind())
            .field("len", &self.len())
            .field("page_size", &self.page_size())
            .finish()
    }
}

impl AffImage {
    /// Opens an AFF-like container from a path.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    /// use forensic_image::ReadAt;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// println!("len={}", img.len());
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, &AffOpenOptions::new())
    }

    /// Opens an AFF-like container from a path using [`AffOpenOptions`].
    ///
    /// An encrypted image also opens without its key when its size can be told without it. That is
    /// not so for an image that AFFLIB encrypted with its default settings.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffOpenOptions;
    ///
    /// let mut opts = AffOpenOptions::new();
    /// opts.passphrase = Some("password".to_string());
    /// let img = opts.open("encrypted.aff")?;
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn open_with(path: impl AsRef<Path>, opts: &AffOpenOptions) -> Result<Self> {
        let path = path.as_ref();
        let (kind, files) = if path.is_dir() {
            (ContainerKind::Afd, afd::open_files(path)?)
        } else {
            (file_kind(path)?, vec![Aff1File::open(path)?])
        };
        // The key comes first: AFFLIB encrypts what the size of the image is read from too.
        let segments = Arc::new(Segments::new(files, opts)?);
        let page_size = page_size(&segments)?;
        let cache_pages =
            NonZeroUsize::new(opts.page_cache_pages).ok_or_else(|| Error::InvalidData {
                message: "page_cache_pages cannot be 0".to_string(),
            })?;

        let content = if kind == ContainerKind::Afm {
            Content::Raw(afm::RawPages::open(path, &segments.files, page_size)?)
        } else {
            Content::Pages(PageReader::new(segments.clone(), page_size, cache_pages)?)
        };
        Ok(Self {
            kind,
            page_size,
            segments,
            content: Arc::new(content),
        })
    }

    /// Returns the container kind backing this image.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// println!("{:?}", img.kind());
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn kind(&self) -> ContainerKind {
        self.kind
    }

    /// Returns the natural page size for this container, if applicable.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// println!("pagesize={}", img.page_size());
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Returns `true` if a segment exists.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// if img.has_segment("imagesize")? {
    ///     println!("has imagesize");
    /// }
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn has_segment(&self, name: &str) -> io::Result<bool> {
        Ok(match self.raw_page(name) {
            Some((raw, number)) => number < raw.count(),
            None => self.segments.contains(name),
        })
    }

    /// Lists segment names present in this container.
    ///
    /// Note: some backends intentionally only list *metadata* segments (e.g. AFM)
    /// to avoid materializing extremely large page lists.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// let names = img.segment_names();
    /// assert!(names.iter().any(|n| n == "pagesize"));
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn segment_names(&self) -> Vec<String> {
        self.segments.names()
    }

    /// Reads a segment by name.
    ///
    /// When the `crypto` feature is enabled and auto-decryption is active, this may transparently
    /// return a decrypted view of `"{name}/aes256"` as `name`, matching AFFLIB behavior.
    ///
    /// ## Example
    ///
    /// ```no_run
    /// use aff::AffImage;
    ///
    /// let img = AffImage::open("image.aff")?;
    /// if let Some(seg) = img.read_segment("pagesize")? {
    ///     println!("pagesize arg={}", seg.arg);
    /// }
    /// # Ok::<(), aff::Error>(())
    /// ```
    pub fn read_segment(&self, name: &str) -> io::Result<Option<Segment>> {
        let Some((raw, number)) = self.raw_page(name) else {
            return self.segments.read(name);
        };
        let mut data = Vec::new();
        let exists = raw.visit(number, &mut |part| data.extend_from_slice(part))?;
        Ok(exists.then(|| Segment {
            name: name.to_string(),
            arg: 0,
            data,
        }))
    }

    /// The number of pages that only [`AffImage::read_segment`] knows, and not
    /// [`AffImage::segment_names`]: those in the raw files of an AFM container.
    #[cfg(feature = "crypto")]
    pub(crate) fn raw_page_count(&self) -> u64 {
        match &*self.content {
            Content::Pages(_) => 0,
            Content::Raw(raw) => raw.count(),
        }
    }

    /// The raw files of an AFM container, which hold every page, and the number of the page that the
    /// segment name `page<N>` stands for in them. The page can be past their end.
    pub(crate) fn raw_page(&self, name: &str) -> Option<(&afm::RawPages, u64)> {
        match &*self.content {
            Content::Raw(raw) if name.starts_with("page") => Some((raw, page_number(name)?)),
            _ => None,
        }
    }
}

impl ReadAt for AffImage {
    fn len(&self) -> u64 {
        self.content.reader().len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.content.reader().read_exact_at(offset, buf)
    }
}

/// Tells the kind of a container that is a file: by its extension, or else by its AFF1 header.
///
/// An `.afm` file has that header too, so only the extension tells that its pages are elsewhere.
fn file_kind(path: &Path) -> Result<ContainerKind> {
    let extension = path.extension().and_then(|s| s.to_str());
    match extension.unwrap_or_default() {
        "afm" | "AFM" => Ok(ContainerKind::Afm),
        "aff" | "AFF" => Ok(ContainerKind::Aff1),
        other => {
            let mut head = Vec::new();
            let header_len = AFF1_HEADER.len() as u64;
            File::open(path)?.take(header_len).read_to_end(&mut head)?;
            if !crate::probe(&head) {
                return Err(Error::Unsupported {
                    what: format!("unknown AFF container extension: {other}"),
                });
            }
            Ok(ContainerKind::Aff1)
        }
    }
}
