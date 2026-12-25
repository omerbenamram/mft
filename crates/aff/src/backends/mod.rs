//! Container backends and high-level entry points.
//!
//! This module provides the crate’s main public surface:
//! - [`AffOpenOptions`] for opening images with optional crypto configuration
//! - [`AffImage`], a read-only disk image view implementing [`forensic_image::ReadAt`]

mod afd;
pub(crate) mod aff1;
mod afm;
#[cfg(feature = "crypto")]
mod copies;
mod open;
pub(crate) mod page;
mod reader;
pub(crate) mod segments;
mod split_raw;

pub use open::{AffImage, AffOpenOptions, ContainerKind};
pub use segments::Segment;
#[cfg(feature = "crypto")]
pub(crate) use segments::SegmentCopy;
