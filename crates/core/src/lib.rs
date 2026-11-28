//! `veil-core`: detection and reversible scrubbing of sensitive data.
//!
//! Pure logic only: no UI, no CLI, no network.

pub mod detector;
pub mod detectors;
pub mod error;
pub mod formats;
pub mod pipeline;
pub mod vault;
pub mod walker;

pub use detector::{Category, Detector, Finding};
pub use detectors::{EntropyDetector, EuGdprDetector, RegexDetector};
pub use error::{Result, VeilError};
pub use formats::{Format, scrub_stream};
pub use pipeline::{Scrubber, ValueReport};
pub use vault::{Rehydrator, Vault, resolve_overlaps};
pub use walker::{Walk, walk};
