//! `veil-core`: detection and reversible scrubbing of sensitive data.
//!
//! Pure logic only: no UI, no CLI, no network.

pub mod detector;
pub mod detectors;
pub mod error;
pub mod vault;

pub use detector::{Category, Detector, Finding};
pub use detectors::{EntropyDetector, EuGdprDetector, RegexDetector};
pub use error::{Result, VeilError};
pub use vault::{Vault, resolve_overlaps};
