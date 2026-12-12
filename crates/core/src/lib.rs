//! `veil-core`: detection and reversible scrubbing of sensitive data.
//!
//! Pure logic only: no UI, no CLI, no network.

pub mod config;
pub mod detector;
pub mod detectors;
pub mod error;
pub mod formats;
pub mod literal;
pub mod pipeline;
pub mod vault;
pub mod walker;

pub use config::{Allowlist, CategoryFilter, Config, CustomDetector, CustomRule};
pub use detector::{BUILTIN_LABELS, Category, CustomLabel, Detector, Finding};
pub use detectors::{
    ContextDetector, EntropyDetector, EuGdprDetector, NationalIdDetector, PathDetector,
    PemDetector, PiiDetector, RegexDetector,
};
pub use error::{Result, VeilError};
pub use formats::{Format, scrub_stream, scrub_stream_with_spans};
pub use pipeline::{PlaceholderPolicy, Scrubber, ValueReport};
pub use vault::{Rehydrator, Replacement, Vault, resolve_overlaps};
pub use walker::{Walk, walk};
