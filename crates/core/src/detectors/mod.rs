//! Concrete `Detector` implementations.

pub mod entropy;
pub mod eu_gdpr;
pub mod regex;
mod rules;

pub use self::entropy::EntropyDetector;
pub use self::eu_gdpr::EuGdprDetector;
pub use self::regex::RegexDetector;
