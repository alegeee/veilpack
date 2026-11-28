//! Concrete `Detector` implementations.

pub mod entropy;
pub mod regex;

pub use self::entropy::EntropyDetector;
pub use self::regex::RegexDetector;
