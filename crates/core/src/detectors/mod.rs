//! Concrete `Detector` implementations.

pub mod context;
pub mod entropy;
pub mod eu_gdpr;
pub mod national_id;
pub mod paths;
pub mod pem;
pub mod pii;
pub mod regex;
mod rules;

pub use self::context::ContextDetector;
pub use self::entropy::EntropyDetector;
pub use self::eu_gdpr::EuGdprDetector;
pub use self::national_id::NationalIdDetector;
pub use self::paths::PathDetector;
pub use self::pem::PemDetector;
pub use self::pii::PiiDetector;
pub use self::regex::RegexDetector;
