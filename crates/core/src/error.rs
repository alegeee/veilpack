//! Typed errors for the core crate.

use thiserror::Error;

/// Every fallible operation in `veil-core` returns this error type.
///
/// New variants are added only when a module actually needs them
/// (e.g. JSON/CSV parse errors arrive together with `formats/`).
#[derive(Debug, Error)]
pub enum VeilError {
    /// Reading or writing a file/stream failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A finding's byte span does not fit the input it claims to come from.
    #[error("invalid span {start}..{end} for input of length {len}")]
    InvalidSpan {
        start: usize,
        end: usize,
        len: usize,
    },

    /// The placeholder matcher used by `rehydrate` could not be built.
    #[error("failed to build placeholder matcher: {0}")]
    Matcher(#[from] aho_corasick::BuildError),

    /// A detector pattern failed to compile.
    #[error("invalid detector pattern: {0}")]
    Pattern(#[from] regex::Error),

    /// A literal search term is empty or contains control characters.
    #[error("invalid literal term")]
    InvalidLiteral,

    /// Input declared as JSON is not valid JSON (or a string failed to re-encode).
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// Input declared as CSV could not be read or written.
    #[error("invalid CSV: {0}")]
    Csv(#[from] csv::Error),

    /// The input contains NUL bytes: a binary file, not text.
    #[error("input looks like a binary file (contains NUL bytes), not text")]
    BinaryInput,

    /// The job was stopped through the scrubber's cancel flag (e.g. the app
    /// is closing). Any vault entries it added have been rolled back.
    #[error("cancelled")]
    Cancelled,

    /// The configuration file is invalid (syntax, unknown key, bad rule...).
    #[error("invalid config: {0}")]
    Config(String),

    /// Walking a directory failed (permissions, broken symlink...).
    #[error("directory walk failed: {0}")]
    Walk(#[from] ignore::Error),
}

/// Crate-wide shorthand: `Result<T>` means `Result<T, VeilError>`.
pub type Result<T> = std::result::Result<T, VeilError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_converts_with_question_mark() {
        fn fails() -> Result<()> {
            let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing.log");
            Err(io)?; // `?` calls `From<io::Error> for VeilError` for us
            Ok(())
        }
        let err = fails().unwrap_err();
        assert!(matches!(err, VeilError::Io(_)));
        assert_eq!(err.to_string(), "I/O error: missing.log");
    }

    #[test]
    fn invalid_span_message_is_readable() {
        let err = VeilError::InvalidSpan {
            start: 5,
            end: 12,
            len: 8,
        };
        assert_eq!(err.to_string(), "invalid span 5..12 for input of length 8");
    }
}
