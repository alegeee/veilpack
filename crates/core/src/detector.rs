//! The `Detector` contract: every detector (regex, entropy, EU/GDPR)
//! plugs into the pipeline through this trait.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::{Mutex, OnceLock};

use crate::error::{Result, VeilError};

/// What kind of sensitive data a finding is.
///
/// The label is used to build placeholders such as `[EMAIL_1]`.
/// `#[non_exhaustive]`: new categories can be added without a breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Category {
    Email,
    IpAddress,
    /// `user:password@` embedded in a URL.
    UrlCredentials,
    /// Known API key / token formats (AWS, GitHub, `.env` secrets...).
    ApiKey,
    /// Generic secret: a `.env`-style assigned value or an unknown
    /// high-entropy string flagged by the entropy detector.
    Secret,
    Iban,
    /// Italian fiscal code.
    CodiceFiscale,
    /// Italian VAT number.
    PartitaIva,
    /// A user-defined rule from the config file (`[[custom_rules]]`).
    /// Holds the rule name, which is also the placeholder label (`[TICKET_1]`).
    /// Build it with `Category::custom`, which interns the name.
    Custom(&'static str),
}

/// Labels of the built-in categories: a custom rule may not reuse them.
pub const BUILTIN_LABELS: &[&str] = &[
    "EMAIL",
    "IP",
    "URL_CREDENTIALS",
    "API_KEY",
    "SECRET",
    "IBAN",
    "CODICE_FISCALE",
    "PARTITA_IVA",
];

impl Category {
    /// A custom category named `name`. Each distinct name is leaked once per
    /// process (a handful of bytes per config rule) so `Category` stays `Copy`;
    /// building the same name again reuses the first allocation.
    pub fn custom(name: &str) -> Self {
        static NAMES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
        let mut names = NAMES
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = names.get(name) {
            return Category::Custom(existing);
        }
        let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
        names.insert(leaked);
        Category::Custom(leaked)
    }

    /// Uppercase label used inside placeholders.
    pub fn label(self) -> &'static str {
        match self {
            Category::Custom(name) => name,
            Category::Email => "EMAIL",
            Category::IpAddress => "IP",
            Category::UrlCredentials => "URL_CREDENTIALS",
            Category::ApiKey => "API_KEY",
            Category::Secret => "SECRET",
            Category::Iban => "IBAN",
            Category::CodiceFiscale => "CODICE_FISCALE",
            Category::PartitaIva => "PARTITA_IVA",
        }
    }
}

/// A single detection: *where* (byte span) and *what* (category).
///
/// It deliberately does NOT store the matched text: the original value
/// lives in the input buffer and, later, only inside the `Vault`.
/// Fewer copies of a secret = fewer places to wipe from memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Byte offsets into the scanned `&str` (half-open: `start..end`).
    pub span: Range<usize>,
    pub category: Category,
}

impl Finding {
    pub fn new(span: Range<usize>, category: Category) -> Self {
        Self { span, category }
    }

    /// Borrow the matched slice from the original input.
    ///
    /// The returned `&str` lives as long as `input` (lifetime `'a`),
    /// not as long as `self`: the finding is just a pair of offsets.
    pub fn text<'a>(&self, input: &'a str) -> Result<&'a str> {
        input.get(self.span.clone()).ok_or(VeilError::InvalidSpan {
            start: self.span.start,
            end: self.span.end,
            len: input.len(),
        })
    }
}

/// A pluggable detector.
///
/// `Send + Sync` lets the desktop app run scans on a worker thread
/// without the UI freezing.
pub trait Detector: Send + Sync {
    /// Short, stable identifier (e.g. `"regex"`, `"entropy"`).
    fn name(&self) -> &'static str;

    /// Scan `input` and return every finding. Spans may overlap;
    /// resolving overlaps is the `Vault`'s job, not the detector's.
    fn detect(&self, input: &str) -> Vec<Finding>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Toy detector: flags every occurrence of a fixed needle.
    struct NeedleDetector {
        needle: &'static str,
        category: Category,
    }

    impl Detector for NeedleDetector {
        fn name(&self) -> &'static str {
            "needle"
        }

        fn detect(&self, input: &str) -> Vec<Finding> {
            input
                .match_indices(self.needle)
                .map(|(start, m)| Finding::new(start..start + m.len(), self.category))
                .collect()
        }
    }

    #[test]
    fn labels_are_uppercase_and_unique() {
        let all = [
            Category::Email,
            Category::IpAddress,
            Category::UrlCredentials,
            Category::ApiKey,
            Category::Secret,
            Category::Iban,
            Category::CodiceFiscale,
            Category::PartitaIva,
        ];
        let mut labels: Vec<_> = all.iter().map(|c| c.label()).collect();
        assert!(labels.iter().all(|l| *l == l.to_uppercase()));
        labels.sort();
        labels.dedup();
        assert_eq!(labels.len(), all.len());
        let mut builtin = BUILTIN_LABELS.to_vec();
        builtin.sort();
        assert_eq!(labels, builtin);
    }

    #[test]
    fn custom_categories_are_interned_and_labelled_by_name() {
        let a = Category::custom("TICKET");
        let b = Category::custom(&String::from("TICKET"));
        assert_eq!(a, b);
        let (Category::Custom(x), Category::Custom(y)) = (a, b) else {
            panic!("not custom");
        };
        assert!(std::ptr::eq(x, y)); // same leaked allocation
        assert_eq!(a.label(), "TICKET");
    }

    #[test]
    fn finding_text_borrows_from_input() {
        let input = String::from("contact: bob@example.com");
        let f = Finding::new(9..24, Category::Email);
        assert_eq!(f.text(&input).unwrap(), "bob@example.com");
    }

    #[test]
    fn finding_text_rejects_out_of_bounds_span() {
        let f = Finding::new(3..99, Category::Secret);
        assert!(matches!(
            f.text("short"),
            Err(VeilError::InvalidSpan {
                start: 3,
                end: 99,
                len: 5
            })
        ));
    }

    #[test]
    fn finding_text_rejects_span_inside_multibyte_char() {
        // 'é' is 2 bytes in UTF-8: splitting it would create invalid UTF-8.
        let f = Finding::new(0..1, Category::Secret);
        assert!(f.text("é").is_err());
    }

    #[test]
    fn detectors_work_as_trait_objects() {
        let detectors: Vec<Box<dyn Detector>> = vec![
            Box::new(NeedleDetector {
                needle: "key",
                category: Category::ApiKey,
            }),
            Box::new(NeedleDetector {
                needle: "@",
                category: Category::Email,
            }),
        ];
        let input = "key=abc a@b key";
        let findings: Vec<Finding> = detectors.iter().flat_map(|d| d.detect(input)).collect();

        assert_eq!(
            findings,
            vec![
                Finding::new(0..3, Category::ApiKey),
                Finding::new(12..15, Category::ApiKey),
                Finding::new(9..10, Category::Email),
            ]
        );
    }
}
