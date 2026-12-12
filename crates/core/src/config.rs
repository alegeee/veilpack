//! Optional user configuration (`.veil.toml`): an allowlist of values that
//! must stay in clear, custom detection rules, and which categories to hide.
//!
//! ```toml
//! [allowlist]
//! values   = ["127.0.0.1"]      # exact match
//! prefixes = ["10.0."]          # value starts with
//! domains  = ["example.com"]    # x@example.com, api.example.com, example.com
//!
//! [[custom_rules]]
//! name    = "TICKET"            # placeholder label: [TICKET_1]
//! pattern = 'JIRA-\d+'          # Rust `regex` syntax: linear time, no backtracking
//!
//! [categories]
//! only = ["secrets", "TICKET"]  # or: skip = ["IP"]
//! ```
//!
//! Parsing is strict (unknown keys are errors) so a typo can't silently
//! disable a rule. Loading the file is the caller's job: the core never
//! reads anything from disk on its own.

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::detector::{BUILTIN_LABELS, Category, Detector, Finding, custom_label_error};
use crate::error::{Result, VeilError};

/// Compiled-size cap for one custom pattern: a typo like `\w{1000}{1000}`
/// fails with a clear error instead of eating memory.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// The whole configuration file.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub allowlist: Allowlist,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub categories: CategoryFilter,
}

/// Which categories to hide: all of them by default, or `only` some, or all
/// but the ones to `skip`. Names are placeholder labels (`EMAIL`, or the name
/// of a custom rule) and the group `secrets`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryFilter {
    pub only: Option<Vec<String>>,
    pub skip: Option<Vec<String>>,
}

/// What the group `secrets` stands for.
const SECRETS: &[&str] = &["API_KEY", "SECRET", "URL_CREDENTIALS"];

/// Values never scrubbed, whatever detector flags them.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    /// Exact values.
    #[serde(default)]
    pub values: Vec<String>,
    /// Value prefixes (case-sensitive), e.g. `10.0.`.
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// Domains (case-insensitive): matches the domain itself, its
    /// subdomains and e-mail addresses at it.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// One `[[custom_rules]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    /// Placeholder label: `A-Z`, digits and `_`, starting with a letter.
    pub name: String,
    pub pattern: String,
}

impl Config {
    /// Parse and validate a TOML document. Patterns are compiled here too,
    /// so every mistake is reported at load time with the rule's name.
    pub fn from_toml(text: &str) -> Result<Self> {
        let config: Config =
            toml::from_str(text).map_err(|e| VeilError::Config(e.to_string().trim().to_owned()))?;
        config.allowlist.validate()?;
        CustomDetector::new(&config.custom_rules)?;
        config.categories.enabled(&config.custom_rules)?;
        Ok(config)
    }
}

impl CategoryFilter {
    /// Labels to look for, or `None` for all of them. Fail-closed: a typo in
    /// `skip` or `only` is an error, never a category silently on or off.
    pub(crate) fn enabled(&self, rules: &[CustomRule]) -> Result<Option<Vec<String>>> {
        let (names, only) = match (&self.only, &self.skip) {
            (None, None) => return Ok(None),
            (Some(names), None) => (names, true),
            (None, Some(names)) => (names, false),
            (Some(_), Some(_)) => {
                return Err(VeilError::Config(
                    "categories: use either `only` or `skip`, not both".to_owned(),
                ));
            }
        };
        let known = BUILTIN_LABELS
            .iter()
            .copied()
            .chain(rules.iter().map(|rule| rule.name.as_str()));
        let all: Vec<&str> = known.collect();
        let listed = expand(names);
        if listed.is_empty() {
            return Err(VeilError::Config("categories: empty list".to_owned()));
        }
        if let Some(unknown) = listed.iter().find(|name| !all.contains(name)) {
            return Err(VeilError::Config(format!(
                "categories: unknown category {unknown:?} (known: secrets, {})",
                all.join(", ")
            )));
        }
        let enabled: Vec<String> = all
            .into_iter()
            .filter(|label| listed.contains(label) == only)
            .map(str::to_owned)
            .collect();
        if enabled.is_empty() {
            return Err(VeilError::Config(
                "categories: every category is skipped".to_owned(),
            ));
        }
        Ok(Some(enabled))
    }

    /// `only looking for: API_KEY, SECRET` or `not looking for: IP`, for
    /// telling the user that something is left in clear on purpose.
    pub fn describe(&self) -> Option<String> {
        match (&self.only, &self.skip) {
            (Some(names), _) => Some(format!("only looking for: {}", expand(names).join(", "))),
            (_, Some(names)) => Some(format!("not looking for: {}", expand(names).join(", "))),
            _ => None,
        }
    }
}

/// Replaces the group `secrets` with its labels and drops repetitions.
fn expand(names: &[String]) -> Vec<&str> {
    let mut labels = Vec::new();
    for name in names {
        let group = if name == "secrets" { SECRETS } else { &[] };
        let single = group.is_empty().then_some(name.as_str());
        for label in group.iter().copied().chain(single) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
    }
    labels
}

impl Allowlist {
    pub(crate) fn validate(&self) -> Result<()> {
        let empty = |list: &[String], what: &str| -> Result<()> {
            if list.iter().any(|v| v.trim().is_empty()) {
                // An empty prefix would match every value: nothing scrubbed.
                return Err(VeilError::Config(format!("allowlist.{what}: empty entry")));
            }
            Ok(())
        };
        empty(&self.values, "values")?;
        empty(&self.prefixes, "prefixes")?;
        empty(&self.domains, "domains")?;
        for domain in &self.domains {
            if let Some(reason) = domain_error(domain) {
                return Err(VeilError::Config(format!(
                    "allowlist.domains: {domain:?}: {reason}"
                )));
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.prefixes.is_empty() && self.domains.is_empty()
    }

    pub fn len(&self) -> usize {
        self.values.len() + self.prefixes.len() + self.domains.len()
    }

    /// Whether `value` must be left in clear.
    pub fn allows(&self, value: &str) -> bool {
        self.values.iter().any(|v| v == value)
            || self.prefixes.iter().any(|p| value.starts_with(p.as_str()))
            || self.domains.iter().any(|d| matches_domain(value, d))
    }
}

/// Why `domain` is not a usable allowlist domain, if it isn't. Leading dots
/// are allowed (`.example.com`) and ignored, like in `matches_domain`.
fn domain_error(domain: &str) -> Option<&'static str> {
    let bare = domain.trim_start_matches('.');
    if bare.is_empty() {
        Some("empty domain")
    } else if bare.contains(|c: char| c.is_whitespace() || c == '@') {
        Some("must not contain spaces or '@'")
    } else if bare.split('.').any(str::is_empty) {
        Some("empty label (trailing or doubled dot)")
    } else {
        None
    }
}

/// `example.com` matches `example.com`, `api.example.com` and
/// `bob@example.com`, but not `badexample.com`. ASCII case-insensitive.
fn matches_domain(value: &str, domain: &str) -> bool {
    let domain = domain.trim_start_matches('.');
    if value.len() < domain.len() {
        return false;
    }
    let split = value.len() - domain.len();
    let Some(tail) = value.get(split..) else {
        return false; // split falls inside a multibyte char: can't be our ASCII domain
    };
    tail.eq_ignore_ascii_case(domain)
        && (split == 0 || matches!(value.as_bytes()[split - 1], b'.' | b'@'))
}

/// Detector for the `[[custom_rules]]` of a config.
pub struct CustomDetector {
    rules: Vec<(Category, Regex)>,
}

impl CustomDetector {
    pub fn new(rules: &[CustomRule]) -> Result<Self> {
        let mut seen: Vec<&str> = Vec::with_capacity(rules.len());
        let compiled = rules
            .iter()
            .map(|rule| {
                let name = rule.name.as_str();
                if let Some(reason) = custom_label_error(name) {
                    return Err(VeilError::Config(format!("custom rule {name:?}: {reason}")));
                }
                if seen.contains(&name) {
                    return Err(VeilError::Config(format!(
                        "custom rule {name}: duplicate name"
                    )));
                }
                seen.push(name);
                if rule.pattern.is_empty() {
                    return Err(VeilError::Config(format!(
                        "custom rule {name}: empty pattern"
                    )));
                }
                let regex = RegexBuilder::new(&rule.pattern)
                    .size_limit(PATTERN_SIZE_LIMIT)
                    .build()
                    .map_err(|e| VeilError::Config(format!("custom rule {name}: {e}")))?;
                Ok((Category::custom(name)?, regex))
            })
            .collect::<Result<_>>()?;
        Ok(Self { rules: compiled })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Detector for CustomDetector {
    fn name(&self) -> &'static str {
        "custom"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        self.rules
            .iter()
            .flat_map(|(category, regex)| {
                regex
                    .find_iter(input)
                    .filter(|m| !m.is_empty())
                    .map(|m| Finding::new(m.range(), *category))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> String {
        Config::from_toml(text).unwrap_err().to_string()
    }

    #[test]
    fn parses_both_sections() {
        let c = Config::from_toml(
            r#"
            [allowlist]
            values = ["127.0.0.1"]
            prefixes = ["10.0."]
            domains = ["example.com"]

            [[custom_rules]]
            name = "TICKET"
            pattern = 'JIRA-\d+'
            "#,
        )
        .unwrap();
        assert_eq!(c.allowlist.len(), 3);
        assert_eq!(c.custom_rules[0].name, "TICKET");
    }

    #[test]
    fn empty_file_is_a_valid_empty_config() {
        let c = Config::from_toml("").unwrap();
        assert!(c.allowlist.is_empty() && c.custom_rules.is_empty());
    }

    #[test]
    fn category_filter() {
        let enabled = |text: &str| {
            let c = Config::from_toml(text).unwrap();
            c.categories.enabled(&c.custom_rules).unwrap()
        };
        assert_eq!(enabled(""), None);
        assert_eq!(
            enabled("[categories]\nonly = [\"IBAN\", \"secrets\", \"SECRET\"]").unwrap(),
            ["URL_CREDENTIALS", "API_KEY", "SECRET", "IBAN"]
        );
        let rule = "[[custom_rules]]\nname = \"TICKET\"\npattern = 'JIRA'\n";
        assert_eq!(
            enabled(&format!("{rule}[categories]\nonly = [\"TICKET\"]")).unwrap(),
            ["TICKET"]
        );
        let skipped = enabled(&format!("{rule}[categories]\nskip = [\"secrets\"]")).unwrap();
        assert_eq!(skipped.len(), BUILTIN_LABELS.len() + 1 - SECRETS.len());
        assert!(skipped.contains(&"TICKET".to_owned()));
        assert!(!skipped.contains(&"API_KEY".to_owned()));

        assert!(err("[categories]\nonly = [\"EMIAL\"]").contains("unknown category \"EMIAL\""));
        assert!(err("[categories]\nskip = [\"TICKET\"]").contains("unknown category"));
        assert!(err("[categories]\nonly = []").contains("empty list"));
        assert!(err("[categories]\nonly = [\"IP\"]\nskip = [\"IBAN\"]").contains("not both"));
        assert!(err("[categories]\nonly_ = [\"IP\"]").contains("unknown field"));
        let all = format!("[categories]\nskip = {BUILTIN_LABELS:?}");
        assert!(err(&all).contains("every category is skipped"));
    }

    #[test]
    fn errors_are_readable() {
        assert!(err("[allowlist]\nvalus = []").contains("unknown field `valus`"));
        assert!(err("[allowlist]\nprefixes = [\"\"]").contains("allowlist.prefixes: empty entry"));
        let bad_regex = err("[[custom_rules]]\nname = \"T\"\npattern = 'a(b'");
        assert!(
            bad_regex.starts_with("invalid config: custom rule T: "),
            "{bad_regex}"
        );
        assert!(bad_regex.contains("unclosed group"), "{bad_regex}");
        assert!(
            err("[[custom_rules]]\nname = \"ticket\"\npattern = 'x'").contains("^[A-Z][A-Z0-9_]*$")
        );
        assert!(err("[[custom_rules]]\nname = \"EMAIL\"\npattern = 'x'").contains("built-in"));
        let dup = "[[custom_rules]]\nname = \"A\"\npattern = 'x'\n[[custom_rules]]\nname = \"A\"\npattern = 'y'";
        assert!(err(dup).contains("duplicate"));
        assert!(err("[[custom_rules]]\nname = \"A\"\npattern = ''").contains("empty pattern"));
    }

    #[test]
    fn malformed_domains_are_rejected() {
        for bad in [
            ".",
            "...",
            "a..b",
            "example.com.",
            "ex ample.com",
            " example.com",
            "a@example.com",
            "@",
        ] {
            let e = err(&format!("[allowlist]\ndomains = [{bad:?}]"));
            assert!(e.contains("allowlist.domains"), "{bad:?}: {e}");
        }
        assert!(Config::from_toml("[allowlist]\ndomains = [\".example.com\"]").is_ok());
    }

    #[test]
    fn valid_domain_never_allows_lookalikes() {
        let c = Config::from_toml("[allowlist]\ndomains = [\"example.com\"]").unwrap();
        let a = &c.allowlist;
        assert!(a.allows("example.com") && a.allows("bob@example.com"));
        for no in [
            "notexample.com",
            "bob@notexample.com",
            "example.com.",
            "example.com@",
            "bob@example.com.",
            "example.com.evil.io",
        ] {
            assert!(!a.allows(no), "{no}");
        }
    }

    #[test]
    fn huge_patterns_are_rejected_not_compiled() {
        let e = err("[[custom_rules]]\nname = \"A\"\npattern = '\\w{1000}{1000}'");
        assert!(e.contains("custom rule A"), "{e}");
    }

    #[test]
    fn allowlist_matching() {
        let a = Allowlist {
            values: vec!["127.0.0.1".into()],
            prefixes: vec!["10.0.".into()],
            domains: vec!["Example.com".into()],
        };
        for yes in [
            "127.0.0.1",
            "10.0.3.4",
            "example.com",
            "api.EXAMPLE.com",
            "bob@example.com",
        ] {
            assert!(a.allows(yes), "{yes}");
        }
        for no in [
            "127.0.0.2",
            "10.1.0.1",
            "badexample.com",
            "example.com.evil",
            "bob@x.io",
        ] {
            assert!(!a.allows(no), "{no}");
        }
        assert!(!a.allows("è")); // multibyte tail: no panic
    }

    #[test]
    fn custom_detector_finds_non_empty_matches() {
        let d = CustomDetector::new(&[CustomRule {
            name: "TICKET".into(),
            pattern: r"JIRA-\d+|x*".into(),
        }])
        .unwrap();
        assert_eq!(
            d.detect("see JIRA-42"),
            vec![Finding::new(4..11, Category::custom("TICKET").unwrap())]
        );
    }
}
