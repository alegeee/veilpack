//! Finds local home-directory paths and redacts only the account name.

use std::ops::Range;

use aho_corasick::AhoCorasick;

use super::rules::{RuleSet, RuleSpec};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

/// What may come right before a path. Anything else is a longer path or a URL
/// (`https://example.com/home/products`). `-I` / `-L`: compiler flags.
macro_rules! path_start {
    () => {
        r#"(?:^|[\s"'`=(:;,>\[]|file:///?|-[IL])"#
    };
}

const RULES: &[RuleSpec] = &[
    RuleSpec {
        category: Category::Username,
        pattern: concat!(
            path_start!(),
            r#"/(?:Users|home)/([^/\\\s"'`<>:;,()\[\]]+)"#
        ),
        capture_group: Some(1),
        validate: Some(valid_username),
    },
    // Windows, `\` possibly escaped. Spaces belong to the name only when the
    // path goes on (`C:\Users\Mario Rossi\AppData`).
    RuleSpec {
        category: Category::Username,
        pattern: concat!(
            path_start!(),
            r#"(?i:[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))"#,
            r#"([^\\/\r\n\t"'`<>|:*?;,()\[\]]+[\\/]|[^\\/\s"'`<>|:*?;,()\[\]]+)"#,
        ),
        capture_group: Some(1),
        validate: Some(valid_username),
    },
];

/// Accounts that identify nobody: shared folders, defaults, CI and cloud images.
const GENERIC: &[&str] = &[
    "shared",
    "public",
    "default",
    "default user",
    "all users",
    "user",
    "users",
    "username",
    "root",
    "admin",
    "administrator",
    "runner",
    "runneradmin",
    "runner~1",
    "ubuntu",
    "debian",
    "vagrant",
    "ec2-user",
    "node",
    "app",
    "git",
    "jenkins",
    "circleci",
    "linuxbrew",
];

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Recognizes user home paths while leaving path separators and directories readable.
pub struct PathDetector {
    /// Pre-filter: most lines have no home path.
    keywords: AhoCorasick,
    rules: RuleSet,
}

impl PathDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            keywords: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(["users", "/home/"])?,
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for PathDetector {
    fn name(&self) -> &'static str {
        "paths"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        if !self.keywords.is_match(input) {
            return Vec::new();
        }
        self.rules.detect(input)
    }
}

/// Trims what belongs to the path or the sentence, then drops generic
/// accounts, variables and web routes.
fn valid_username(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let name = input
        .get(span.clone())?
        .trim_end_matches(['\\', '/'])
        .trim_end_matches('.');
    if name.is_empty()
        || name.starts_with(['$', '%', '{', '~', '*', ' '])
        || GENERIC.iter().any(|g| name.eq_ignore_ascii_case(g))
    {
        return None;
    }
    // `"GET /home/products HTTP/1.1"` is a route. Only what precedes the path
    // on the spot counts, not an earlier request on the same line.
    let is_route = input
        .get(..span.start)?
        .strip_suffix("/home/")
        .is_some_and(|before| {
            let before = before.trim_end_matches(' ');
            HTTP_METHODS.iter().any(|m| {
                before
                    .strip_suffix(m)
                    .is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric()))
            })
        });
    (!is_route).then(|| span.start..span.start + name.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `C:/Users/x` matches both rules; the pipeline merges the two findings.
    fn spans(input: &str) -> Vec<&str> {
        let mut found = PathDetector::new().unwrap().detect(input);
        found.dedup_by(|a, b| a.span == b.span);
        found.iter().map(|f| &input[f.span.clone()]).collect()
    }

    #[test]
    fn only_the_user_name_is_found() {
        for (input, name) in [
            ("/Users/mrossi/Library/a", "mrossi"),
            ("cd /home/mario.rossi", "mario.rossi"),
            ("Saved in /home/mrossi.", "mrossi"),
            ("File \"/home/mrossi/app.py\", line 2", "mrossi"),
            ("at run (/Users/mrossi/app.js:10:5)", "mrossi"),
            ("at file:///Users/mrossi/app.mjs:1", "mrossi"),
            ("cc -I/home/mrossi/include", "mrossi"),
            ("PATH=/usr/bin:/home/mrossi/bin", "mrossi"),
            ("see `/Users/mrossi/x`", "mrossi"),
            (r"C:\Users\mrossi\AppData", "mrossi"),
            (r"c:\users\mrossi", "mrossi"),
            (r"in C:\Users\mrossi and more", "mrossi"),
            (r"C:\Users\Mario Rossi\AppData\x", "Mario Rossi"),
            (r#""C:\\Users\\mrossi\\x""#, "mrossi"),
            ("file:///C:/Users/mrossi/x", "mrossi"),
            ("C:\\Users\\mrossi\nnext line/x", "mrossi"),
            (r"GET /home/shop C:\Users\mrossi\x", "mrossi"),
        ] {
            assert_eq!(spans(input), [name], "{input}");
        }
    }

    #[test]
    fn routes_urls_and_variables_are_not_user_names() {
        for input in [
            "GET /home/products",
            "10.0.0.1 - - \"GET /home/products HTTP/1.1\" 200",
            "https://example.com/home/products",
            "/api/home/products",
            "/users/123",
            "/home/",
            "/home/*/x",
            "/home/..",
            "/home/$USER/x",
            "/home/{user}/x",
            "/home/~mario/x",
            r"C:\Users\%USERNAME%\x",
            r"C:\Users\All Users\x",
            r"C:\Users\Default User\x",
        ] {
            assert!(spans(input).is_empty(), "{input}: {:?}", spans(input));
        }
        for name in GENERIC.iter().filter(|n| !n.contains(' ')) {
            for path in [
                format!("/home/{name}/x"),
                format!("/Users/{}", name.to_uppercase()),
                format!(r"C:\Users\{name}\x"),
            ] {
                assert!(spans(&path).is_empty(), "{path}");
            }
        }
    }

    #[test]
    fn same_user_same_placeholder_across_systems() {
        let input = "/home/mrossi/a C:\\Users\\mrossi\\b";
        let findings = PathDetector::new().unwrap().detect(input);
        let mut vault = crate::vault::Vault::new();
        let output = vault.scrub(input, &findings).unwrap();
        assert_eq!(output, "/home/[USERNAME_1]/a C:\\Users\\[USERNAME_1]\\b");
        assert_eq!(vault.rehydrate(&output).unwrap(), input);
    }

    #[test]
    fn default_pipeline_round_trips_under_both_placeholder_policies() {
        use crate::pipeline::{PlaceholderPolicy, Scrubber};
        let input = "literal [USERNAME_1] /home/mrossi/file";
        for policy in [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough] {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            scrubber.set_placeholder_policy(policy);
            scrubber.reserve_placeholders(input);
            let output = scrubber.scrub(input).unwrap();
            assert_eq!(scrubber.vault().rehydrate(&output).unwrap(), input);
        }
    }
}
