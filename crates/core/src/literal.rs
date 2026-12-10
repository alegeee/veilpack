//! Unicode-aware compilation of user supplied literal terms into regexes.
//!
//! This performs NFC/NFD matching, whitespace folding and apostrophe matching.
//! It does not normalize compatibility forms (such as fullwidth letters or
//! ligatures), reorder multiple combining marks, remove zero-width characters,
//! or equate hyphen variants.

use std::sync::OnceLock;

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::error::{Result, VeilError};

/// Options for [`pattern`].
#[non_exhaustive]
#[derive(Default, Clone, Copy)]
pub struct LiteralOptions {
    /// Match letters without regard to case.
    pub case_insensitive: bool,
}

/// Compile one literal term as a self-contained regex group.
pub fn pattern(term: &str, options: LiteralOptions) -> Result<String> {
    let trimmed = term.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(VeilError::InvalidLiteral);
    }

    let normalized: String = trimmed.nfc().collect();
    let chars: Vec<char> = normalized.chars().collect();
    let mut body = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            body.push_str(r"\s+");
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        if matches!(c, '\'' | '’') {
            body.push_str("['’]");
            i += 1;
            continue;
        }

        let nfc = c.to_string();
        let nfd: String = nfc.nfd().collect();
        if nfc != nfd {
            body.push_str("(?:");
            body.push_str(&regex::escape(&nfc));
            body.push('|');
            body.push_str(&regex::escape(&nfd));
            body.push(')');
        } else {
            body.push_str(&regex::escape(&nfc));
        }
        i += 1;
    }

    static WORD: OnceLock<Regex> = OnceLock::new();
    let word = WORD.get_or_init(|| Regex::new(r"\w").expect("static regex compiles"));
    if chars.first().is_some_and(|c| word.is_match(&c.to_string())) {
        body.insert_str(0, r"\b");
    }
    if chars.last().is_some_and(|c| word.is_match(&c.to_string())) {
        body.push_str(r"\b");
    }

    if options.case_insensitive {
        Ok(format!("(?i:{body})"))
    } else {
        Ok(format!("(?:{body})"))
    }
}

/// Compile literal terms into one order-preserving alternation. Adjacent terms
/// with the same options and boundary behavior are compacted, keeping large
/// lists within the regex engine's size limit without changing precedence.
pub fn patterns(terms: &[(&str, LiteralOptions)]) -> Result<String> {
    if terms.is_empty() {
        return Err(VeilError::InvalidLiteral);
    }
    let joined = terms
        .iter()
        .map(|(term, options)| pattern(term, *options))
        .collect::<Result<Vec<_>>>()?
        .join("|");
    Ok(compact_literal_patterns(&joined).unwrap_or(joined))
}

/// Compact only patterns produced by `pattern`; never called on user regexes.
fn compact_literal_patterns(pattern: &str) -> Option<String> {
    let branches = split_top_level_alternatives(pattern)?;
    if branches.len() < 2 {
        return None;
    }
    let parsed: Vec<_> = branches
        .iter()
        .map(|branch| unwrap_literal_group(branch))
        .collect();
    let mut output = Vec::new();
    let mut run: Vec<LiteralGroup<'_>> = Vec::new();
    for part in parsed {
        let part = part?;
        if let Some(first) = run.first()
            && (
                first.case_insensitive,
                first.left_boundary,
                first.right_boundary,
            ) != (
                part.case_insensitive,
                part.left_boundary,
                part.right_boundary,
            )
        {
            output.push(compact_literal_run(&run));
            run.clear();
        }
        run.push(part);
    }
    if !run.is_empty() {
        output.push(compact_literal_run(&run));
    }
    Some(format!("(?:{})", output.join("|")))
}

fn compact_literal_run(run: &[LiteralGroup<'_>]) -> String {
    let first = run[0];
    let bodies: Vec<&str> = run.iter().map(|part| part.body).collect();
    let prefix_len = common_safe_prefix_len(&bodies);
    let shared_prefix = &bodies[0][..prefix_len];
    let alternatives = bodies
        .iter()
        .map(|body| &body[prefix_len..])
        .collect::<Vec<_>>()
        .join("|");
    let prefix = if first.case_insensitive {
        "(?i:"
    } else {
        "(?:"
    };
    let left = if first.left_boundary { r"\b" } else { "" };
    let right = if first.right_boundary { r"\b" } else { "" };
    format!("{prefix}{left}{shared_prefix}(?:{alternatives}){right})")
}

fn common_safe_prefix_len(bodies: &[&str]) -> usize {
    let Some(first) = bodies.first() else {
        return 0;
    };
    let mut common = first.len();
    for body in &bodies[1..] {
        common = common.min(
            first
                .bytes()
                .zip(body.bytes())
                .take_while(|(a, b)| a == b)
                .count(),
        );
    }
    while common > 0 {
        if first.is_char_boundary(common) && is_balanced_regex_prefix(&first[..common]) {
            return common;
        }
        common -= 1;
        while common > 0 && !first.is_char_boundary(common) {
            common -= 1;
        }
    }
    0
}

fn is_balanced_regex_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'[' if !in_class => {
                in_class = true;
                i += 1;
            }
            b']' if in_class => {
                in_class = false;
                i += 1;
            }
            b'(' if !in_class => {
                depth += 1;
                i += 1;
            }
            b')' if !in_class => {
                let Some(next) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next;
                i += 1;
            }
            b'|' if !in_class && depth == 0 => return false,
            _ => i += 1,
        }
    }
    depth == 0 && !in_class && i == bytes.len()
}

#[derive(Clone, Copy)]
struct LiteralGroup<'a> {
    case_insensitive: bool,
    left_boundary: bool,
    right_boundary: bool,
    body: &'a str,
}

fn unwrap_literal_group(branch: &str) -> Option<LiteralGroup<'_>> {
    let (case_insensitive, inner) = if let Some(inner) = branch
        .strip_prefix("(?i:")
        .and_then(|s| s.strip_suffix(')'))
    {
        (true, inner)
    } else {
        let inner = branch
            .strip_prefix("(?:")
            .and_then(|s| s.strip_suffix(')'))?;
        (false, inner)
    };
    let (left_boundary, inner) = inner
        .strip_prefix(r"\b")
        .map_or((false, inner), |s| (true, s));
    let (right_boundary, body) = inner
        .strip_suffix(r"\b")
        .map_or((false, inner), |s| (true, s));
    Some(LiteralGroup {
        case_insensitive,
        left_boundary,
        right_boundary,
        body,
    })
}

fn split_top_level_alternatives(pattern: &str) -> Option<Vec<&str>> {
    let bytes = pattern.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut in_class = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'[' if !in_class => {
                in_class = true;
                i += 1;
            }
            b']' if in_class => {
                in_class = false;
                i += 1;
            }
            b'(' if !in_class => {
                depth += 1;
                i += 1;
            }
            b')' if !in_class => {
                depth = depth.checked_sub(1)?;
                i += 1;
            }
            b'|' if !in_class && depth == 0 => {
                parts.push(pattern.get(start..i)?);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if depth != 0 || in_class {
        return None;
    }
    parts.push(pattern.get(start..)?);
    Some(parts)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::config::{CustomDetector, CustomRule};
    use crate::detector::Detector;

    fn matches(term: &str, candidate: &str, case_insensitive: bool) -> bool {
        let source = pattern(term, LiteralOptions { case_insensitive }).unwrap();
        Regex::new(&source).unwrap().is_match(candidate)
    }

    #[test]
    fn canonical_unicode_whitespace_apostrophe_and_case_are_folded() {
        assert!(matches("Società", "Società", false));
        assert!(matches("Società", "Società", false));
        assert!(matches("Studio Bianchi", "Studio\u{00a0}Bianchi", false));
        assert!(matches("Studio Bianchi", "Studio\u{202f}Bianchi", false));
        assert!(matches("Studio Bianchi", "Studio  Bianchi", false));
        assert!(matches("Studio Bianchi", "Studio\tBianchi", false));
        assert!(matches("Dell'Orto", "Dell’Orto", false));
        assert!(matches("Società", "SOCIETÀ", true));
    }

    #[test]
    fn regex_metacharacters_are_literal_and_word_boundaries_follow_regex_word() {
        let source = pattern("S.r.l.", LiteralOptions::default()).unwrap();
        let re = Regex::new(&source).unwrap();
        assert!(re.is_match("Studio S.r.l. Bianchi"));
        assert!(!re.is_match("SXrXlX"));

        let half = Regex::new(&pattern("½", LiteralOptions::default()).unwrap()).unwrap();
        assert!(half.is_match("x½x"));
    }

    #[test]
    fn literal_pattern_list_preserves_order_boundaries_and_mixed_case_flags() {
        let source = patterns(&[
            (
                "Mario Rossi S.r.l.",
                LiteralOptions {
                    case_insensitive: true,
                },
            ),
            ("MARIO", LiteralOptions::default()),
            (
                "Rossi",
                LiteralOptions {
                    case_insensitive: false,
                },
            ),
            ("½", LiteralOptions::default()),
        ])
        .unwrap();
        let regex = Regex::new(&source).unwrap();
        assert!(regex.is_match("mario rossi s.r.l."));
        assert!(regex.is_match("MARIO"));
        assert!(regex.is_match("Rossi"));
        assert!(!regex.is_match("ROSSI"));
        assert!(regex.is_match("x½x"));
    }

    #[test]
    fn rejects_empty_or_control_terms() {
        assert!(pattern(" \t ", LiteralOptions::default()).is_err());
        assert!(pattern("a\u{0001}b", LiteralOptions::default()).is_err());
    }

    #[test]
    fn eight_hundred_terms_compile_and_scan_400kb_close_to_plain_escaping() {
        let terms: Vec<String> = (0..800)
            .map(|i| format!("Studio Bianchi S.r.l. {i:04}."))
            .collect();
        let custom = CustomDetector::new(&[CustomRule {
            name: "CLIENT".into(),
            pattern: patterns(
                &terms
                    .iter()
                    .map(|term| (term.as_str(), LiteralOptions::default()))
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        }])
        .unwrap();
        let candidate = "x Studio Bianchi S.r.l. 0799. x";
        let finding = custom.detect(candidate);
        assert_eq!(finding.len(), 1);
        assert_eq!(
            &candidate[finding[0].span.clone()],
            "Studio Bianchi S.r.l. 0799."
        );
        assert!(custom.detect("xStudio Bianchi S.r.l. 0799.").is_empty());
        let escaped = Regex::new(
            &terms
                .iter()
                .map(|term| regex::escape(term))
                .collect::<Vec<_>>()
                .join("|"),
        )
        .unwrap();
        let mut fixture = "The archive has no listed customer in this line. ".repeat(9_000);
        fixture.truncate(400_000);

        let start = Instant::now();
        for _ in 0..5 {
            let _ = custom.detect(&fixture);
        }
        let unicode_aware = start.elapsed();
        let start = Instant::now();
        for _ in 0..5 {
            let _ = escaped.find_iter(&fixture).count();
        }
        let plain_escaped = start.elapsed();
        // Keep enough tolerance for noisy CI hosts while catching a clear slowdown.
        assert!(
            unicode_aware <= plain_escaped * 2 + Duration::from_millis(5),
            "unicode-aware={unicode_aware:?}, plain-escaped={plain_escaped:?}"
        );
    }
}
