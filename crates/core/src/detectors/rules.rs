//! Shared engine for pattern-based detectors (`RegexDetector`, `EuGdprDetector`).
//!
//! Two-stage design for speed on large inputs:
//! 1. a `RegexSet` scans the input once and reports *which* rules matched;
//! 2. only those rules run `find_iter`/`captures_iter` to extract spans.
//!
//! Regexes only *fish for candidates*; precise checks (IP parsing, checksums)
//! are done in plain Rust by each rule's `Validator`.

use std::ops::Range;

use regex::{Regex, RegexSet};

use crate::detector::{Category, Finding};
use crate::error::Result;

/// Post-filter for a candidate span. Returns the (possibly refined) span to
/// keep, or `None` to drop the candidate.
///
/// A plain function pointer (not a closure): `Copy + Send + Sync`, no heap.
/// It returns a span instead of a `bool` so a validator can also *trim* a
/// candidate (e.g. a stray `:` in `addr:fe80::1`, or extra text after an IBAN).
pub(crate) type Validator = fn(input: &str, span: Range<usize>) -> Option<Range<usize>>;

/// Static description of a rule, usually stored in a `const` slice.
pub(crate) struct RuleSpec {
    pub category: Category,
    pub pattern: &'static str,
    /// `None` = whole match; `Some(n)` = only capture group `n`.
    pub capture_group: Option<usize>,
    pub validate: Option<Validator>,
}

struct Rule {
    category: Category,
    regex: Regex,
    capture_group: Option<usize>,
    validate: Option<Validator>,
}

/// A compiled list of rules. Compile once, reuse for every input.
pub(crate) struct RuleSet {
    /// Pre-filter: one pass over the input tells which rules can match.
    set: RegexSet,
    /// Same order as `set`: index `i` in the set == `rules[i]`.
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Compiles all patterns. Fallible instead of panicking: no `expect()` in core.
    pub fn new(specs: &[RuleSpec]) -> Result<Self> {
        let set = RegexSet::new(specs.iter().map(|spec| spec.pattern))?;
        let rules = specs
            .iter()
            .map(|spec| {
                Ok(Rule {
                    category: spec.category,
                    regex: Regex::new(spec.pattern)?,
                    capture_group: spec.capture_group,
                    validate: spec.validate,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { set, rules })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn detect(&self, input: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        // Stage 1: most log lines contain nothing -> return after a single pass.
        for idx in self.set.matches(input).iter() {
            let rule = &self.rules[idx];
            // Stage 2: extract spans only for rules that fired.
            let spans: Vec<Range<usize>> = match rule.capture_group {
                None => rule.regex.find_iter(input).map(|m| m.range()).collect(),
                Some(group) => rule
                    .regex
                    .captures_iter(input)
                    .filter_map(|caps| caps.get(group).map(|m| m.range()))
                    .collect(),
            };
            for span in spans {
                let kept = match rule.validate {
                    Some(validate) => validate(input, span),
                    None => Some(span),
                };
                if let Some(span) = kept {
                    findings.push(Finding::new(span, rule.category));
                }
            }
        }
        findings
    }
}

pub(crate) fn char_before(input: &str, pos: usize) -> Option<char> {
    input.get(..pos)?.chars().next_back()
}

pub(crate) fn char_after(input: &str, pos: usize) -> Option<char> {
    input.get(pos..)?.chars().next()
}
