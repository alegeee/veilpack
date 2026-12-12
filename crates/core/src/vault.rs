//! The `Vault`: reversible scrubbing.
//!
//! `scrub` replaces sensitive spans with deterministic placeholders
//! (`[EMAIL_1]`, `[IBAN_2]`, ...) and remembers the mapping in RAM only.
//! `rehydrate` puts the original values back into (for example) an LLM reply.
//! Every original value is wiped from memory when the `Vault` is dropped.
//!
//! Literal placeholders: if the INPUT already contains text shaped like a
//! placeholder (`[EMAIL_1]`), rehydration could not tell it apart from ours.
//! So such a token either *reserves* its number (the counter skips it), or,
//! if that number was already handed out, is itself scrubbed to a fresh
//! placeholder. Either way every `[LABEL_N]` in the output maps back exactly.

use std::borrow::{Borrow, Cow};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Range;

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::Zeroizing;

use crate::detector::{Category, Finding};
use crate::error::Result;

/// An original sensitive value. Its heap buffer is zeroed on drop.
///
/// Newtype around `Zeroizing<String>` because `Zeroizing` implements neither
/// `Hash` nor `Borrow<str>`, and the orphan rule forbids implementing foreign
/// traits on a foreign type. Owning the wrapper lets us add both.
///
/// `PartialEq`/`Eq` are derived, so they compare the inner `String` exactly like
/// `str` does: this keeps the `Borrow<str>` contract (Hash + Eq consistent).
///
/// Deliberately NO `Debug` impl: `dbg!(secret)` or `{:?}` won't even compile,
/// which is stronger than printing a redacted value at runtime.
#[derive(PartialEq, Eq)]
pub(crate) struct Secret(Zeroizing<String>);

impl Secret {
    /// The only place a secret is copied: exactly `len` bytes, never grown.
    pub(crate) fn new(value: &str) -> Self {
        Secret(Zeroizing::new(value.to_owned()))
    }
}

impl Hash for Secret {
    // Must hash exactly like `str` so `Borrow<str>` lookups find the entry.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl Borrow<str> for Secret {
    // Lets us call `map.get(some_str)` without allocating a new `String`
    // (which would be one more copy of the secret on the heap).
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

/// Tie-breaker when two overlapping findings have the same length.
/// Higher wins. Checksum-validated categories are the most trustworthy;
/// the generic entropy detector is the least.
///
/// The match is exhaustive on purpose: adding a `Category` forces a decision here.
fn priority(category: Category) -> u8 {
    match category {
        // Explicit user rules win ties against every built-in heuristic.
        Category::Custom(_) => 6,
        Category::Iban
        | Category::CodiceFiscale
        | Category::PartitaIva
        | Category::Card
        | Category::EuVat
        | Category::TaxId
        | Category::NationalId => 5,
        Category::UrlCredentials => 4,
        Category::ApiKey => 3,
        Category::Email => 2,
        Category::IpAddress => 1,
        Category::Phone | Category::Username => 1,
        Category::Secret => 0,
    }
}

/// Merge transitively overlapping findings into one placeholder span.
/// The category comes from the longest finding, then priority, then earlier start.
/// Empty spans are dropped; touching spans stay separate. Runs in O(n log n).
pub fn resolve_overlaps(findings: &[Finding]) -> Vec<Finding> {
    let mut candidates: Vec<&Finding> = findings.iter().filter(|f| !f.span.is_empty()).collect();
    candidates.sort_by_key(|f| (f.span.start, f.span.end));
    let mut out = Vec::new();
    let mut i = 0;
    while i < candidates.len() {
        let first = candidates[i];
        let (start, mut end, mut winner) = (first.span.start, first.span.end, first);
        i += 1;
        while i < candidates.len() && candidates[i].span.start < end {
            let f = candidates[i];
            end = end.max(f.span.end);
            let better = f.span.len() > winner.span.len()
                || (f.span.len() == winner.span.len()
                    && (priority(f.category) > priority(winner.category)
                        || (priority(f.category) == priority(winner.category)
                            && f.span.start < winner.span.start)));
            if better {
                winner = f;
            }
            i += 1;
        }
        out.push(Finding::new(start..end, winner.category));
    }
    out
}

/// One replacement made by a scrub: where its placeholder sits in the OUTPUT.
///
/// `span` is a half-open byte range (UTF-8) into the text that was produced:
/// the returned `String` for `Scrubber::scrub_with_spans`, the whole stream
/// written for `scrub_stream_with_spans`. Never holds the original value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    pub span: Range<usize>,
    pub category: Category,
    pub placeholder: String,
    /// True when an assigned input placeholder was preserved verbatim.
    pub passthrough: bool,
}

/// `[LABEL_N]` -> `(LABEL, N)`: an upper-case label (`A-Z`, digits, `_`,
/// starting with a letter) and a number without leading zeros.
fn parse_placeholder(token: &str) -> Option<(&str, usize)> {
    let inner = token.strip_prefix('[')?.strip_suffix(']')?;
    let (label, number) = inner.rsplit_once('_')?;
    let label_ok = label.starts_with(|c: char| c.is_ascii_uppercase())
        && label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let number_ok = !number.is_empty()
        && !number.starts_with('0')
        && number.bytes().all(|b| b.is_ascii_digit());
    if !(label_ok && number_ok) {
        return None;
    }
    Some((label, number.parse().ok()?))
}

/// Byte ranges of every placeholder-shaped token (`[LABEL_N]`) in `text`.
/// Linear: each `[` starts at most one scan up to the next non-label byte.
pub(crate) fn placeholder_tokens(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while let Some(offset) = bytes[i..].iter().position(|&b| b == b'[') {
        let start = i + offset;
        let mut end = start + 1;
        while end < bytes.len()
            && (bytes[end].is_ascii_uppercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        if end < bytes.len()
            && bytes[end] == b']'
            && parse_placeholder(&text[start..=end]).is_some()
        {
            tokens.push(start..end + 1);
        }
        // Restart right after `[` or at the byte that stopped the scan (it may be a new `[`).
        i = end.max(start + 1);
    }
    tokens
}

/// See `Vault::checkpoint`.
pub(crate) struct Checkpoint {
    len: usize,
    counters: HashMap<&'static str, (Category, usize)>,
    reserved: HashSet<String>,
    counts: HashMap<Category, usize>,
}

/// In-memory, bidirectional map between original values and placeholders.
#[derive(Default)]
pub struct Vault {
    /// original value -> index into `placeholders`. Each secret is stored once.
    by_original: HashMap<Secret, usize>,
    /// Same, for JSON numbers. Kept apart from strings because they come back
    /// differently: `"[SECRET_1]"`, quotes included, becomes a bare `98765`.
    by_number: HashMap<Secret, usize>,
    /// index -> placeholder text, e.g. `"[EMAIL_1]"`. Not sensitive.
    placeholders: Vec<String>,
    /// Last number handed out (or skipped), per placeholder LABEL, with the
    /// category that owns it. Keyed by label, not by category, so one
    /// `[LABEL_N]` can never be handed out twice. (`Category::custom` already
    /// refuses built-in labels; this keeps the vault correct on its own.)
    counters: HashMap<&'static str, (Category, usize)>,
    /// Placeholder-shaped tokens found literally in the input before their
    /// number was handed out: never assigned to a real value. Not sensitive.
    reserved: HashSet<String>,
    /// Replacements made, per category (occurrences, not distinct values).
    counts: HashMap<Category, usize>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct original values stored.
    pub fn len(&self) -> usize {
        self.placeholders.len()
    }

    pub fn is_empty(&self) -> bool {
        self.placeholders.is_empty()
    }

    /// Placeholder already assigned to `original`, if any.
    pub fn placeholder_of(&self, original: &str) -> Option<&str> {
        self.by_original
            .get(original)
            .map(|&idx| self.placeholders[idx].as_str())
    }

    /// Savepoint: everything needed to undo the entries added after it.
    /// Holds only a length and the (non-secret) counters: no secret is copied.
    pub(crate) fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            len: self.placeholders.len(),
            counters: self.counters.clone(),
            reserved: self.reserved.clone(),
            counts: self.counts.clone(),
        }
    }

    /// Undo every entry added since `checkpoint`. Entries are append-only and
    /// indexed in insertion order, so "newer" simply means `idx >= len`.
    /// Removed `Secret`s are dropped, which zeroes them.
    pub(crate) fn rollback(&mut self, checkpoint: Checkpoint) {
        self.by_original.retain(|_, idx| *idx < checkpoint.len);
        self.by_number.retain(|_, idx| *idx < checkpoint.len);
        self.placeholders.truncate(checkpoint.len);
        self.counters = checkpoint.counters;
        self.reserved = checkpoint.reserved;
        self.counts = checkpoint.counts;
    }

    /// Forget every mapping now. Dropping each `Secret` zeroes its heap
    /// buffer immediately, without waiting for the `Vault` itself to drop.
    /// Numbering restarts from `_1`.
    pub fn clear(&mut self) {
        self.by_original.clear();
        self.by_number.clear();
        self.placeholders.clear();
        self.counters.clear();
        self.reserved.clear();
        self.counts.clear();
    }

    /// Replacements made so far, per category, most frequent first (ties by
    /// label). Reset by `clear`; undone with the entries of a rolled-back job.
    pub fn counts(&self) -> Vec<(Category, usize)> {
        let mut counts: Vec<(Category, usize)> =
            self.counts.iter().map(|(&c, &n)| (c, n)).collect();
        counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
        counts
    }

    /// Handle placeholder-shaped tokens that appear literally in `text`.
    ///
    /// A token whose number is still free is reserved, so no real value will
    /// ever get it. Assigned tokens become findings under the default policy;
    /// passthrough mode reports them separately and leaves them unchanged.
    pub(crate) fn literal_findings(&self, text: &str, passthrough: bool) -> Vec<Finding> {
        if !text.contains('[') {
            return Vec::new(); // fast path: almost every line
        }
        let mut findings = Vec::new();
        for span in placeholder_tokens(text) {
            let token = &text[span.clone()];
            match self.assigned_category(token) {
                Some(category) if !passthrough => findings.push(Finding::new(span, category)),
                Some(_) => {}
                None => {}
            }
        }
        findings
    }

    /// Assigned placeholder spans and their categories, in input order.
    pub(crate) fn assigned_tokens(&self, text: &str) -> Vec<(Range<usize>, Category)> {
        placeholder_tokens(text)
            .into_iter()
            .filter_map(|span| {
                let category = self.assigned_category(&text[span.clone()])?;
                Some((span, category))
            })
            .collect()
    }

    /// Placeholder-shaped tokens not assigned by this vault. These are
    /// committed as reservations only once the corresponding scrub succeeds.
    pub(crate) fn unassigned_tokens(&self, text: &str) -> Vec<String> {
        placeholder_tokens(text)
            .into_iter()
            .filter_map(|span| {
                let token = &text[span];
                self.assigned_category(token)
                    .is_none()
                    .then(|| token.to_owned())
            })
            .collect()
    }

    /// Reserve every placeholder-shaped token of `text` whose number is still
    /// free. Tokens already assigned are left as they are.
    pub(crate) fn reserve_tokens(&mut self, text: &str) {
        let tokens = self.unassigned_tokens(text);
        self.reserved.extend(tokens);
    }

    /// Whether `text` is one of the placeholders handed out so far.
    pub(crate) fn is_assigned(&self, text: &str) -> bool {
        self.assigned_category(text).is_some()
    }

    /// Category of `token` if the vault has handed it out as a placeholder.
    fn assigned_category(&self, token: &str) -> Option<Category> {
        let (label, number) = parse_placeholder(token)?;
        if self.reserved.contains(token) {
            return None;
        }
        self.counters
            .get(label)
            .filter(|(_, last)| number <= *last)
            .map(|&(category, _)| category)
    }

    /// Replace every finding in `input` with its placeholder.
    ///
    /// The same original value always gets the same placeholder, also across
    /// multiple calls (useful when a big file is scrubbed in chunks).
    /// If any span is invalid, returns an error and leaves the vault unchanged.
    pub fn scrub(&mut self, input: &str, findings: &[Finding]) -> Result<String> {
        self.scrub_with_spans(input, findings, None)
    }

    /// Like `scrub`; when `spans` is given, also appends one `Replacement` per
    /// placeholder written, with byte offsets into the returned `String`.
    pub fn scrub_with_spans(
        &mut self,
        input: &str,
        findings: &[Finding],
        spans: Option<&mut Vec<Replacement>>,
    ) -> Result<String> {
        self.scrub_with_spans_and_tokens(input, findings, spans, &[], &[])
    }

    /// Shared replacement path for passthrough tokens. Both ordinary spans
    /// and passthrough spans are validated before the vault is mutated.
    pub(crate) fn scrub_with_spans_and_tokens(
        &mut self,
        input: &str,
        findings: &[Finding],
        mut spans: Option<&mut Vec<Replacement>>,
        passthrough: &[(Range<usize>, Category)],
        reserved_tokens: &[String],
    ) -> Result<String> {
        let resolved = resolve_overlaps(findings);

        // Validate every span first, so a failure can't leave a half-filled vault.
        let originals: Vec<&str> = resolved
            .iter()
            .map(|f| f.text(input))
            .collect::<Result<_>>()?;

        let tokens: Vec<&str> = passthrough
            .iter()
            .map(|(span, _)| {
                input
                    .get(span.clone())
                    .ok_or(crate::error::VeilError::InvalidSpan {
                        start: span.start,
                        end: span.end,
                        len: input.len(),
                    })
            })
            .collect::<Result<_>>()?;

        enum Event<'a> {
            Finding(&'a Finding, &'a str),
            Passthrough(Category, &'a str),
        }
        let mut events: Vec<(Range<usize>, Event<'_>)> = resolved
            .iter()
            .zip(originals)
            .map(|(finding, original)| (finding.span.clone(), Event::Finding(finding, original)))
            .chain(
                passthrough
                    .iter()
                    .zip(tokens)
                    .map(|((span, category), token)| {
                        (span.clone(), Event::Passthrough(*category, token))
                    }),
            )
            .collect();
        events.sort_by_key(|(span, _)| span.start);

        if events.windows(2).any(|w| w[0].0.end > w[1].0.start) {
            return Err(crate::error::VeilError::Config(
                "passthrough token overlaps a replacement".into(),
            ));
        }

        // Reservations are committed only after all spans have been checked.
        self.reserved.extend(reserved_tokens.iter().cloned());

        let mut out = String::with_capacity(input.len());
        let mut cursor = 0;
        for (range, event) in events {
            // Slicing can't panic: `text()` proved both span ends are char
            // boundaries, and `cursor` is a previous (validated) span end.
            out.push_str(&input[cursor..range.start]);
            match event {
                Event::Finding(finding, original) => {
                    let idx = self.index_for(original, finding.category);
                    let placeholder = &self.placeholders[idx];
                    if let Some(spans) = spans.as_deref_mut() {
                        spans.push(Replacement {
                            span: out.len()..out.len() + placeholder.len(),
                            category: finding.category,
                            placeholder: placeholder.clone(),
                            passthrough: false,
                        });
                    }
                    out.push_str(placeholder);
                    *self.counts.entry(finding.category).or_insert(0) += 1;
                }
                Event::Passthrough(category, token) => {
                    if let Some(spans) = spans.as_deref_mut() {
                        spans.push(Replacement {
                            span: out.len()..out.len() + token.len(),
                            category,
                            placeholder: token.to_owned(),
                            passthrough: true,
                        });
                    }
                    out.push_str(token);
                }
            }
            cursor = range.end;
        }
        out.push_str(&input[cursor..]);
        Ok(out)
    }

    /// Replace every known placeholder in `text` with its original value,
    /// in a single linear pass (Aho-Corasick). Unknown placeholders,
    /// e.g. `[EMAIL_99]` invented by an LLM, are left untouched.
    pub fn rehydrate(&self, text: &str) -> Result<String> {
        Ok(self.rehydrator()?.rehydrate(text))
    }

    /// Build the placeholder matcher once, to rehydrate many lines/chunks.
    ///
    /// The `Rehydrator` borrows the vault (`'_`), so while it exists the vault
    /// cannot be mutated: a cached matcher can never go stale. The compiler
    /// enforces it:
    ///
    /// ```compile_fail
    /// use veil_core::{Category, Finding, Vault};
    /// let mut vault = Vault::new();
    /// let rehydrator = vault.rehydrator().unwrap();
    /// vault.scrub("a@x.io", &[Finding::new(0..6, Category::Email)]).unwrap(); // error[E0502]
    /// rehydrator.rehydrate("[EMAIL_1]");
    /// ```
    pub fn rehydrator(&self) -> Result<Rehydrator<'_>> {
        if self.is_empty() {
            return Ok(Rehydrator {
                matcher: None,
                originals: Vec::new(),
            });
        }
        let strings = self.by_original.iter().map(|(secret, &idx)| {
            let placeholder = Cow::Borrowed(self.placeholders[idx].as_str());
            (placeholder, secret.0.as_str())
        });
        // A number was written as `"[SECRET_1]"`: its quotes go away with it.
        // Without quotes (an AI answer in prose) the bare token matches.
        let numbers = self.by_number.iter().flat_map(|(secret, &idx)| {
            let token = self.placeholders[idx].as_str();
            let original = secret.0.as_str();
            [
                (Cow::Owned(format!("\"{token}\"")), original),
                (Cow::Borrowed(token), original),
            ]
        });
        let (patterns, originals): (Vec<Cow<'_, str>>, Vec<&str>) = strings.chain(numbers).unzip();
        // LeftmostLongest: at any position, prefer the longest placeholder.
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns.iter().map(|p| p.as_bytes()))?;
        Ok(Rehydrator {
            matcher: Some(matcher),
            originals,
        })
    }

    /// Index of the placeholder for `original`, creating it if new.
    /// Returns a `usize` (Copy) instead of `&str` so the caller's borrow of
    /// `self` ends here and doesn't fight later `&mut self` calls.
    fn index_for(&mut self, original: &str, category: Category) -> usize {
        if let Some(&idx) = self.by_original.get(original) {
            return idx;
        }
        let idx = self.new_placeholder(category);
        // `to_owned()` allocates exactly `len` bytes and the string never grows
        // afterwards, so no stale, un-zeroed copy is left behind by a realloc.
        self.by_original.insert(Secret::new(original), idx);
        idx
    }

    /// Placeholder for a JSON number, creating it if new; counts one
    /// replacement. The caller writes it between quotes.
    pub(crate) fn replace_number(&mut self, original: &str, category: Category) -> &str {
        let idx = match self.by_number.get(original) {
            Some(&idx) => idx,
            None => {
                let idx = self.new_placeholder(category);
                self.by_number.insert(Secret::new(original), idx);
                idx
            }
        };
        *self.counts.entry(category).or_insert(0) += 1;
        &self.placeholders[idx]
    }

    /// Hand out the next free placeholder of `category`.
    fn new_placeholder(&mut self, category: Category) -> usize {
        let (_, counter) = self
            .counters
            .entry(category.label())
            .or_insert((category, 0));
        // Skip numbers that appeared literally in the input (see module docs).
        let placeholder = loop {
            *counter += 1;
            let candidate = format!("[{}_{}]", category.label(), counter);
            if !self.reserved.contains(&candidate) {
                break candidate;
            }
        };
        let idx = self.placeholders.len();
        self.placeholders.push(placeholder);
        idx
    }
}

/// Reusable rehydration matcher, borrowed from a `Vault` (see `Vault::rehydrator`).
///
/// `originals` are `&'v str` slices pointing INTO the vault's zeroized
/// buffers: no copies of the secrets are made.
pub struct Rehydrator<'v> {
    matcher: Option<AhoCorasick>,
    originals: Vec<&'v str>,
}

impl Rehydrator<'_> {
    /// Single linear pass; unknown placeholders are left untouched.
    pub fn rehydrate(&self, text: &str) -> String {
        match &self.matcher {
            Some(matcher) => matcher.replace_all(text, &self.originals),
            None => text.to_owned(),
        }
    }
}

/// Hand-written so `{:?}` can never print a secret into logs.
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VeilError;

    /// Test helper: build findings by locating literal substrings.
    fn find(input: &str, needle: &str, category: Category) -> Finding {
        let start = input.find(needle).expect("needle must be in input");
        Finding::new(start..start + needle.len(), category)
    }

    // ---------- resolve_overlaps ----------

    #[test]
    fn longer_span_wins_over_contained_one() {
        let input = "https://bob:pw@bob@example.com";
        let url = Finding::new(0..input.len(), Category::UrlCredentials);
        let email = find(input, "bob@example.com", Category::Email);
        assert_eq!(resolve_overlaps(&[email, url.clone()]), vec![url]);
    }

    #[test]
    fn equal_length_uses_category_priority() {
        let secret = Finding::new(0..10, Category::Secret);
        let api = Finding::new(0..10, Category::ApiKey);
        assert_eq!(resolve_overlaps(&[secret, api.clone()]), vec![api]);
    }

    #[test]
    fn partial_overlap_merges_union_and_uses_longer_category() {
        let a = Finding::new(0..8, Category::Email);
        let b = Finding::new(5..20, Category::Secret);
        assert_eq!(
            resolve_overlaps(&[a, b]),
            vec![Finding::new(0..20, Category::Secret)]
        );
    }

    #[test]
    fn overlap_chains_merge_transitively() {
        let fs = [
            Finding::new(0..5, Category::Email),
            Finding::new(4..9, Category::IpAddress),
            Finding::new(8..12, Category::Secret),
        ];
        assert_eq!(
            resolve_overlaps(&fs),
            vec![Finding::new(0..12, Category::Email)]
        );
    }

    #[test]
    fn equal_length_partial_overlap_uses_priority_then_earlier_start() {
        let a = Finding::new(0..6, Category::Email);
        let b = Finding::new(4..10, Category::Secret);
        assert_eq!(
            resolve_overlaps(&[a, b]),
            vec![Finding::new(0..10, Category::Email)]
        );
    }

    #[test]
    fn touching_spans_stay_separate() {
        let a = Finding::new(0..5, Category::Email);
        let b = Finding::new(5..9, Category::IpAddress);
        assert_eq!(resolve_overlaps(&[b.clone(), a.clone()]), vec![a, b]);
    }

    #[test]
    fn nested_spans_keep_the_outer_one() {
        let outer = Finding::new(2..20, Category::Secret);
        let inner = Finding::new(5..9, Category::Iban);
        assert_eq!(resolve_overlaps(&[inner, outer.clone()]), vec![outer]);
    }

    #[test]
    fn many_findings_resolve_quickly() {
        // 100 000 findings, half of them overlapping their neighbour.
        let fs: Vec<Finding> = (0..100_000)
            .map(|i| {
                Finding::new(
                    i * 10..i * 10 + if i % 2 == 0 { 12 } else { 5 },
                    Category::Email,
                )
            })
            .collect();
        let start = std::time::Instant::now();
        let merged = resolve_overlaps(&fs);
        assert_eq!(merged.len(), 50_000);
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn randomized_merges_cover_exactly_the_input_union() {
        let mut seed = 7u64;
        for _ in 0..10_000 {
            let mut fs = Vec::new();
            for _ in 0..(seed as usize % 18) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let start = seed as usize % 200;
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let end = (start + seed as usize % 30).min(200);
                fs.push(Finding::new(start..end, Category::Email));
            }
            let merged = resolve_overlaps(&fs);
            for pair in merged.windows(2) {
                assert!(pair[0].span.end <= pair[1].span.start);
            }
            for byte in 0..200 {
                let before = fs.iter().any(|f| f.span.contains(&byte));
                let after = merged.iter().any(|f| f.span.contains(&byte));
                assert_eq!(before, after);
            }
        }
    }

    #[test]
    fn adjacent_spans_both_survive_and_come_out_sorted() {
        let a = Finding::new(10..15, Category::Email);
        let b = Finding::new(0..10, Category::IpAddress);
        assert_eq!(resolve_overlaps(&[a.clone(), b.clone()]), vec![b, a]);
    }

    #[test]
    fn empty_spans_are_ignored() {
        assert!(resolve_overlaps(&[Finding::new(3..3, Category::Email)]).is_empty());
    }

    // ---------- scrub ----------

    #[test]
    fn scrub_replaces_and_numbers_per_category() {
        let input = "a@x.io 1.2.3.4 b@y.io";
        let findings = [
            find(input, "a@x.io", Category::Email),
            find(input, "1.2.3.4", Category::IpAddress),
            find(input, "b@y.io", Category::Email),
        ];
        let mut vault = Vault::new();
        assert_eq!(
            vault.scrub(input, &findings).unwrap(),
            "[EMAIL_1] [IP_1] [EMAIL_2]"
        );
        assert_eq!(vault.len(), 3);
    }

    #[test]
    fn same_value_gets_same_placeholder_across_calls() {
        let mut vault = Vault::new();
        let first = "user a@x.io";
        let second = "again a@x.io and b@y.io";
        vault
            .scrub(first, &[find(first, "a@x.io", Category::Email)])
            .unwrap();
        let out = vault
            .scrub(
                second,
                &[
                    find(second, "a@x.io", Category::Email),
                    find(second, "b@y.io", Category::Email),
                ],
            )
            .unwrap();
        assert_eq!(out, "again [EMAIL_1] and [EMAIL_2]");
    }

    #[test]
    fn scrub_handles_multibyte_text_around_findings() {
        let input = "Città: è a@x.io 🚀";
        let mut vault = Vault::new();
        let out = vault
            .scrub(input, &[find(input, "a@x.io", Category::Email)])
            .unwrap();
        assert_eq!(out, "Città: è [EMAIL_1] 🚀");
    }

    #[test]
    fn invalid_span_errors_and_leaves_vault_untouched() {
        let input = "a@x.io";
        let good = find(input, "a@x.io", Category::Email);
        let bad = Finding::new(10..20, Category::Secret);
        let mut vault = Vault::new();
        let err = vault.scrub(input, &[good, bad]).unwrap_err();
        assert!(matches!(err, VeilError::InvalidSpan { .. }));
        assert!(vault.is_empty());
    }

    // ---------- rehydrate ----------

    #[test]
    fn round_trip_restores_original() {
        let input = "login bob@corp.com from 10.0.0.1, key sk_live_abc123";
        let findings = [
            find(input, "bob@corp.com", Category::Email),
            find(input, "10.0.0.1", Category::IpAddress),
            find(input, "sk_live_abc123", Category::ApiKey),
        ];
        let mut vault = Vault::new();
        let scrubbed = vault.scrub(input, &findings).unwrap();
        assert!(!scrubbed.contains("bob@corp.com"));
        assert_eq!(vault.rehydrate(&scrubbed).unwrap(), input);
    }

    #[test]
    fn rehydrate_llm_reply_with_reordered_and_repeated_placeholders() {
        let input = "a@x.io";
        let mut vault = Vault::new();
        vault
            .scrub(input, &[find(input, "a@x.io", Category::Email)])
            .unwrap();
        let reply = "Write to [EMAIL_1]. Again: [EMAIL_1]!";
        assert_eq!(
            vault.rehydrate(reply).unwrap(),
            "Write to a@x.io. Again: a@x.io!"
        );
    }

    #[test]
    fn rehydrate_leaves_unknown_placeholders_alone() {
        let input = "a@x.io";
        let mut vault = Vault::new();
        vault
            .scrub(input, &[find(input, "a@x.io", Category::Email)])
            .unwrap();
        assert_eq!(
            vault.rehydrate("[EMAIL_1] [EMAIL_10] [IP_1]").unwrap(),
            "a@x.io [EMAIL_10] [IP_1]"
        );
    }

    #[test]
    fn rehydrate_distinguishes_email_1_from_email_10() {
        let mut vault = Vault::new();
        let input: String = (0..10).map(|i| format!("u{i}@x.io ")).collect();
        let findings: Vec<Finding> = (0..10)
            .map(|i| find(&input, &format!("u{i}@x.io"), Category::Email))
            .collect();
        let scrubbed = vault.scrub(&input, &findings).unwrap();
        assert!(scrubbed.contains("[EMAIL_10]"));
        assert_eq!(
            vault.rehydrate("[EMAIL_10] [EMAIL_1]").unwrap(),
            "u9@x.io u0@x.io"
        );
    }

    #[test]
    fn rehydrator_is_reusable_across_lines() {
        let input = "a@x.io 10.0.0.9";
        let mut vault = Vault::new();
        vault
            .scrub(
                input,
                &[
                    find(input, "a@x.io", Category::Email),
                    find(input, "10.0.0.9", Category::IpAddress),
                ],
            )
            .unwrap();
        let r = vault.rehydrator().unwrap();
        let lines = ["[EMAIL_1]\n", "nothing\n", "[IP_1] [EMAIL_1]"];
        let out: String = lines.iter().map(|l| r.rehydrate(l)).collect();
        assert_eq!(out, "a@x.io\nnothing\n10.0.0.9 a@x.io");
    }

    #[test]
    fn clear_forgets_everything_and_restarts_numbering() {
        let input = "a@x.io";
        let mut vault = Vault::new();
        vault
            .scrub(input, &[find(input, "a@x.io", Category::Email)])
            .unwrap();
        vault.clear();
        assert!(vault.is_empty());
        assert_eq!(vault.rehydrate("[EMAIL_1]").unwrap(), "[EMAIL_1]");
        let other = "b@y.io";
        let out = vault
            .scrub(other, &[find(other, "b@y.io", Category::Email)])
            .unwrap();
        assert_eq!(out, "[EMAIL_1]");
    }

    #[test]
    fn rollback_removes_only_newer_entries_and_restores_numbering() {
        let mut vault = Vault::new();
        let a = "a@x.io";
        vault.scrub(a, &[find(a, a, Category::Email)]).unwrap();
        let cp = vault.checkpoint();
        let b = "b@y.io 1.2.3.4";
        vault
            .scrub(
                b,
                &[
                    find(b, "b@y.io", Category::Email),
                    find(b, "1.2.3.4", Category::IpAddress),
                ],
            )
            .unwrap();
        vault.rollback(cp);
        assert_eq!(vault.len(), 1);
        assert_eq!(vault.placeholder_of("a@x.io"), Some("[EMAIL_1]"));
        assert_eq!(vault.placeholder_of("b@y.io"), None);
        // Numbering continues as if the rolled-back scrub never happened.
        assert_eq!(
            vault
                .scrub(b, &[find(b, "b@y.io", Category::Email)])
                .unwrap(),
            "[EMAIL_2] 1.2.3.4"
        );
    }

    #[test]
    fn empty_vault_rehydrate_is_identity() {
        assert_eq!(Vault::new().rehydrate("[EMAIL_1]").unwrap(), "[EMAIL_1]");
    }

    // ---------- hygiene ----------

    #[test]
    fn debug_output_never_contains_secrets() {
        let input = "sk_live_TOPSECRET";
        let mut vault = Vault::new();
        vault
            .scrub(input, &[Finding::new(0..input.len(), Category::ApiKey)])
            .unwrap();
        let dbg = format!("{vault:?}");
        assert!(!dbg.contains("TOPSECRET"));
        assert!(dbg.contains("entries: 1"));
    }
}
