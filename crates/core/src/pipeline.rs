//! `Scrubber`: the single entry point that format modules talk to.
//! It owns the detectors and the `Vault`, so callers don't have to carry
//! slices of detectors around.
//!
//! It also supports the app's preview workflow:
//! - an *ignore list by value*: one un-tick hides a false positive everywhere;
//! - `preview` / `commit` jobs that run the SAME pipeline (any format) and
//!   report every distinct value found. `preview` then rolls the vault back,
//!   so preview and final output are numbered identically by construction.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::config::{Allowlist, Config, CustomDetector};
use crate::detector::{Category, Detector, Finding};
use crate::detectors::{
    ContextDetector, EntropyDetector, EuGdprDetector, NationalIdDetector, PathDetector,
    PemDetector, PiiDetector, RegexDetector,
};
use crate::error::{Result, VeilError};
use crate::vault::{Replacement, Secret, Vault, resolve_overlaps};

/// How assigned placeholder-shaped tokens are handled during scrubbing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PlaceholderPolicy {
    /// Preserve v0.2 behavior: escape literal occurrences through the vault.
    #[default]
    Escape,
    /// Preserve assigned placeholders verbatim and report them as passthrough spans.
    Passthrough,
}

fn default_detectors() -> Result<Vec<Box<dyn Detector>>> {
    Ok(vec![
        Box::new(RegexDetector::new()?),
        Box::new(ContextDetector::new()?),
        Box::new(PemDetector::new()),
        Box::new(EuGdprDetector::new()?),
        Box::new(NationalIdDetector::new()?),
        Box::new(PathDetector::new()?),
        Box::new(PiiDetector::new()?),
        Box::new(EntropyDetector::new()),
    ])
}

/// One distinct sensitive value seen during a job.
pub struct ValueReport {
    /// The original value, shown to the user so they can decide. Zeroized on drop.
    pub original: Zeroizing<String>,
    pub category: Category,
    /// `None` if the value is on the ignore list (left in clear).
    pub placeholder: Option<String>,
    /// How many times it occurred.
    pub count: usize,
}

/// Hand-written: `{:?}` must never print the original value.
impl fmt::Debug for ValueReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueReport")
            .field("category", &self.category)
            .field("placeholder", &self.placeholder)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// Collects `ValueReport`s in order of first appearance.
#[derive(Default)]
struct Recorder {
    index: HashMap<Secret, usize>,
    /// JSON numbers have placeholders of their own (see `Vault`), so they
    /// are reported apart from a string with the same text.
    numbers: HashMap<Secret, usize>,
    values: Vec<ValueReport>,
}

impl Recorder {
    fn record(&mut self, original: &str, category: Category, placeholder: Option<&str>) {
        Self::add(
            &mut self.index,
            &mut self.values,
            original,
            category,
            placeholder,
        );
    }

    fn record_number(&mut self, original: &str, category: Category, placeholder: Option<&str>) {
        Self::add(
            &mut self.numbers,
            &mut self.values,
            original,
            category,
            placeholder,
        );
    }

    fn add(
        index: &mut HashMap<Secret, usize>,
        values: &mut Vec<ValueReport>,
        original: &str,
        category: Category,
        placeholder: Option<&str>,
    ) {
        if let Some(&i) = index.get(original) {
            values[i].count += 1;
            return;
        }
        index.insert(Secret::new(original), values.len());
        values.push(ValueReport {
            original: Zeroizing::new(original.to_owned()),
            category,
            placeholder: placeholder.map(str::to_owned),
            count: 1,
        });
    }
}

pub struct Scrubber {
    detectors: Vec<Box<dyn Detector>>,
    vault: Vault,
    /// Values the user chose to leave in clear. Set only during a job.
    ignored: HashSet<Secret>,
    /// Active only inside `preview` / `commit`.
    recorder: Option<Recorder>,
    /// Cooperative cancellation: formats poll it once per unit (line, JSON
    /// string, CSV record) through `check_cancelled`.
    cancel: Option<Arc<AtomicBool>>,
    /// Values from the config file that always stay in clear.
    allowlist: Allowlist,
    /// Labels to look for (`None`: all), from the config's `[categories]`.
    enabled: Option<Vec<String>>,
    /// Span recording, on only inside `scrub_with_spans` /
    /// `scrub_stream_with_spans`. `pending`: spans of the last scrubbed unit,
    /// relative to that unit's output; `emitted`: spans already placed in the
    /// output stream by a format.
    pending: Option<Vec<Replacement>>,
    emitted: Option<Vec<Replacement>>,
    placeholder_policy: PlaceholderPolicy,
}

impl Scrubber {
    pub fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        Self {
            detectors,
            vault: Vault::new(),
            ignored: HashSet::new(),
            recorder: None,
            cancel: None,
            allowlist: Allowlist::default(),
            enabled: None,
            pending: None,
            emitted: None,
            placeholder_policy: PlaceholderPolicy::Escape,
        }
    }

    /// Default detectors plus the config's custom rules, allowlist and choice
    /// of categories.
    pub fn from_config(config: &Config) -> Result<Self> {
        let mut scrubber = Self::with_default_detectors()?;
        scrubber.set_config(config)?;
        Ok(scrubber)
    }

    /// Replace the detector set, allowlist and categories atomically while retaining the
    /// vault, job state, cancellation flag, span recorder and placeholder policy.
    pub fn set_config(&mut self, config: &Config) -> Result<()> {
        config.allowlist.validate()?;
        let mut detectors = default_detectors()?;
        let custom = CustomDetector::new(&config.custom_rules)?;
        if !custom.is_empty() {
            detectors.push(Box::new(custom));
        }
        let allowlist = config.allowlist.clone();
        let enabled = config.categories.enabled(&config.custom_rules)?;

        self.detectors = detectors;
        self.allowlist = allowlist;
        self.enabled = enabled;
        Ok(())
    }

    /// Select whether already-assigned placeholders pass through unchanged.
    pub fn set_placeholder_policy(&mut self, policy: PlaceholderPolicy) {
        self.placeholder_policy = policy;
    }

    pub fn placeholder_policy(&self) -> PlaceholderPolicy {
        self.placeholder_policy
    }

    /// Keep the numbers of the placeholder-shaped tokens in `text` from being
    /// given to a real value. Tokens already assigned are not affected.
    ///
    /// Formats reserve tokens only as they reach them (per line, JSON string,
    /// CSV cell or window of a long line). Under `Passthrough` that is too
    /// late for a token that comes after a new value: the value may get the
    /// same placeholder, and rehydrating would then replace both. A caller
    /// that holds the whole input should call this first, inside the
    /// `preview` / `commit` job so that it is rolled back with it.
    pub fn reserve_placeholders(&mut self, text: &str) {
        self.vault.reserve_tokens(text);
    }

    /// Replacements made so far, per category, most frequent first
    /// (for summaries such as `veil --summary`).
    pub fn counts(&self) -> Vec<(Category, usize)> {
        self.vault.counts()
    }

    /// Share a flag that stops any running job when set to `true`: the job
    /// returns `VeilError::Cancelled`, so `preview`/`commit` roll the vault
    /// back as for any other error.
    pub fn set_cancel_flag(&mut self, flag: Arc<AtomicBool>) {
        self.cancel = Some(flag);
    }

    /// Called by the formats once per unit of work. `Relaxed` is enough: we
    /// only need to see the store eventually, not order other memory with it.
    pub fn check_cancelled(&self) -> Result<()> {
        match &self.cancel {
            Some(flag) if flag.load(Ordering::Relaxed) => Err(VeilError::Cancelled),
            _ => Ok(()),
        }
    }

    /// All v1.0 detectors: regex, entropy and the EU/GDPR preset.
    pub fn with_default_detectors() -> Result<Self> {
        Ok(Self::new(default_detectors()?))
    }

    /// Detect and replace in one step. Placeholders stay consistent
    /// across calls because the same `Vault` is reused.
    pub fn scrub(&mut self, text: &str) -> Result<String> {
        let detected = self.detect(text);
        self.scrub_with_findings(text, &detected)
    }

    /// `scrub` with detector findings computed by the caller, e.g. over a
    /// wider window than `text` (long plain-text lines). Literal placeholder
    /// findings are still computed here, against the vault as it is now.
    pub(crate) fn scrub_with_findings(
        &mut self,
        text: &str,
        detected: &[Finding],
    ) -> Result<String> {
        self.atomic(|s| {
            let mut findings = s.literal_findings(text);
            findings.extend_from_slice(detected);
            s.scrub_findings(text, &findings)
        })
    }

    /// Roll back every vault change made by `job` if it returns an error.
    pub(crate) fn atomic<T>(&mut self, job: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let checkpoint = self.vault.checkpoint();
        let result = job(self);
        if result.is_err() {
            self.vault.rollback(checkpoint);
        }
        result
    }

    /// Whether a detector with this name is active. `Scrubber::new` callers
    /// choose their own set, and formats must not add to it.
    pub(crate) fn has_detector(&self, name: &str) -> bool {
        self.detectors.iter().any(|d| d.name() == name)
    }

    /// Whether findings of this category are to be hidden. Every source of
    /// findings asks here, BEFORE overlaps are merged: a category that is off
    /// must not lend its label or its span to a neighbour. Literal
    /// placeholders don't ask: they are what makes the round trip exact.
    pub(crate) fn wants(&self, category: Category) -> bool {
        self.enabled
            .as_ref()
            .is_none_or(|labels| labels.iter().any(|label| label == category.label()))
    }

    /// Raw findings from every detector (overlaps included), in the
    /// categories the config asks for.
    pub fn detect(&self, text: &str) -> Vec<Finding> {
        let mut findings: Vec<Finding> =
            self.detectors.iter().flat_map(|d| d.detect(text)).collect();
        findings.retain(|f| self.wants(f.category));
        findings
    }

    /// Like `scrub`, also returning where each placeholder sits in the output
    /// (byte offsets into the returned `String`).
    pub fn scrub_with_spans(&mut self, text: &str) -> Result<(String, Vec<Replacement>)> {
        self.pending = Some(Vec::new());
        let result = self.scrub(text);
        let spans = self.pending.take().unwrap_or_default();
        result.map(|out| (out, spans))
    }

    /// Findings for placeholder-shaped tokens already in the input. Under
    /// `Escape`, assigned tokens become fresh vault entries; in passthrough
    /// mode they are omitted here and preserved by `scrub_findings`. Unknown
    /// tokens are reserved after the unit validates. Formats call this for
    /// every unit, whatever its role.
    pub(crate) fn literal_findings(&mut self, text: &str) -> Vec<Finding> {
        self.vault.literal_findings(
            text,
            self.placeholder_policy == PlaceholderPolicy::Passthrough,
        )
    }

    /// Run `run` with span recording on; returns the spans the formats emitted.
    pub(crate) fn recording_spans(
        &mut self,
        run: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<Vec<Replacement>> {
        self.pending = Some(Vec::new());
        self.emitted = Some(Vec::new());
        let result = run(self);
        self.pending = None;
        let spans = self.emitted.take().unwrap_or_default();
        result.map(|()| spans)
    }

    /// Spans of the last scrubbed unit (empty when not recording).
    pub(crate) fn take_pending(&mut self) -> Vec<Replacement> {
        self.pending
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Replace the pending spans (a format re-based them onto its own output).
    pub(crate) fn put_pending(&mut self, spans: Vec<Replacement>) {
        if let Some(pending) = self.pending.as_mut() {
            *pending = spans;
        }
    }

    /// Whether span recording is on: formats skip the offset bookkeeping otherwise.
    pub(crate) fn is_recording(&self) -> bool {
        self.pending.is_some()
    }

    /// Place a unit's spans in the output stream, `base` bytes from its start.
    pub(crate) fn emit(&mut self, spans: Vec<Replacement>, base: usize) {
        if let Some(emitted) = self.emitted.as_mut() {
            emitted.extend(spans.into_iter().map(|mut r| {
                r.span = r.span.start + base..r.span.end + base;
                r
            }));
        }
    }

    /// Replace the given findings, except values on the ignore list.
    /// Every format goes through here: the single choke point where the
    /// ignore list and the job report are applied.
    pub fn scrub_findings(&mut self, text: &str, findings: &[Finding]) -> Result<String> {
        let passthrough = if self.placeholder_policy == PlaceholderPolicy::Passthrough {
            self.vault.assigned_tokens(text)
        } else {
            Vec::new()
        };
        let reserved_tokens = self.vault.unassigned_tokens(text);
        // A placeholder is passed through only when no finding extends beyond
        // it. Crossing findings take ownership of the whole token; findings
        // fully inside a token are always suppressed.
        let crossed: Vec<bool> = passthrough
            .iter()
            .map(|(token, _)| {
                findings.iter().any(|finding| {
                    token.start < finding.span.end
                        && finding.span.start < token.end
                        && !(finding.span.start >= token.start && finding.span.end <= token.end)
                })
            })
            .collect();
        let active_passthrough: Vec<_> = passthrough
            .iter()
            .zip(&crossed)
            .filter(|(_, crossed)| !**crossed)
            .map(|(token, _)| token.clone())
            .collect();
        let filtered: Vec<Finding> = findings
            .iter()
            .filter(|finding| {
                !passthrough.iter().any(|(span, _)| {
                    finding.span.start >= span.start && finding.span.end <= span.end
                })
            })
            .cloned()
            .collect();
        let resolved = resolve_overlaps(&filtered);
        let mut kept = Vec::with_capacity(resolved.len());
        let mut seen = Vec::with_capacity(resolved.len());
        for finding in resolved {
            let original = finding.text(text)?;
            // A literal copy of one of our placeholders is never left in clear:
            // the output would become ambiguous (see `vault`).
            let ignored = !self.vault.is_assigned(original)
                && (self.ignored.contains(original) || self.allowlist.allows(original));
            seen.push((original, finding.category, ignored));
            if !ignored {
                kept.push(finding);
            }
        }
        let out = self.vault.scrub_with_spans_and_tokens(
            text,
            &kept,
            self.pending.as_mut(),
            &active_passthrough,
            &reserved_tokens,
        )?;
        // Disjoint field borrows: `recorder` mutably, `vault` immutably.
        if let Some(recorder) = self.recorder.as_mut() {
            for (original, category, ignored) in seen {
                let placeholder = if ignored {
                    None
                } else {
                    self.vault.placeholder_of(original)
                };
                recorder.record(original, category, placeholder);
            }
        }
        Ok(out)
    }

    /// Replace one JSON number, unless it is on the ignore list or allowlist
    /// (then `None`). The counterpart of `scrub_findings` for values that are
    /// not text; the caller writes the placeholder between quotes.
    pub(crate) fn scrub_number(&mut self, number: &str, category: Category) -> Option<String> {
        let ignored = self.ignored.contains(number) || self.allowlist.allows(number);
        let placeholder =
            (!ignored).then(|| self.vault.replace_number(number, category).to_owned());
        if let Some(recorder) = self.recorder.as_mut() {
            recorder.record_number(number, category, placeholder.as_deref());
        }
        placeholder
    }

    /// Run `job` (any formatter) and report the values found, then undo every
    /// vault entry it added. The real vault is the same before and after.
    ///
    /// `ignored`: values to leave in clear, for THIS job only.
    pub fn preview<T>(
        &mut self,
        ignored: &[impl AsRef<str>],
        job: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<(T, Vec<ValueReport>)> {
        self.run_job(ignored, job, true)
    }

    /// Like `preview`, but keeps the new vault entries. Atomic: if `job`
    /// fails midway, the entries it added are rolled back.
    pub fn commit<T>(
        &mut self,
        ignored: &[impl AsRef<str>],
        job: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<(T, Vec<ValueReport>)> {
        self.run_job(ignored, job, false)
    }

    /// Job-scoped state (ignore list, recorder) is set up here and torn down
    /// unconditionally: `job`'s result is captured, never propagated with `?`
    /// before cleanup, so nothing leaks from one job into the next.
    fn run_job<T>(
        &mut self,
        ignored: &[impl AsRef<str>],
        job: impl FnOnce(&mut Self) -> Result<T>,
        rollback: bool,
    ) -> Result<(T, Vec<ValueReport>)> {
        let checkpoint = self.vault.checkpoint();
        self.ignored = ignored.iter().map(|v| Secret::new(v.as_ref())).collect();
        self.recorder = Some(Recorder::default());

        let result = job(self);

        let report = self.recorder.take().map(|r| r.values).unwrap_or_default();
        self.ignored.clear(); // dropping each `Secret` zeroes it
        if rollback || result.is_err() {
            self.vault.rollback(checkpoint);
        }
        result.map(|value| (value, report))
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Wipe the placeholder map now (Ctrl+C in the CLI, "Clear Vault" in the app).
    pub fn clear_vault(&mut self) {
        self.vault.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VeilError;
    use crate::formats::{Format, scrub_stream};
    use std::io::Cursor;

    const NONE: &[&str] = &[];

    fn scrubber() -> Scrubber {
        Scrubber::with_default_detectors().unwrap()
    }

    /// The app's job: scrub `text` with a formatter into a `String`.
    fn job(format: Format, text: &str) -> impl FnOnce(&mut Scrubber) -> Result<String> + '_ {
        move |s| {
            let mut out = Vec::new();
            scrub_stream(s, format, Cursor::new(text), &mut out)?;
            Ok(String::from_utf8(out).expect("UTF-8"))
        }
    }

    #[test]
    fn default_pipeline_runs_all_detectors_and_round_trips() {
        let mut s = scrubber();
        let input = "mail a@corp.io, CF RSSMRA85T10A562S, ip 10.0.0.7";
        let out = s.scrub(input).unwrap();
        assert_eq!(out, "mail [EMAIL_1], CF [CODICE_FISCALE_1], ip [IP_1]");
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
    }

    #[test]
    fn preview_matches_commit_even_with_a_non_empty_vault() {
        let mut s = scrubber();
        s.commit(NONE, job(Format::Plain, "first alice@x.io"))
            .unwrap();

        let (preview, _) = s
            .preview(NONE, job(Format::Plain, "only bob@x.io"))
            .unwrap();
        assert_eq!(preview, "only [EMAIL_2]"); // not [EMAIL_1]: alice already took it
        assert_eq!(s.vault().len(), 1); // preview left no trace

        let (committed, _) = s.commit(NONE, job(Format::Plain, "only bob@x.io")).unwrap();
        assert_eq!(committed, preview);
        assert_eq!(s.vault().len(), 2);
    }

    #[test]
    fn preview_is_format_aware() {
        let mut s = scrubber();
        let value = "x1!".repeat(3); // made up; a literal would alarm secret scanners
        let doc = format!(r#"{{"db_password": "{value}", "n": 1.10}}"#);
        let (preview, report) = s.preview(NONE, job(Format::Json, &doc)).unwrap();
        assert_eq!(preview, r#"{"db_password": "[SECRET_1]", "n": 1.10}"#);
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].category, Category::Secret);
    }

    #[test]
    fn report_lists_distinct_values_with_counts_in_order() {
        let mut s = scrubber();
        let (_, report) = s
            .preview(
                NONE,
                job(Format::Plain, "b@y.io a@x.io\nb@y.io 10.0.0.1\nb@y.io\n"),
            )
            .unwrap();
        let summary: Vec<(&str, Option<&str>, usize)> = report
            .iter()
            .map(|v| (v.original.as_str(), v.placeholder.as_deref(), v.count))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("b@y.io", Some("[EMAIL_1]"), 3),
                ("a@x.io", Some("[EMAIL_2]"), 1),
                ("10.0.0.1", Some("[IP_1]"), 1),
            ]
        );
    }

    #[test]
    fn one_ignore_by_value_covers_every_occurrence_and_every_format() {
        let mut s = scrubber();
        // A dense ID the entropy detector flags (known false positive), 3 times.
        let fp = "Order2026_Item48_Ref9_Batch7_Ok1";
        let csv = format!("id,mail\n{fp},a@x.io\n{fp},b@y.io\n{fp},a@x.io\n");
        let (out, report) = s.preview(&[fp], job(Format::Csv, &csv)).unwrap();
        assert_eq!(
            out,
            format!("id,mail\n{fp},[EMAIL_1]\n{fp},[EMAIL_2]\n{fp},[EMAIL_1]\n")
        );
        let ignored = report.iter().find(|v| v.original.as_str() == fp).unwrap();
        assert_eq!((ignored.placeholder.as_deref(), ignored.count), (None, 3));
    }

    #[test]
    fn ignore_list_does_not_leak_into_the_next_job_even_after_an_error() {
        let mut s = scrubber();
        let _ = s.preview(&["a@x.io"], |_| Err::<(), _>(VeilError::BinaryInput));
        let (out, _) = s.preview(NONE, job(Format::Plain, "a@x.io")).unwrap();
        assert_eq!(out, "[EMAIL_1]");
    }

    #[test]
    fn preview_failing_midway_leaves_no_residue() {
        let mut s = scrubber();
        s.commit(NONE, job(Format::Plain, "keep@x.io")).unwrap();
        // Rows 1-2 are scrubbed (vault grows), row 3 has a NUL -> BinaryInput.
        let csv = "mail\na@x.io\nb@y.io\nbad\0cell\n";
        let err = s.preview(NONE, job(Format::Csv, csv)).unwrap_err();
        assert!(matches!(err, VeilError::BinaryInput));
        assert_eq!(s.vault().len(), 1);
        assert_eq!(s.vault().placeholder_of("a@x.io"), None);
        // Counters were restored too: the next new value gets _2, not _4.
        let (out, _) = s.commit(NONE, job(Format::Plain, "c@z.io")).unwrap();
        assert_eq!(out, "[EMAIL_2]");
    }

    #[test]
    fn failed_commit_rolls_back() {
        let mut s = scrubber();
        let err = s
            .commit(NONE, |s| {
                s.scrub("a@x.io")?;
                Err::<(), _>(VeilError::BinaryInput)
            })
            .unwrap_err();
        assert!(matches!(err, VeilError::BinaryInput));
        assert!(s.vault().is_empty());
    }

    #[test]
    fn report_debug_hides_the_original() {
        let mut s = scrubber();
        let (_, report) = s
            .preview(NONE, job(Format::Plain, "TOPSECRET@x.io"))
            .unwrap();
        assert!(!format!("{report:?}").contains("TOPSECRET"));
    }

    #[test]
    fn a_set_cancel_flag_stops_every_format_and_rolls_back() {
        let mut s = scrubber();
        let flag = Arc::new(AtomicBool::new(false));
        s.set_cancel_flag(Arc::clone(&flag));
        s.commit(NONE, job(Format::Plain, "a@x.io")).unwrap();

        flag.store(true, Ordering::Relaxed);
        let inputs = [
            (Format::Plain, "b@x.io\n"),
            (Format::Json, r#"{"e": "b@x.io"}"#),
            (Format::Ndjson, r#"{"e": "b@x.io"}"#),
            (Format::Csv, "e\nb@x.io\n"),
        ];
        for (format, input) in inputs {
            let err = s.commit(NONE, job(format, input)).unwrap_err();
            assert!(matches!(err, VeilError::Cancelled), "{format:?}");
        }
        assert_eq!(s.vault().len(), 1); // nothing from the cancelled jobs

        flag.store(false, Ordering::Relaxed);
        let (out, _) = s.commit(NONE, job(Format::Plain, "b@x.io")).unwrap();
        assert_eq!(out, "[EMAIL_2]");
    }

    fn dictionary_scrubber(advanced: &str) -> Scrubber {
        let term =
            crate::literal::patterns(&[("Mario Rossi", crate::literal::LiteralOptions::default())])
                .unwrap();
        let toml = format!(
            "[[custom_rules]]\nname = \"CLIENT\"\npattern = '{term}'\n\
             [[custom_rules]]\nname = \"ADV\"\npattern = '{advanced}'\n"
        );
        Scrubber::from_config(&Config::from_toml(&toml).unwrap()).unwrap()
    }

    #[test]
    fn a_rule_starting_inside_a_term_leaves_no_part_of_it_in_clear() {
        let mut s = dictionary_scrubber(r"Rossi\s+\p{L}+");
        let input = "cliente Mario Rossi Bianchi, ok";
        let out = s.scrub(input).unwrap();
        for word in ["Mario", "Rossi", "Bianchi"] {
            assert!(!out.contains(word), "{word} in {out:?}");
        }
        assert_eq!(out, "cliente [ADV_1], ok");
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
    }

    #[test]
    fn merged_finding_crossing_a_passthrough_token_round_trips() {
        let mut s = dictionary_scrubber(r"1\]\s+Bianchi");
        let first = s.scrub("Mario Rossi").unwrap();
        assert_eq!(first, "[CLIENT_1]");
        s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
        let input = "answer: [CLIENT_1] Bianchi and [CLIENT_1]";
        let out = s.scrub(input).unwrap();
        assert!(!out.contains("Bianchi"), "{out:?}");
        assert!(out.ends_with(" and [CLIENT_1]"), "{out:?}");
        assert_eq!(
            s.vault().rehydrate(&out).unwrap(),
            "answer: [CLIENT_1] Bianchi and Mario Rossi"
        );
    }

    /// A real value first, then a literal token nobody assigned yet.
    fn late_token_inputs() -> Vec<(Format, String)> {
        let long = "word ".repeat(300_000); // over one window of a plain line
        vec![
            (Format::Plain, "a@x.io\nold [EMAIL_1]\n".into()),
            (Format::Plain, format!("a@x.io {long}[EMAIL_1]\n")),
            (
                Format::Json,
                r#"{"new": "a@x.io", "old": "[EMAIL_1]"}"#.into(),
            ),
            (
                Format::Ndjson,
                "{\"m\": \"a@x.io\"}\n{\"m\": \"[EMAIL_1]\"}\n".into(),
            ),
            (Format::Csv, "new,old\na@x.io,[EMAIL_1]\n".into()),
        ]
    }

    #[test]
    fn reserved_placeholders_round_trip_under_passthrough() {
        for (format, input) in late_token_inputs() {
            let mut s = Scrubber::with_default_detectors().unwrap();
            s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
            let job = |s: &mut Scrubber| {
                s.reserve_placeholders(&input);
                let mut out = Vec::new();
                scrub_stream(s, format, Cursor::new(input.as_bytes()), &mut out)?;
                Ok(String::from_utf8(out).expect("output is UTF-8"))
            };
            let (preview, _) = s.preview(NONE, job).unwrap();
            assert!(s.vault().is_empty(), "{format:?}: preview left entries");
            let (out, _) = s.commit(NONE, job).unwrap();
            assert!(preview == out, "{format:?}: preview and commit differ");
            assert!(out.contains("[EMAIL_2]") && !out.contains("a@x.io"));
            assert!(
                s.vault().rehydrate(&out).unwrap() == input,
                "{format:?}: round trip"
            );
        }
    }

    #[test]
    fn a_rolled_back_job_undoes_its_reservations() {
        let mut s = Scrubber::with_default_detectors().unwrap();
        s.preview(NONE, |s| {
            s.reserve_placeholders("[EMAIL_1]");
            Ok(())
        })
        .unwrap();
        assert_eq!(s.scrub("a@x.io").unwrap(), "[EMAIL_1]");
    }

    #[test]
    fn reserving_does_not_touch_assigned_placeholders() {
        let mut s = Scrubber::with_default_detectors().unwrap();
        s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
        assert_eq!(s.scrub("a@x.io").unwrap(), "[EMAIL_1]");
        s.reserve_placeholders("[EMAIL_1] [EMAIL_2]");
        let out = s.scrub("[EMAIL_1] b@y.io").unwrap();
        assert_eq!(out, "[EMAIL_1] [EMAIL_3]");
        assert_eq!(s.vault().rehydrate(&out).unwrap(), "a@x.io b@y.io");
    }
}
