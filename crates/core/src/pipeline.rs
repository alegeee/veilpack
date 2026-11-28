//! `Scrubber`: the single entry point that format modules talk to.
//! It owns the detectors and the `Vault`, so callers don't have to carry
//! slices of detectors around.

use crate::detector::{Detector, Finding};
use crate::detectors::{EntropyDetector, EuGdprDetector, RegexDetector};
use crate::error::Result;
use crate::vault::Vault;

pub struct Scrubber {
    detectors: Vec<Box<dyn Detector>>,
    vault: Vault,
}

impl Scrubber {
    pub fn new(detectors: Vec<Box<dyn Detector>>) -> Self {
        Self {
            detectors,
            vault: Vault::new(),
        }
    }

    /// All v1.0 detectors: regex, entropy and the EU/GDPR preset.
    pub fn with_default_detectors() -> Result<Self> {
        Ok(Self::new(vec![
            Box::new(RegexDetector::new()?),
            Box::new(EuGdprDetector::new()?),
            Box::new(EntropyDetector::new()),
        ]))
    }

    /// Raw findings from every detector (overlaps included).
    /// Useful for previews; `scrub` resolves overlaps itself.
    pub fn detect(&self, text: &str) -> Vec<Finding> {
        self.detectors.iter().flat_map(|d| d.detect(text)).collect()
    }

    /// Detect and replace in one step. Placeholders stay consistent
    /// across calls because the same `Vault` is reused.
    pub fn scrub(&mut self, text: &str) -> Result<String> {
        let findings = self.detect(text);
        self.vault.scrub(text, &findings)
    }

    /// Replace exactly the given findings (e.g. after the user un-flagged
    /// some false positives in the app, or with extra format-aware findings).
    pub fn scrub_findings(&mut self, text: &str, findings: &[Finding]) -> Result<String> {
        self.vault.scrub(text, findings)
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

    #[test]
    fn default_pipeline_runs_all_detectors_and_round_trips() {
        let mut s = Scrubber::with_default_detectors().unwrap();
        let input = "mail a@corp.io, CF RSSMRA85T10A562S, ip 10.0.0.7";
        let out = s.scrub(input).unwrap();
        assert_eq!(out, "mail [EMAIL_1], CF [CODICE_FISCALE_1], ip [IP_1]");
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
    }
}
