//! Private key blocks (`-----BEGIN ... PRIVATE KEY-----`), hidden in full.
//!
//! The entropy detector alone catches the long base64 lines but leaves the
//! short last one in clear. Here every body line is a finding of its own: no
//! buffering, and the line structure (so the line numbers of `--check`) stays.

use std::ops::Range;

use crate::detector::{Category, Detector, Finding};

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END";
const DASHES: &str = "-----";

/// More than an RSA-16384 key needs. Stops a stray BEGIN marker from hiding
/// an unbounded run of lines.
const MAX_LINES: usize = 400;

/// Headers some formats put before the base64 body.
const ARMOR_HEADERS: &[&str] = &["Proc-Type:", "DEK-Info:", "Version:", "Comment:"];

/// Where we are with respect to a key block, across lines.
#[derive(Debug, Default)]
pub(crate) struct KeyBlock {
    /// Body lines still accepted; 0 = outside a block.
    remaining: usize,
}

impl KeyBlock {
    /// Findings for the next line (terminator included or not), relative to it.
    pub fn scan_line(&mut self, line: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut at = 0;
        if self.remaining > 0 {
            if let Some(end) = line.find(END) {
                self.remaining = 0;
                push_trimmed(&mut findings, line, 0..end);
                at = end + END.len();
            } else if is_body_line(line) {
                self.remaining -= 1;
                push_trimmed(&mut findings, line, 0..line.len());
                return findings;
            } else {
                // Not a key after all (a sentence that mentions the marker),
                // or a truncated one: don't hide the rest of the input.
                self.remaining = 0;
            }
        }
        while let Some(body) = after_begin_marker(line, at) {
            if let Some(len) = line[body..].find(END) {
                // Whole key on one line, as in `.env` files with literal `\n`.
                push_trimmed(&mut findings, line, body..body + len);
                at = body + len + END.len();
                continue;
            }
            let rest = line[body..].replace("\\n", "");
            if is_body_line(&rest) {
                push_trimmed(&mut findings, line, body..line.len());
                self.remaining = MAX_LINES;
            }
            break;
        }
        findings
    }
}

/// Index just past the next private-key BEGIN marker at or after `from`.
/// Certificates and public keys don't count.
fn after_begin_marker(line: &str, mut from: usize) -> Option<usize> {
    loop {
        let label = from + line[from..].find(BEGIN)? + BEGIN.len();
        let close = label + line[label..].find(DASHES)?;
        let name = line[label..close].trim_end_matches(" BLOCK");
        if name.ends_with("PRIVATE KEY") {
            return Some(close + DASHES.len());
        }
        from = close;
    }
}

fn is_body_line(line: &str) -> bool {
    let text = line.trim();
    ARMOR_HEADERS.iter().any(|h| text.starts_with(h))
        || text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn push_trimmed(findings: &mut Vec<Finding>, line: &str, range: Range<usize>) {
    let text = &line[range.clone()];
    let start = range.start + text.len() - text.trim_start().len();
    let len = text.trim().len();
    if len > 0 {
        findings.push(Finding::new(start..start + len, Category::Secret));
    }
}

/// Finds key blocks inside one input. Plain text arrives line by line, so
/// `formats::plain` also keeps a `KeyBlock` of its own across lines.
#[derive(Debug, Default)]
pub struct PemDetector;

impl PemDetector {
    pub(crate) const NAME: &'static str = "pem";

    pub fn new() -> Self {
        Self
    }
}

impl Detector for PemDetector {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        if !input.contains(BEGIN) {
            return Vec::new(); // fast path: almost every line
        }
        let mut block = KeyBlock::default();
        let mut findings = Vec::new();
        let mut offset = 0;
        for line in input.split_inclusive('\n') {
            findings.extend(
                block
                    .scan_line(line)
                    .into_iter()
                    .map(|f| Finding::new(f.span.start + offset..f.span.end + offset, f.category)),
            );
            offset += line.len();
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{Format, scrub_stream};
    use crate::pipeline::Scrubber;
    use std::io::Cursor;

    // Assembled at runtime: secret scanners must not flag this file.
    fn key(label: &str, headers: &str, eol: &str) -> String {
        let body = "MIIEowIBAAKCAQEAx7n1kQ2v8Zp3Yt5Lw0Rj9Xc4Vb6Nm1Qe8Us2Wd7Fg3Hk5JzP";
        format!(
            "-----BEGIN {label}-----{eol}{headers}{body}{eol}{body}{eol}c2hvcnQ={eol}-----END {label}-----{eol}"
        )
    }

    fn scrub(format: Format, input: &str) -> (String, Scrubber) {
        let mut s = Scrubber::with_default_detectors().unwrap();
        let mut out = Vec::new();
        scrub_stream(&mut s, format, Cursor::new(input.as_bytes()), &mut out).unwrap();
        (String::from_utf8(out).unwrap(), s)
    }

    #[test]
    fn every_body_line_is_hidden_and_markers_stay() {
        let encrypted = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n";
        for (label, headers) in [
            ("PRIVATE KEY", ""),
            ("RSA PRIVATE KEY", encrypted),
            ("OPENSSH PRIVATE KEY", ""),
            ("PGP PRIVATE KEY BLOCK", "Version: X 1\n\n"),
        ] {
            for eol in ["\n", "\r\n"] {
                let text = format!("before{eol}{}after ok{eol}", key(label, headers, eol));
                let (out, s) = scrub(Format::Plain, &text);
                assert!(!out.contains("MIIE") && !out.contains("c2hvcnQ"), "{out}");
                assert!(!out.contains("Proc-Type") && !out.contains("DEK-Info"));
                assert!(out.contains(&format!("-----BEGIN {label}-----{eol}")));
                assert!(out.contains(&format!("-----END {label}-----{eol}after ok")));
                assert_eq!(out.lines().count(), text.lines().count());
                assert_eq!(s.vault().rehydrate(&out).unwrap(), text);
            }
        }
    }

    #[test]
    fn keys_inside_json_csv_and_one_env_line() {
        let pem = key("PRIVATE KEY", "", "\n");
        let escaped = pem.replace('\n', "\\n");
        for (format, text) in [
            (Format::Json, format!("{{\"k\": \"{escaped}\"}}")),
            (Format::Csv, format!("k,n\n\"{pem}\",1\n")),
            (Format::Plain, format!("TLS_PEM=\"{escaped}\"\n")),
        ] {
            let (out, s) = scrub(format, &text);
            assert!(!out.contains("MIIE") && !out.contains("c2hvcnQ"), "{out}");
            assert!(out.contains("BEGIN PRIVATE KEY") && out.contains("END PRIVATE KEY"));
            assert_eq!(s.vault().rehydrate(&out).unwrap(), text, "{format:?}");
        }
    }

    #[test]
    fn a_marker_in_prose_hides_nothing_after_it() {
        let text = "look for -----BEGIN PRIVATE KEY----- in the file\nnext line here\nok\n\
                    -----BEGIN PRIVATE KEY-----\nGET /index.html 200\nok\n";
        assert_eq!(scrub(Format::Plain, text).0, text);
    }

    #[test]
    fn a_truncated_key_ends_at_the_first_other_line() {
        let (out, _) = scrub(
            Format::Plain,
            "-----BEGIN PRIVATE KEY-----\nc2hvcnQ=\nGET /index.html 200\nok\n",
        );
        assert_eq!(
            out,
            "-----BEGIN PRIVATE KEY-----\n[SECRET_1]\nGET /index.html 200\nok\n"
        );
    }

    #[test]
    fn a_stray_marker_hides_a_bounded_number_of_lines() {
        let text = format!("-----BEGIN PRIVATE KEY-----\n{}", "ok\n".repeat(1000));
        let (out, _) = scrub(Format::Plain, &text);
        assert_eq!(out.lines().filter(|l| *l == "ok").count(), 1000 - MAX_LINES);
    }

    #[test]
    fn certificates_and_public_keys_are_not_key_blocks() {
        for label in ["CERTIFICATE", "PUBLIC KEY"] {
            assert!(PemDetector::new().detect(&key(label, "", "\n")).is_empty());
        }
    }

    #[test]
    fn a_scrubber_without_the_detector_is_not_affected() {
        let mut s = Scrubber::new(Vec::new());
        let text = key("PRIVATE KEY", "", "\n");
        let mut out = Vec::new();
        scrub_stream(
            &mut s,
            Format::Plain,
            Cursor::new(text.as_bytes()),
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), text);
    }
}
