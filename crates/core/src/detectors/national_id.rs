//! National identity numbers: Spain (DNI, NIE), France (NIR), Netherlands
//! (BSN) and Germany (Steuer-ID), all confirmed by their check digit.
//!
//! BSN and Steuer-ID are found only after a label or in a field of that name:
//! about one random number in ten passes their check.

use std::ops::Range;

use super::rules::{RuleSet, RuleSpec};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

const RULES: &[RuleSpec] = &[
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[0-9]{8}-?[A-Z]\b",
        capture_group: None,
        validate: Some(valid_es),
    },
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[XYZ]-?[0-9]{7}-?[A-Z]\b",
        capture_group: None,
        validate: Some(valid_es),
    },
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[12] ?[0-9]{2} ?[0-9]{2} ?(?:[0-9]{2}|2[AB]) ?[0-9]{3} ?[0-9]{3} ?[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_fr),
    },
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:BSN|burgerservicenummer|sofinummer)[ \t:.#="'\\]{0,6}([0-9]{9})\b"#,
        capture_group: Some(1),
        validate: Some(valid_bsn),
    },
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:steuer[- ]?id(?:nr|entifikationsnummer)?|idnr)[ \t:.#="'\\]{0,6}((?:[0-9] ?){10}[0-9])\b"#,
        capture_group: Some(1),
        validate: Some(valid_de),
    },
];

/// Finds identity numbers only when their national checksum validates.
pub struct NationalIdDetector {
    rules: RuleSet,
}

impl NationalIdDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for NationalIdDetector {
    fn name(&self) -> &'static str {
        "national_id"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        if !has_long_number(input) {
            return Vec::new();
        }
        self.rules.detect(input)
    }
}

/// Digits in a row every format has at least, single spaces aside.
const MIN_RUN: usize = 7;

/// Pre-filter: skips dates, times and most log lines without running a regex.
/// Looks at one byte in `MIN_RUN`: no long enough run fits between two probes.
fn has_long_number(input: &str) -> bool {
    let bytes = input.as_bytes();
    (MIN_RUN - 1..bytes.len()).step_by(MIN_RUN).any(|i| {
        let in_run =
            bytes[i].is_ascii_digit() || (bytes[i] == b' ' && bytes[i - 1].is_ascii_digit());
        // The shortest run around the probe, with a space after every digit.
        let reach = 2 * MIN_RUN;
        in_run && has_run(&bytes[i.saturating_sub(reach)..bytes.len().min(i + reach)])
    })
}

fn has_run(bytes: &[u8]) -> bool {
    let (mut run, mut after_space) = (0, false);
    bytes.iter().any(|b| {
        match b {
            b'0'..=b'9' => (run, after_space) = (run + 1, false),
            b' ' if !after_space => after_space = true,
            _ => (run, after_space) = (0, false),
        }
        run >= MIN_RUN
    })
}

/// Part of a decimal number: `2021-01-02T03:04:05.12345678Z`, `129746337890625.0`.
fn is_decimal(input: &str, span: &Range<usize>) -> bool {
    let bytes = input.as_bytes();
    let digit = |i: Option<usize>| i.and_then(|i| bytes.get(i)).is_some_and(u8::is_ascii_digit);
    let dot = |i: Option<usize>| i.and_then(|i| bytes.get(i)) == Some(&b'.');
    (dot(span.start.checked_sub(1)) && digit(span.start.checked_sub(2)))
        || (dot(Some(span.end)) && digit(Some(span.end + 1)))
}

/// Exactly `N` digits, separators (space, `-`) skipped. On the stack: no copy
/// of the number is left on the heap. `None` on any other character.
fn digits<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let mut n = 0;
    for b in value.bytes() {
        match b {
            b'0'..=b'9' => {
                *out.get_mut(n)? = b - b'0';
                n += 1;
            }
            b' ' | b'-' => {}
            _ => return None,
        }
    }
    (n == N).then_some(out)
}

fn number(digits: &[u8]) -> u64 {
    digits.iter().fold(0, |n, &d| n * 10 + u64::from(d))
}

/// Spain: the letter is the number mod 23. In a NIE, X/Y/Z stand for 0/1/2.
fn valid_es(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(span.clone())?;
    let letter = *value.as_bytes().last()?;
    let body = &value[..value.len() - 1];
    let n = match body.as_bytes().first()? {
        x @ b'X'..=b'Z' => u64::from(x - b'X') * 10_000_000 + number(&digits::<7>(&body[1..])?),
        _ => number(&digits::<8>(body)?),
    };
    let letter_ok = b"TRWAGMYFPDXBNJZSQVHLCKE"[(n % 23) as usize] == letter;
    (letter_ok && !is_decimal(input, &span)).then_some(span)
}

/// France: the last 2 digits are 97 - (first 13 mod 97). The Corsican
/// departments count as numbers: `2A` as 19, `2B` as 18.
fn valid_fr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut d = [0u8; 15];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes().filter(|b| *b != b' ') {
        *d.get_mut(n)? = match b {
            b'0'..=b'9' => b - b'0',
            b'A' if n == 6 => 9,
            b'B' if n == 6 => 8,
            _ => return None,
        };
        // `2A` -> 19: the tens digit changes as well.
        if n == 6 && !b.is_ascii_digit() {
            d[5] = 1;
        }
        n += 1;
    }
    // 20..=42 and 50..=99: month unknown or birth registered otherwise.
    let month_ok = matches!(number(&d[3..5]), 1..=12 | 20..=42 | 50..=99);
    let key_ok = 97 - number(&d[..13]) % 97 == number(&d[13..]);
    (n == 15 && month_ok && key_ok && !is_decimal(input, &span)).then_some(span)
}

/// Netherlands: weights 9..2, then -1; the sum is a multiple of 11.
pub(crate) fn valid_bsn(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<9>(input.get(span.clone())?)?;
    let sum: i32 = d
        .iter()
        .zip([9, 8, 7, 6, 5, 4, 3, 2, -1])
        .map(|(&x, w)| i32::from(x) * w)
        .sum();
    (sum % 11 == 0 && number(&d) > 0).then_some(span)
}

/// Germany: in the first 10 digits exactly one occurs 2 or 3 times and no
/// other repeats; ISO 7064 MOD 11,10 gives the 11th.
pub(crate) fn valid_de(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<11>(input.get(span.clone())?)?;
    let mut counts = [0u8; 10];
    let mut p = 10u32;
    for &x in &d[..10] {
        counts[usize::from(x)] += 1;
        let s = match (u32::from(x) + p) % 10 {
            0 => 10,
            s => s,
        };
        p = (2 * s) % 11;
    }
    let mut repeated = counts.iter().filter(|&&n| n > 1);
    let structure_ok = matches!((repeated.next(), repeated.next()), (Some(2 | 3), None));
    (d[0] != 0 && structure_ok && (11 - p) % 10 == u32::from(d[10])).then_some(span)
}

/// For a field named after the number (`bsn`, `steuerId`): the length tells
/// which check applies.
pub(crate) fn valid_labelled(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    valid_bsn(input, span.clone()).or_else(|| valid_de(input, span))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(s: &str) -> Vec<&str> {
        NationalIdDetector::new()
            .unwrap()
            .detect(s)
            .iter()
            .map(|f| &s[f.span.clone()])
            .collect()
    }

    /// Cross-checked with an independent implementation.
    #[test]
    fn valid_numbers_are_found_whole_and_labels_stay() {
        for (input, number) in [
            ("DNI 12345678Z.", "12345678Z"),
            ("1,12345678Z,x", "12345678Z"),
            ("12345678-Z", "12345678-Z"),
            ("X1234567L", "X1234567L"),
            ("X-1234567-L", "X-1234567-L"),
            ("Y2345678Z", "Y2345678Z"),
            ("Z1234567R", "Z1234567R"),
            ("NIR 1 85 05 78 006 084 91 ok", "1 85 05 78 006 084 91"),
            ("255081416802538", "255081416802538"),
            ("269054958815780", "269054958815780"),
            ("180022A00401273", "180022A00401273"),
            ("280022B00401250", "280022B00401250"),
            ("BSN 111222333", "111222333"),
            ("bsn: 123456782,", "123456782"),
            (r#"body={"bsn": 111222333}"#, "111222333"),
            (r#"{\"steuerId\":\"86095742719\"}"#, "86095742719"),
            ("burgerservicenummer=111222333", "111222333"),
            ("Steuer-ID 86095742719", "86095742719"),
            ("IdNr. 47 036 892 816", "47 036 892 816"),
            ("Steuer-IdNr: 65929970489", "65929970489"),
            ("Steueridentifikationsnummer: 65929970489", "65929970489"),
        ] {
            assert_eq!(found(input), [number], "{input}");
        }
    }

    #[test]
    fn wrong_check_digits_missing_labels_and_longer_tokens_are_rejected() {
        for input in [
            "12345678A",
            "12345678z",
            "X1234567M",
            "185057800608492",
            "185137800608491",
            "BSN 123456789",
            "BSN 000000000",
            "Steuer-ID 12345678901",
            "Steuer-ID 86095742718",
            "111222333",
            "86095742719",
            "ES12345678Z",
            "a12345678Zx",
            "912345678Z",
            "2550814168025380",
            "2021-01-02T03:04:05.12345678Z",
            "129746337890625.0",
        ] {
            assert!(found(input).is_empty(), "{input}");
        }
    }

    #[test]
    fn prefilter_finds_a_run_at_any_offset() {
        for run in ["1234567", "1 2 3 4 5 6 7", "12 345 67"] {
            for pad in 0..30 {
                let input = format!("{}{run}{}", "x".repeat(pad), "y".repeat(pad % 4));
                assert!(has_long_number(&input), "{input}");
            }
        }
        assert!(!has_long_number(
            "2025-12-12 10:10:10+01 host app[123456]: 12  34567"
        ));
    }

    #[test]
    fn csv_columns_and_json_fields_count_as_labels() {
        use crate::formats::{Format, scrub_stream};
        use crate::pipeline::Scrubber;
        for (format, input, expected) in [
            (
                Format::Csv,
                "id,bsn\n111222333,111222333\n1,123456789\n",
                "id,bsn\n111222333,[NATIONAL_ID_1]\n1,123456789\n",
            ),
            (
                Format::Json,
                r#"{"steuerId":"86095742719","id":"86095742719"}"#,
                r#"{"steuerId":"[NATIONAL_ID_1]","id":"86095742719"}"#,
            ),
        ] {
            let mut s = Scrubber::with_default_detectors().unwrap();
            let mut out = Vec::new();
            scrub_stream(&mut s, format, input.as_bytes(), &mut out).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), expected);
        }
    }

    #[test]
    fn the_label_is_reserved() {
        for name in ["NATIONAL_ID", "USERNAME"] {
            assert!(Category::custom(name).is_err(), "{name}");
        }
    }

    #[test]
    fn default_pipeline_round_trips_under_both_placeholder_policies() {
        use crate::pipeline::{PlaceholderPolicy, Scrubber};
        let input = "literal [NATIONAL_ID_1] BSN 111222333 and DNI 12345678Z";
        for policy in [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough] {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            scrubber.set_placeholder_policy(policy);
            scrubber.reserve_placeholders(input);
            let output = scrubber.scrub(input).unwrap();
            assert_eq!(scrubber.vault().rehydrate(&output).unwrap(), input);
        }
    }
}
