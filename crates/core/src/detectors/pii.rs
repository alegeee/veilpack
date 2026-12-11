//! Payment cards (`CARD`) and phone numbers (`PHONE`).
//!
//! Cards are confirmed by Luhn plus a known network prefix and length. Phones
//! have no checksum, so only shapes that are rarely anything else are taken:
//! an international prefix, an Italian mobile written with separators, or a
//! number right after a label such as `tel:`. Like `eu_gdpr`, regexes only
//! fish for candidates; the decisions are made in plain Rust, without
//! allocating per candidate.

use std::ops::Range;

use super::rules::{RuleSet, RuleSpec, char_after, char_before};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

const RULES: &[RuleSpec] = &[
    // Contiguous card number. `\b` keeps it from being cut out of a longer
    // run of digits or letters.
    RuleSpec {
        category: Category::Card,
        pattern: r"\b[0-9]{13,19}\b",
        capture_group: None,
        validate: Some(valid_card),
    },
    // Printed card number: 4-4-4-4, 4-4-4-4-3 (19 digits), 4-6-5 (Amex),
    // 4-6-4 (Diners), separated by spaces or hyphens.
    RuleSpec {
        category: Category::Card,
        pattern: r"\b[0-9]{4}[ -](?:[0-9]{4}[ -][0-9]{4}[ -][0-9]{4}(?:[ -][0-9]{3})?|[0-9]{6}[ -][0-9]{4,5})\b",
        capture_group: None,
        validate: Some(valid_card),
    },
    // International: `+` or `00`, country code, digit groups separated by one
    // space, `.` or `-`, or an area code in parentheses.
    RuleSpec {
        category: Category::Phone,
        pattern: r"(?:\+|\b00)[1-9][0-9]*(?:(?:[ .-]| ?\([0-9]{1,4}\) ?)[0-9]+)*",
        capture_group: None,
        validate: Some(valid_international),
    },
    // Italian mobile without a prefix, only when written with separators:
    // `347 1234567`, `347-123-4567`, `347.123.4567`.
    RuleSpec {
        category: Category::Phone,
        pattern: r"\b3[0-9]{2}[ .-](?:[0-9]{6,7}|[0-9]{3}[ .-][0-9]{3,4})\b",
        capture_group: None,
        validate: Some(valid_bare_mobile),
    },
    // After a label, contiguous mobiles and landlines are taken too. Only the
    // number (group 1) is redacted; the label stays readable.
    RuleSpec {
        category: Category::Phone,
        pattern: r"(?i)\b(?:tel|telefono|phone|cell|cellulare|mobile|fax)\b[.:#\s]*([03][0-9]+(?:[ ./-][0-9]+)*)",
        capture_group: Some(1),
        validate: Some(valid_labelled),
    },
];

/// Detects payment card and phone numbers.
pub struct PiiDetector {
    rules: RuleSet,
}

impl PiiDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for PiiDetector {
    fn name(&self) -> &'static str {
        "pii"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        self.rules.detect(input)
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn digit_count(s: &str) -> usize {
    s.bytes().filter(u8::is_ascii_digit).count()
}

/// True when all non-digit bytes of `text` are the same separator.
fn one_separator_kind(text: &str) -> bool {
    let mut separators = text.bytes().filter(|b| !b.is_ascii_digit());
    match separators.next() {
        Some(first) => separators.all(|b| b == first),
        None => true,
    }
}

// ---------- CARD ----------

fn valid_card(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    if let Some(span) = card(input, span.clone()) {
        return Some(span);
    }
    // `4111 1111 1111 1111 123`: a 16-digit card followed by its CVV has the
    // shape of a 19-digit one.
    let text = input.get(span.clone())?;
    if text.contains(' ') || text.contains('-') {
        return card(input, drop_last_group(input, span)?);
    }
    None
}

fn card(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let raw = input.get(span.clone())?;
    if !one_separator_kind(raw) {
        return None;
    }
    let mut pan = [0u8; 19];
    let mut n = 0;
    for b in raw.bytes().filter(u8::is_ascii_digit) {
        *pan.get_mut(n)? = b - b'0';
        n += 1;
    }
    let pan = &pan[..n];
    (known_network(pan) && luhn(pan)).then_some(span)
}

/// Prefix and length of a major card network.
fn known_network(pan: &[u8]) -> bool {
    let len = pan.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let prefix = |k: usize| pan[..k].iter().fold(0u32, |n, &d| n * 10 + u32::from(d));
    let visa = pan[0] == 4 && matches!(len, 13 | 16 | 19);
    let mastercard =
        len == 16 && ((51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)));
    let amex = len == 15 && matches!(prefix(2), 34 | 37);
    let discover =
        len >= 16 && (prefix(4) == 6011 || (644..=649).contains(&prefix(3)) || prefix(2) == 65);
    let jcb = len >= 16 && (3528..=3589).contains(&prefix(4));
    let diners = len == 14 && (prefix(2) == 36 || (300..=305).contains(&prefix(3)));
    visa || mastercard || amex || discover || jcb || diners
}

fn luhn(pan: &[u8]) -> bool {
    let sum: u32 = pan
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

// ---------- PHONE ----------

const SEPARATORS: [char; 6] = [' ', '(', ')', '.', '-', '/'];

/// Drops the last digit group of `span` and the separators before it.
fn drop_last_group(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let text = input.get(span.clone())?;
    let cut = text.rfind(|c: char| !c.is_ascii_digit())?;
    let kept = text[..cut].trim_end_matches(SEPARATORS).len();
    Some(span.start..span.start + kept)
}

/// Shortens `span` by whole trailing digit groups until it holds at most
/// `max` digits. A greedy match may have swallowed a year written after the
/// number (`+39 347 1234567 2027`).
fn trim_groups(input: &str, mut span: Range<usize>, max: usize) -> Option<Range<usize>> {
    while digit_count(input.get(span.clone())?) > max {
        span = drop_last_group(input, span)?;
    }
    Some(span)
}

/// A `:` and a digit right after the number: a time or a timezone offset.
fn followed_by_time(input: &str, end: usize) -> bool {
    let tail = input.get(end..).unwrap_or("").as_bytes();
    tail.first() == Some(&b':') && tail.get(1).is_some_and(u8::is_ascii_digit)
}

/// Digit group lengths, for shape checks such as `YYYY-MM-DD`.
fn group_lengths(text: &str) -> impl Iterator<Item = usize> + '_ {
    text.split(|c: char| !c.is_ascii_digit())
        .filter(|g| !g.is_empty())
        .map(str::len)
}

fn valid_international(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    if char_before(input, span.start).is_some_and(|c| is_word(c) || c == '+') {
        return None;
    }
    let mut span = span;
    if followed_by_time(input, span.end) {
        // `... 12:30`: the last group is the hour, not part of the number.
        span = drop_last_group(input, span)?;
    }
    // `00` is the international prefix, not part of the number.
    let prefix = if input.get(span.clone())?.starts_with("00") {
        2
    } else {
        0
    };
    let span = trim_groups(input, span, 15 + prefix)?;
    let text = input.get(span.clone())?;
    if !(8..=15).contains(&(digit_count(text) - prefix)) {
        return None;
    }
    // `+2026-12-11` is a date.
    if group_lengths(text).eq([4, 2, 2]) {
        return None;
    }
    if char_after(input, span.end).is_some_and(is_word) {
        return None;
    }
    Some(span)
}

fn valid_bare_mobile(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let text = input.get(span.clone())?;
    if !one_separator_kind(text) {
        return None;
    }
    // `345.678.901` is an amount with thousand separators.
    if group_lengths(text).eq([3, 3, 3]) {
        return None;
    }
    // Part of a longer number: `10.345.678.9012`, `1 347 1234567`, `347 1234567:00`.
    let joined_before = char_before(input, span.start).is_some_and(|c| {
        matches!(c, '.' | '-' | '+' | '/' | ':' | ',')
            || c == ' ' && input[..span.start - 1].ends_with(|c: char| c.is_ascii_digit())
    });
    let tail = input.get(span.end..).unwrap_or("").as_bytes();
    let joined_after = matches!(tail.first(), Some(b'.' | b'-' | b'/' | b':' | b',' | b' '))
        && tail.get(1).is_some_and(u8::is_ascii_digit);
    (!joined_before && !joined_after).then_some(span)
}

fn valid_labelled(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    // Mobile `3xx...` (9-10 digits) or landline `0x...` (6-11 digits).
    let (min, max) = match input.as_bytes().get(span.start)? {
        b'3' => (9, 10),
        _ => (6, 11),
    };
    if followed_by_time(input, span.end) {
        return None;
    }
    let span = trim_groups(input, span, max)?;
    let text = input.get(span.clone())?;
    if digit_count(text) < min || char_after(input, span.end).is_some_and(is_word) {
        return None;
    }
    Some(span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::resolve_overlaps;

    fn found(input: &str) -> Vec<(Category, &str)> {
        let det = PiiDetector::new().unwrap();
        resolve_overlaps(&det.detect(input))
            .iter()
            .map(|f| (f.category, &input[f.span.clone()]))
            .collect()
    }

    fn one(input: &str, category: Category, expected: &str) {
        assert_eq!(found(input), vec![(category, expected)], "{input:?}");
    }

    #[test]
    fn all_builtin_patterns_compile() {
        assert_eq!(PiiDetector::new().unwrap().rules.len(), RULES.len());
    }

    // ----- CARD -----

    /// Public test numbers of the card networks.
    const CARDS: &[&str] = &[
        "4111 1111 1111 1111",
        "4111111111111111",
        "5555-5555-5555-4444",
        "2223000048400011",
        "378282246310005",
        "3782 822463 10005",
        "6011111111111117",
        "3530111333300000",
        "30569309025904",
        "4222222222222",
    ];

    #[test]
    fn test_cards_found() {
        for card in CARDS {
            one(&format!("card: {card}, ok"), Category::Card, card);
        }
    }

    #[test]
    fn card_with_one_digit_changed_is_rejected() {
        for card in CARDS {
            let last = card.len() - 1;
            let digit = card.as_bytes()[last] - b'0';
            let bad = format!("{}{}", &card[..last], (digit + 1) % 10);
            assert!(found(&bad).is_empty(), "{bad}");
        }
    }

    #[test]
    fn card_followed_by_expiry_or_cvv_is_still_found() {
        one("4111111111111111 12/27", Category::Card, "4111111111111111");
        one(
            "4111 1111 1111 1111 123",
            Category::Card,
            "4111 1111 1111 1111",
        );
    }

    #[test]
    fn card_shapes_that_are_not_cards_are_rejected() {
        for text in [
            "41111111111111110000", // inside 20 digits
            "x4111111111111111",
            "4111 1111-1111 1111", // mixed separators
            "1765400000000",       // millisecond timestamp
            "9111111111111111",    // no network
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    // ----- PHONE -----

    #[test]
    fn international_numbers_found() {
        for phone in [
            "+39 347 123 4567",
            "+393471234567",
            "+39 06 1234 5678",
            "+1 (415) 555-2671",
            "+44 20 7946 0958",
            "0039 347 1234567",
            "+49.30.12345678",
        ] {
            one(&format!("call {phone} now"), Category::Phone, phone);
        }
    }

    #[test]
    fn international_trailing_year_or_time_is_trimmed() {
        one("+39 347 1234567 2027", Category::Phone, "+39 347 1234567");
        one("+39 347 1234567 12:30", Category::Phone, "+39 347 1234567");
    }

    #[test]
    fn international_look_alikes_rejected() {
        for text in [
            "+2026-12-11",
            "+1.2.3.4",
            "+02:00",
            "UTC+05:30",
            "x+393471234567",
            "+3934712",           // 7 digits
            "+39347123456789012", // 17 digits, one group
            "2+39347123456",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn bare_italian_mobile_with_separators_found() {
        for phone in ["347 1234567", "347-123-4567", "347.123.4567", "333 123456"] {
            one(&format!("chiama il {phone}."), Category::Phone, phone);
        }
    }

    #[test]
    fn bare_numbers_without_shape_or_label_rejected() {
        for text in [
            "3471234567", // contiguous mobile, no label
            "0612345678", // landline, no label
            "1765400000", // unix timestamp
            "192.168.1.1",
            "345.678.901 EUR", // thousand separators
            "10.345.678.9012",
            "1 347 1234567",
            "347 1234567:00",
            "347-123 4567", // mixed separators
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn labelled_numbers_redact_only_the_number() {
        one("Tel: 3471234567", Category::Phone, "3471234567");
        one("telefono 06 1234567", Category::Phone, "06 1234567");
        one("cell.347/1234567", Category::Phone, "347/1234567");
        one("FAX #02-12345678", Category::Phone, "02-12345678");
        one("Phone: 06 1234567 2027", Category::Phone, "06 1234567");
    }

    #[test]
    fn labelled_look_alikes_rejected() {
        for text in [
            "tel 0612",
            "mobile 300 users",
            "phone 06 1234567x",
            "tel 3471234",
            "cell 06:30",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn iban_and_card_side_by_side_stay_separate() {
        use crate::detectors::EuGdprDetector;
        let input = "IT60X0542811101000000123456 4111111111111111";
        let mut all = EuGdprDetector::new().unwrap().detect(input);
        all.extend(PiiDetector::new().unwrap().detect(input));
        let cats: Vec<_> = resolve_overlaps(&all).iter().map(|f| f.category).collect();
        assert_eq!(cats, vec![Category::Iban, Category::Card]);
    }
}
