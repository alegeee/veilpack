//! EU/GDPR preset: IBAN (ISO 13616), Italian Codice Fiscale and Partita IVA,
//! and the VAT numbers of the 26 other EU member states (`EU_VAT`). Irish
//! numbers in the pre-2013 shape (digit, letter, 5 digits, letter) are not
//! detected.
//!
//! Every candidate is confirmed by its checksum, so random look-alikes are
//! rejected. Built on the shared two-stage engine in `rules.rs`: inputs with
//! nothing European in them cost a single `RegexSet` pass.

use std::ops::Range;

use super::rules::{RuleSet, RuleSpec, char_after};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

const RULES: &[RuleSpec] = &[
    // Compact (`IT60X0542811101000000123456`) or printed in groups of 4
    // (`IT60 X054 2811 ...`). Deliberately loose at the end: the validator
    // trims the candidate to the exact length for its country.
    RuleSpec {
        category: Category::Iban,
        pattern: r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,8}(?: ?[A-Z0-9]{1,3})?\b",
        capture_group: None,
        validate: Some(valid_iban),
    },
    // 6 letters (surname+name), year, month letter, day, birthplace, check letter.
    // Digit positions may hold omocodia letters L M N P Q R S T U V.
    RuleSpec {
        category: Category::CodiceFiscale,
        pattern: r"(?i)\b[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]\b",
        capture_group: None,
        validate: Some(valid_codice_fiscale),
    },
    // Partita IVA after a label: `P.IVA`, `Partita IVA`, `VAT number`...
    // Only the 11 digits (group 1) are redacted; the label stays readable.
    // Bare 11-digit numbers are NEVER matched: 1 in 10 random numbers
    // (order IDs, phone numbers) would pass the checksum.
    RuleSpec {
        category: Category::PartitaIva,
        pattern: r"(?i)\b(?:p\.?\s?iva|partita\s+iva|vat(?:\s+(?:number|no\.?|id))?)[\s:.#°n]*(?:IT\s?)?([0-9]{11})\b",
        capture_group: Some(1),
        validate: Some(valid_partita_iva),
    },
    // Partita IVA with the `IT` country prefix (case-sensitive: `it` is an English word).
    RuleSpec {
        category: Category::PartitaIva,
        pattern: r"\bIT\s?([0-9]{11})\b",
        capture_group: Some(1),
        validate: Some(valid_partita_iva),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bDE ?[1-9][0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_de),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bFR ?[0-9]{11}\b",
        capture_group: None,
        validate: Some(valid_fr),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bNL ?[0-9]{9}B[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_nl),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bBE ?[01][0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_be),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bAT ?U[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_at),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bPT ?[0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_pt),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bPL ?[0-9]{10}\b",
        capture_group: None,
        validate: Some(valid_pl),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bDK ?[1-9][0-9]{7}\b",
        capture_group: None,
        validate: Some(valid_dk),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bFI ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_fi),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bSE ?[0-9]{10}01\b",
        capture_group: None,
        validate: Some(valid_se),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bLU ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_lu),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bIE ?[0-9]{7}[A-W][A-IW]?\b",
        capture_group: None,
        validate: Some(valid_ie),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bES ?[0-9A-Z][0-9]{7}[0-9A-Z]\b",
        capture_group: None,
        validate: Some(valid_es),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bEL ?[0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_el),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bCZ ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_cz),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bHU ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_hu),
    },
    // 6 to 10 digits: `RO12` would be too common, so shorter numbers are out.
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bRO ?[1-9][0-9]{5,9}\b",
        capture_group: None,
        validate: Some(valid_ro),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bHR ?[0-9]{11}\b",
        capture_group: None,
        validate: Some(valid_hr),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bSK ?[1-9][0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_sk),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bSI ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_si),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bBG ?[0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_bg),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bEE ?[0-9]{9}\b",
        capture_group: None,
        validate: Some(valid_ee),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bLV ?[0-9]{11}\b",
        capture_group: None,
        validate: Some(valid_lv),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bLT ?[0-9]{9}(?:[0-9]{3})?\b",
        capture_group: None,
        validate: Some(valid_lt),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bMT ?[0-9]{8}\b",
        capture_group: None,
        validate: Some(valid_mt),
    },
    RuleSpec {
        category: Category::EuVat,
        pattern: r"\bCY ?[0-9]{8}[A-Z]\b",
        capture_group: None,
        validate: Some(valid_cy),
    },
];

/// Detects EU/Italian identifiers validated by checksum.
pub struct EuGdprDetector {
    rules: RuleSet,
}

impl EuGdprDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for EuGdprDetector {
    fn name(&self) -> &'static str {
        "eu_gdpr"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        self.rules.detect(input)
    }
}

// ---------- IBAN ----------

/// IBAN length of every country in the IBAN registry.
fn iban_length(country: &str) -> Option<usize> {
    let len = match country {
        "NO" => 15,
        "BE" => 16,
        "DK" | "FI" | "FK" | "FO" | "GL" | "NL" | "SD" => 18,
        "MK" | "SI" => 19,
        "AT" | "BA" | "EE" | "KZ" | "LT" | "LU" | "MN" | "XK" => 20,
        "CH" | "HR" | "LI" | "LV" => 21,
        "BG" | "BH" | "CR" | "DE" | "GB" | "GE" | "IE" | "ME" | "RS" | "VA" => 22,
        "AE" | "GI" | "IL" | "IQ" | "OM" | "SO" | "TL" => 23,
        "AD" | "CZ" | "ES" | "MD" | "PK" | "RO" | "SA" | "SE" | "SK" | "TN" | "VG" => 24,
        "LY" | "PT" | "ST" => 25,
        "IS" | "TR" => 26,
        "BI" | "DJ" | "FR" | "GR" | "IT" | "MC" | "MR" | "SM" => 27,
        "AL" | "AZ" | "BY" | "CY" | "DO" | "GT" | "HN" | "HU" | "LB" | "NI" | "PL" | "SV" => 28,
        "BR" | "EG" | "PS" | "QA" | "UA" => 29,
        "JO" | "KW" | "MU" | "YE" => 30,
        "MT" | "SC" => 31,
        "LC" => 32,
        "RU" => 33,
        _ => return None,
    };
    Some(len)
}

/// ISO 7064 mod 97-10: move the first 4 chars to the end, map A..Z to 10..35,
/// read everything as one big number and check `n % 97 == 1`.
///
/// That number can have ~68 digits (a `u128` holds 39), so we never build it:
/// we carry only the running remainder, digit by digit:
/// `rem = (rem * 10 + d) % 97` for a digit, `(rem * 100 + v) % 97` for a letter.
fn iban_mod97_ok(compact: &[u8]) -> bool {
    let (head, tail) = compact.split_at(4);
    let mut rem: u32 = 0;
    for &b in tail.iter().chain(head) {
        rem = match b {
            b'0'..=b'9' => (rem * 10 + u32::from(b - b'0')) % 97,
            b'A'..=b'Z' => (rem * 100 + u32::from(b - b'A' + 10)) % 97,
            _ => return false,
        };
    }
    rem == 1
}

fn valid_iban(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let candidate = input.get(span.clone())?;
    let expected = iban_length(candidate.get(..2)?)?;
    // Check digits are `98 - (n mod 97)`, so only 02..=98 exist. 00, 01 and 99
    // are congruent to 97, 98 and 02 mod 97 and would pass the checksum.
    let check: u8 = candidate.get(2..4)?.parse().ok()?;
    if !(2..=98).contains(&check) {
        return None;
    }

    // Trim the candidate to exactly `expected` alphanumerics (spaces between
    // groups don't count), dropping any trailing word the regex grabbed.
    let mut compact = [0u8; 34]; // longest IBAN in the world: 34 chars
    let mut count = 0;
    let mut end = None;
    for (i, b) in candidate.bytes().enumerate() {
        if b == b' ' {
            continue;
        }
        compact[count] = b;
        count += 1;
        if count == expected {
            end = Some(span.start + i + 1);
            break;
        }
    }
    let end = end?;
    // The cut must fall on a word boundary, not inside a longer code.
    if char_after(input, end).is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    iban_mod97_ok(&compact[..expected]).then_some(span.start..end)
}

// ---------- Codice Fiscale ----------

/// Omocodia: when two people would get the same code, digits are replaced
/// by letters, in this order: L=0, M=1, N=2, P=3, Q=4, R=5, S=6, T=7, U=8, V=9.
fn omocode_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        _ => b"LMNPQRSTUV"
            .iter()
            .position(|&l| l == b)
            .and_then(|i| u8::try_from(i).ok()),
    }
}

/// Values for characters in odd (1-indexed) positions, for A..Z.
/// Digits 0..9 use the same values as A..J.
const CF_ODD: [u32; 26] = [
    1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23,
];

/// Check letter computed on the 15 characters AS WRITTEN (omocodia letters
/// included), never on the decoded digits.
fn cf_check_letter(first15: &[u8]) -> Option<u8> {
    let mut sum = 0;
    for (i, &b) in first15.iter().enumerate() {
        let idx = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'Z' => u32::from(b - b'A'),
            _ => return None,
        };
        // i is 0-indexed: i even == odd position in the official 1-indexed spec.
        sum += if i % 2 == 0 {
            CF_ODD[idx as usize]
        } else {
            idx
        };
    }
    Some(b'A' + (sum % 26) as u8)
}

fn valid_codice_fiscale(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    // Uppercase into a stack array: no heap `String` copy of personal data.
    let mut cf = [0u8; 16];
    let raw = input.get(span.clone())?.as_bytes();
    if raw.len() != 16 {
        return None;
    }
    for (dst, src) in cf.iter_mut().zip(raw) {
        *dst = src.to_ascii_uppercase();
    }
    // Day of birth (positions 10-11): 1..=31 for men, 41..=71 for women (+40).
    let day = omocode_digit(cf[9])? * 10 + omocode_digit(cf[10])?;
    if !matches!(day, 1..=31 | 41..=71) {
        return None;
    }
    (cf_check_letter(&cf[..15])? == cf[15]).then_some(span)
}

// ---------- Partita IVA ----------

/// Luhn checksum over 11 digits (the last one is the check digit).
/// Odd positions (0-indexed) are doubled, subtracting 9 when the result is > 9.
pub(crate) fn valid_partita_iva(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let digits = input.get(span.clone())?.as_bytes();
    if digits.len() != 11 || digits.iter().all(|&b| b == b'0') {
        return None;
    }
    let mut sum = 0;
    for (i, &b) in digits.iter().enumerate() {
        let d = u32::from(b.checked_sub(b'0').filter(|d| *d <= 9)?);
        sum += if i % 2 == 1 {
            let x = d * 2;
            if x > 9 { x - 9 } else { x }
        } else {
            d
        };
    }
    (sum % 10 == 0).then_some(span)
}

/// The `N` ASCII digits of a VAT candidate (the country prefix and `U`/`B`
/// letters hold none), or `None` if it has a different number of digits.
fn vat_digits<const N: usize>(input: &str, span: &Range<usize>) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes().filter(u8::is_ascii_digit) {
        *out.get_mut(n)? = b - b'0';
        n += 1;
    }
    (n == N).then_some(out)
}

/// Up to `N` digits of a VAT candidate, and how many there were: Romania and
/// Lithuania accept more than one length.
fn vat_digits_var<const N: usize>(input: &str, span: &Range<usize>) -> Option<([u8; N], usize)> {
    let mut out = [0u8; N];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes().filter(u8::is_ascii_digit) {
        *out.get_mut(n)? = b - b'0';
        n += 1;
    }
    Some((out, n))
}

/// Weighted sum over the shorter of the two slices (no heap, no copy).
fn weighted_sum(digits: &[u8], weights: &[u32]) -> u32 {
    digits
        .iter()
        .zip(weights)
        .map(|(&x, &w)| u32::from(x) * w)
        .sum()
}

/// ISO 7064 MOD 11,10 check digit of `body` (Germany, Croatia).
fn iso7064_mod11_10(body: &[u8]) -> u8 {
    let mut p = 10u32;
    for &x in body {
        let s = match (u32::from(x) + p) % 10 {
            0 => 10,
            s => s,
        };
        p = (2 * s) % 11;
    }
    ((11 - p) % 10) as u8
}

fn number(digits: &[u8]) -> u64 {
    digits.iter().fold(0, |n, &d| n * 10 + u64::from(d))
}

/// Germany: ISO 7064 MOD 11,10 over the first 8 digits gives the 9th.
fn valid_de(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<9>(input, &span)?;
    (iso7064_mod11_10(&d[..8]) == d[8]).then_some(span)
}

/// France: numeric key = (12 + 3 × (SIREN mod 97)) mod 97.
fn valid_fr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<11>(input, &span)?;
    ((12 + 3 * (number(&d[2..]) % 97)) % 97 == number(&d[..2])).then_some(span)
}

/// Netherlands: the 9 digits pass mod 11 (weights 9..2, then -1), or the
/// whole `NL...B..` passes ISO 7064 mod 97 (sole-trader numbers since 2020).
fn valid_nl(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<11>(input, &span)?;
    let weighted: u32 = d[..8]
        .iter()
        .zip((2..=9u32).rev())
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    // `- d[8]` taken mod 11 is `+ 10 * d[8]`.
    let mod11 = (weighted + 10 * u32::from(d[8])).is_multiple_of(11);
    let mut rem = 0u32;
    for b in input.get(span.clone())?.bytes().filter(|b| *b != b' ') {
        rem = match b {
            b'0'..=b'9' => (rem * 10 + u32::from(b - b'0')) % 97,
            b'A'..=b'Z' => (rem * 100 + u32::from(b - b'A' + 10)) % 97,
            _ => return None,
        };
    }
    (mod11 || rem == 1).then_some(span)
}

/// Belgium: 97 - (first 8 digits mod 97) = last 2 digits.
fn valid_be(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<10>(input, &span)?;
    (97 - number(&d[..8]) % 97 == number(&d[8..])).then_some(span)
}

/// Austria: `U` + 7 digits weighted 1,2,1,... (digit sums) + check digit.
fn valid_at(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let s: u32 = d[..7]
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            let v = u32::from(x) * if i % 2 == 0 { 1 } else { 2 };
            v / 10 + v % 10
        })
        .sum();
    ((10 - (s + 4) % 10) % 10 == u32::from(d[7])).then_some(span)
}

/// Portugal: weights 9..2 on the first 8 digits; 11 - (sum mod 11), 10 and 11 -> 0.
fn valid_pt(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<9>(input, &span)?;
    let s: u32 = d[..8]
        .iter()
        .zip((2..=9u32).rev())
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let check = match 11 - s % 11 {
        10 | 11 => 0,
        r => r,
    };
    (check == u32::from(d[8])).then_some(span)
}

/// Poland: weights 6,5,7,2,3,4,5,6,7; sum mod 11 is the last digit (10 is invalid).
fn valid_pl(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<10>(input, &span)?;
    let s: u32 = d[..9]
        .iter()
        .zip([6, 5, 7, 2, 3, 4, 5, 6, 7])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    (s % 11 < 10 && s % 11 == u32::from(d[9])).then_some(span)
}

/// Denmark: weights 2,7,6,5,4,3,2,1; the weighted sum is a multiple of 11.
fn valid_dk(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let s: u32 = d
        .iter()
        .zip([2, 7, 6, 5, 4, 3, 2, 1])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    s.is_multiple_of(11).then_some(span)
}

/// Finland: weights 7,9,10,5,8,4,2; check = 11 - (sum mod 11), 0 when the
/// remainder is 0, and a remainder of 1 is invalid.
fn valid_fi(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let s: u32 = d[..7]
        .iter()
        .zip([7, 9, 10, 5, 8, 4, 2])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let r = s % 11;
    let check = if r == 0 {
        0
    } else if r == 1 {
        return None;
    } else {
        11 - r
    };
    (check == u32::from(d[7])).then_some(span)
}

/// Sweden: Luhn over the 10-digit organisation number (the `01` suffix is fixed).
fn valid_se(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<12>(input, &span)?;
    let s: u32 = d[..10]
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            let n = u32::from(x) * if i % 2 == 0 { 2 } else { 1 };
            n / 10 + n % 10
        })
        .sum();
    s.is_multiple_of(10).then_some(span)
}

/// Luxembourg: the first 6 digits mod 89 are the last 2.
fn valid_lu(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    (number(&d[..6]) % 89 == number(&d[6..])).then_some(span)
}

/// Ireland (2013+ shape): 7 digits weighted 8..2, plus 9 × the optional
/// second letter (A=1 … I=9, W=0); mod 23 gives the check letter.
fn valid_ie(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let raw = input.get(span.clone())?.as_bytes();
    let mut b = raw.get(2..)?;
    b = b.strip_prefix(b" ").unwrap_or(b);
    if b.len() < 8 || b.len() > 9 || !b[..7].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let second = if b.len() == 9 { b[8] } else { 0 };
    if second != 0 && !matches!(second, b'A'..=b'I' | b'W') {
        return None;
    }
    let mut s = 0u32;
    for (i, &x) in b[..7].iter().enumerate() {
        s += u32::from(x - b'0') * (8 - i as u32);
    }
    if second != 0 {
        s += 9 * if second == b'W' {
            0
        } else {
            u32::from(second - b'A' + 1)
        };
    }
    (b"WABCDEFGHIJKLMNOPQRSTUV"[(s % 23) as usize] == b[7]).then_some(span)
}

/// Spain: a DNI (8 digits and a letter), a NIE (X/Y/Z, 7 digits, a letter),
/// a K/L/M number (7 digits, a letter), or a CIF (entity letter, 7 digits and
/// a control digit or letter, depending on the entity type).
fn valid_es(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let raw = input.get(span.clone())?.as_bytes();
    let mut b = raw.get(2..)?;
    b = b.strip_prefix(b" ").unwrap_or(b);
    if b.len() != 9 || !b[1..8].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let c = b[0];
    let mid = &b[1..8];
    let last = b[8];
    const L: &[u8] = b"TRWAGMYFPDXBNJZSQVHLCKE";
    let num = |xs: &[u8]| {
        xs.iter().try_fold(0u64, |n, x| {
            Some(n * 10 + u64::from(x.checked_sub(b'0').filter(|d| *d <= 9)?))
        })
    };
    let valid = match c {
        b'0'..=b'9' => num(&b[..8]).is_some_and(|n| L[(n % 23) as usize] == last),
        b'X' | b'Y' | b'Z' => {
            let lead = match c {
                b'X' => 0u64,
                b'Y' => 1u64,
                _ => 2u64,
            };
            let n = lead * 10_000_000 + num(mid)?;
            L[(n % 23) as usize] == last
        }
        b'K' | b'L' | b'M' => L[(num(mid)? % 23) as usize] == last,
        _ if b"ABCDEFGHJNPQRSUVW".contains(&c) => {
            let (mut even, mut odd) = (0u32, 0u32);
            for (i, &x) in mid.iter().enumerate() {
                let d = u32::from(x - b'0');
                if [1, 3, 5].contains(&i) {
                    even += d
                } else {
                    let v = 2 * d;
                    odd += v / 10 + v % 10;
                }
            }
            let ctl = (10 - (even + odd) % 10) % 10;
            let digit = b'0' + ctl as u8;
            let letter = b"JABCDEFGHI"[ctl as usize];
            if b"ABEH".contains(&c) {
                last == digit
            } else if b"KPQSNW".contains(&c) {
                last == letter
            } else {
                last == digit || last == letter
            }
        }
        _ => false,
    };
    valid.then_some(span)
}

/// Greece: weights 256,128,...,2 on the first 8 digits; the check digit is
/// `sum mod 11 mod 10`.
fn valid_el(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<9>(input, &span)?;
    let weights: [u32; 8] = std::array::from_fn(|i| 256 >> i);
    (weighted_sum(&d[..8], &weights) % 11 % 10 == u32::from(d[8])).then_some(span)
}

/// Czechia (8-digit legal entities): weights 8..2 on the first 7 digits;
/// `(11 - sum mod 11) mod 10` is the check digit.
fn valid_cz(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let check = (11 - weighted_sum(&d[..7], &[8, 7, 6, 5, 4, 3, 2]) % 11) % 10;
    (check == u32::from(d[7])).then_some(span)
}

/// Hungary: weights 9,7,3,1,9,7,3 on the first 7 digits;
/// `(10 - sum mod 10) mod 10` is the check digit.
fn valid_hu(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let check = (10 - weighted_sum(&d[..7], &[9, 7, 3, 1, 9, 7, 3]) % 10) % 10;
    (check == u32::from(d[7])).then_some(span)
}

/// Romania: 6 to 10 digits. Weights 7,5,3,2,1,7,5,3,2 are aligned from the left
/// of the 9-digit body, so short numbers use the tail of the sequence; the
/// check digit is `(sum × 10) mod 11 mod 10`.
fn valid_ro(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let (d, n) = vat_digits_var::<10>(input, &span)?;
    if !(6..=10).contains(&n) {
        return None;
    }
    const WEIGHTS: [u32; 9] = [7, 5, 3, 2, 1, 7, 5, 3, 2];
    let body = &d[..n - 1];
    let sum = weighted_sum(body, &WEIGHTS[9 - body.len()..]);
    ((sum * 10) % 11 % 10 == u32::from(d[n - 1])).then_some(span)
}

/// Croatia: ISO 7064 MOD 11,10 over the first 10 digits.
fn valid_hr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<11>(input, &span)?;
    (iso7064_mod11_10(&d[..10]) == d[10]).then_some(span)
}

/// Slovakia: the 10 digits are divisible by 11 and the 3rd digit is 2, 3, 4,
/// 7, 8 or 9 (a legal-entity range).
fn valid_sk(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<10>(input, &span)?;
    let structure_ok = matches!(d[2], 2 | 3 | 4 | 7 | 8 | 9);
    (structure_ok && number(&d).is_multiple_of(11)).then_some(span)
}

/// Slovenia: weights 8..2 on the first 7 digits; `11 - sum mod 11` is the check
/// digit, 10 is written 0 and 11 is never issued.
fn valid_si(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let check = 11 - weighted_sum(&d[..7], &[8, 7, 6, 5, 4, 3, 2]) % 11;
    (check != 11 && check % 10 == u32::from(d[7])).then_some(span)
}

/// Bulgaria (9-digit legal entities): weights 1..8 on the first 8 digits modulo
/// 11; when that gives 10, weights 3..10 are tried instead.
fn valid_bg(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<9>(input, &span)?;
    let mut rem = weighted_sum(&d[..8], &[1, 2, 3, 4, 5, 6, 7, 8]) % 11;
    if rem == 10 {
        rem = weighted_sum(&d[..8], &[3, 4, 5, 6, 7, 8, 9, 10]) % 11;
    }
    (rem % 10 == u32::from(d[8])).then_some(span)
}

/// Estonia: weights 3,7,1 repeated on the first 8 digits;
/// `(10 - sum mod 10) mod 10` is the check digit.
fn valid_ee(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<9>(input, &span)?;
    let sum = weighted_sum(&d[..8], &[3, 7, 1, 3, 7, 1, 3, 7]);
    ((10 - sum % 10) % 10 == u32::from(d[8])).then_some(span)
}

/// Latvia (legal entities only, first digit above 3): weights
/// 9,1,4,8,3,10,2,5,7,6; the sum plus the check digit is 3 modulo 11.
fn valid_lv(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<11>(input, &span)?;
    if d[0] <= 3 {
        return None;
    }
    let sum = weighted_sum(&d[..10], &[9, 1, 4, 8, 3, 10, 2, 5, 7, 6]);
    ((sum + u32::from(d[10])) % 11 == 3).then_some(span)
}

/// Lithuania: 9 or 12 digits, the second-to-last always 1. Weights cycle
/// 1..9; when the remainder is 10 the cycle starts at 3 instead, and a second
/// 10 is written 0.
fn valid_lt(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let (d, n) = vat_digits_var::<12>(input, &span)?;
    if !matches!(n, 9 | 12) || d[n - 2] != 1 {
        return None;
    }
    let body = &d[..n - 1];
    let mut rem = weighted_sum_cyclic(body, 1) % 11;
    if rem == 10 {
        rem = weighted_sum_cyclic(body, 3) % 11;
    }
    (rem % 10 == u32::from(d[n - 1])).then_some(span)
}

/// Weights cycle over 1..=9 starting at `first` (1 or 3): 1,2,...,9,1,2,...
fn weighted_sum_cyclic(digits: &[u8], first: u32) -> u32 {
    digits
        .iter()
        .enumerate()
        .map(|(i, &x)| u32::from(x) * (((first - 1 + i as u32) % 9) + 1))
        .sum()
}

/// Malta: weights 3,4,6,7,8,9 on the first 6 digits; two check digits,
/// `37 - sum mod 37` (01 to 37).
fn valid_mt(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = vat_digits::<8>(input, &span)?;
    let check = 37 - weighted_sum(&d[..6], &[3, 4, 6, 7, 8, 9]) % 37;
    (check == 10 * u32::from(d[6]) + u32::from(d[7])).then_some(span)
}

/// Cyprus: 8 digits and a letter. The 1st, 3rd, 5th and 7th digit go through a
/// fixed table before they are summed; `mod 26` gives the letter, A = 0.
fn valid_cy(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    const ODD: [u32; 10] = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21];
    let d = vat_digits::<8>(input, &span)?;
    let letter = *input.get(span.clone())?.as_bytes().last()?;
    if !letter.is_ascii_uppercase() {
        return None;
    }
    let sum: u32 = d
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 0 {
                ODD[usize::from(x)]
            } else {
                u32::from(x)
            }
        })
        .sum();
    (b'A' + (sum % 26) as u8 == letter).then_some(span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Vault, resolve_overlaps};

    // Test vectors cross-checked with an independent Python implementation.
    const IBANS: &[&str] = &[
        "IT60X0542811101000000123456",
        "DE89370400440532013000",
        "GB82WEST12345698765432",
        "FR1420041010050500013M02606",
        "ES9121000418450200051332",
        "NO9386011117947",
        "SA0380000000608010167519",
        "AE070331234567890123456",
        "BR1800360305000010009795493C1",
        "TR330006100519786457841326",
        "KZ86125KZT5004100100",
        "UA213223130000026007233566001",
        "PK36SCBL0000001123456702",
        "MU17BOMM0101101030300200000MUR",
        "LC55HEMM000100010012001200023015",
        "RU0304452522540817810538091310419",
    ];
    const CF: &str = "RSSMRA85T10A562S";
    const CF_OMOCODE: &str = "RSSMRA85T10A56NH"; // last digit 2 -> N
    const CF_FULL_OMOCODE: &str = "RSSMRAURTMLARNNG"; // every digit replaced
    const PIVA: &str = "01234567897";
    const PIVA_2: &str = "12345678903";

    /// Deduplicated (category, text) pairs after overlap resolution.
    fn found(input: &str) -> Vec<(Category, &str)> {
        let det = EuGdprDetector::new().expect("built-in patterns must compile");
        resolve_overlaps(&det.detect(input))
            .iter()
            .map(|f| (f.category, &input[f.span.clone()]))
            .collect()
    }

    #[test]
    fn all_builtin_patterns_compile() {
        let det = EuGdprDetector::new().unwrap();
        assert_eq!(det.rules.len(), RULES.len());
    }

    // ----- IBAN -----

    #[test]
    fn valid_ibans_compact() {
        for iban in IBANS {
            let input = format!("pay to {iban}.");
            assert_eq!(found(&input), vec![(Category::Iban, *iban)], "{iban}");
        }
    }

    #[test]
    fn iban_printed_in_groups_of_four() {
        let input = "IBAN: IT60 X054 2811 1010 0000 0123 456 (Banca X)";
        assert_eq!(
            found(input),
            vec![(Category::Iban, "IT60 X054 2811 1010 0000 0123 456")]
        );
    }

    #[test]
    fn iban_trailing_word_is_trimmed() {
        let input = "IT60X0542811101000000123456 DATA";
        assert_eq!(
            found(input),
            vec![(Category::Iban, "IT60X0542811101000000123456")]
        );
    }

    #[test]
    fn iban_wrong_checksum_length_or_country_rejected() {
        assert!(found("IT60X0542811101000000123457").is_empty()); // check digits
        assert!(found("DE8937040044053201300").is_empty()); // DE needs 22
        assert!(found("XX89370400440532013000").is_empty()); // unknown country
        assert!(found("IT60X05428111010000001234567").is_empty()); // 28 chars glued
    }

    #[test]
    fn iban_check_digits_00_01_99_rejected_even_if_mod97_passes() {
        // Find an Italian BBAN whose correct check digits are 97: then "00"
        // gives the same remainder (97 = 0 mod 97) and passes the raw checksum.
        let bban = (0..100_000u32)
            .map(|n| format!("X0542811101{n:012}"))
            .find(|b| iban_mod97_ok(format!("IT97{b}").as_bytes()))
            .expect("some account number yields check digits 97");
        let valid = format!("IT97{bban}");
        let forged = format!("IT00{bban}");
        assert!(iban_mod97_ok(forged.as_bytes())); // the arithmetic trap is real
        assert_eq!(found(&valid), vec![(Category::Iban, valid.as_str())]);
        assert!(found(&forged).is_empty());
    }

    #[test]
    fn mod97_never_overflows_on_longest_iban() {
        // 34 chars of 'Z' -> 68 decimal digits once letters are expanded.
        assert!(!iban_mod97_ok(&[b'Z'; 34]));
    }

    // ----- Codice Fiscale -----

    #[test]
    fn valid_codice_fiscale_any_case() {
        assert_eq!(
            found(&format!("CF: {CF}")),
            vec![(Category::CodiceFiscale, CF)]
        );
        let lower = CF.to_lowercase();
        assert_eq!(
            found(&lower),
            vec![(Category::CodiceFiscale, lower.as_str())]
        );
    }

    #[test]
    fn omocodia_checksum_uses_letters_as_written() {
        assert_eq!(
            found(CF_OMOCODE),
            vec![(Category::CodiceFiscale, CF_OMOCODE)]
        );
        assert_eq!(
            found(CF_FULL_OMOCODE),
            vec![(Category::CodiceFiscale, CF_FULL_OMOCODE)]
        );
    }

    #[test]
    fn codice_fiscale_wrong_check_or_day_rejected() {
        assert!(found("RSSMRA85T10A562X").is_empty()); // wrong check letter
        // Day 32 with a *correct* check letter: only the date rule can reject it.
        let mut bad_day = b"RSSMRA85T32A562?".to_vec();
        bad_day[15] = cf_check_letter(&bad_day[..15]).unwrap();
        assert!(found(std::str::from_utf8(&bad_day).unwrap()).is_empty());
        // Women: day + 40 is valid.
        let mut woman = b"RSSMRA85T50A562?".to_vec();
        woman[15] = cf_check_letter(&woman[..15]).unwrap();
        assert_eq!(found(std::str::from_utf8(&woman).unwrap()).len(), 1);
    }

    #[test]
    fn codice_fiscale_invalid_month_letter_rejected() {
        // 'F' is not a month letter: rejected even with a correct check letter.
        let mut bad_month = b"RSSMRA85F10A562?".to_vec();
        bad_month[15] = cf_check_letter(&bad_month[..15]).unwrap();
        assert!(found(std::str::from_utf8(&bad_month).unwrap()).is_empty());
    }

    #[test]
    fn codice_fiscale_inside_a_longer_word_is_ignored() {
        assert!(found(&format!("X{CF}")).is_empty());
    }

    // ----- Partita IVA -----

    #[test]
    fn partita_iva_with_label_redacts_digits_only() {
        for input in [
            format!("P.IVA {PIVA}"),
            format!("p. iva: {PIVA}"),
            format!("Partita IVA n. {PIVA}"),
            format!("VAT number: IT{PIVA}"),
            format!("fornitore IT{PIVA}"),
        ] {
            assert_eq!(found(&input), vec![(Category::PartitaIva, PIVA)], "{input}");
        }
        assert_eq!(
            found(&format!("piva {PIVA_2}")),
            vec![(Category::PartitaIva, PIVA_2)]
        );
    }

    #[test]
    fn bare_eleven_digits_are_never_flagged() {
        // Valid checksum, but no label/prefix: could be any order ID.
        assert!(found(&format!("order {PIVA} shipped")).is_empty());
        assert!(found(&format!("it {PIVA}")).is_empty()); // lowercase English "it"
    }

    #[test]
    fn partita_iva_bad_checksum_or_all_zeros_rejected() {
        assert!(found("P.IVA 01234567890").is_empty());
        assert!(found("P.IVA 00000000000").is_empty()); // passes Luhn, but invalid
    }

    // ----- EU VAT -----

    /// Public example numbers, cross-checked with an independent implementation.
    const VATS: &[&str] = &[
        "DE136695976",    // Germany, MOD 11,10
        "FR40303265045",  // France, numeric key
        "NL004495445B01", // Netherlands, mod 11
        "NL000459302B10", // Netherlands, mod 97 (2020 scheme), fails mod 11
        "BE0428759497",   // Belgium
        "ATU13585627",    // Austria
        "PT501964843",    // Portugal
        "PL5261040828",   // Poland
        "DK13585628",     // Denmark
        "FI01120389",     // Finland
        "FI20774740",     // Finland
        "SE556012579001", // Sweden
        "LU20260743",     // Luxembourg
        "IE6388047V",     // Ireland
        "IE3668997OH",    // Ireland, with second letter
        "ESA28015865",    // Spain, CIF with control digit
        "ESB64717838",    // Spain, CIF
        "ESX1234567L",    // Spain, NIE
        "ES12345678Z",    // Spain, DNI
    ];

    #[test]
    fn eu_vat_found_with_and_without_space() {
        for vat in VATS {
            assert_eq!(found(&format!("VAT {vat}.")), vec![(Category::EuVat, *vat)]);
            let spaced = format!("{} {}", &vat[..2], &vat[2..]);
            assert_eq!(
                found(&format!("id: {spaced}")),
                vec![(Category::EuVat, spaced.as_str())]
            );
        }
    }

    #[test]
    fn eu_vat_wrong_check_digit_or_lowercase_rejected() {
        for bad in [
            "DE136695977",
            "FR41303265045",
            "NL004495446B01",
            "NL000459302B11",
            "BE0428759498",
            "ATU13585628",
            "PT501964844",
            "PL5261040829",
            "DK13585629",
            "FI01120388",
            "SE556012579101",
            "SE556012579002",
            "LU20260744",
            "IE6388047W",
            "IE3668997OI",
            "ESA28015866",
            "ESX1234567M",
            "ES12345678A",
        ] {
            assert!(found(bad).is_empty(), "{bad}");
        }
        for vat in VATS {
            assert!(found(&vat.to_lowercase()).is_empty(), "{vat}");
            assert!(found(&format!("X{vat}")).is_empty(), "{vat} inside a word");
        }
    }

    /// `(valid sample, the same with the last character changed)` pairs.
    /// Check digits cross-checked with an independent implementation.
    const NEW_VATS: &[(&str, &str)] = &[
        ("EL094259216", "EL094259217"),
        ("CZ25123891", "CZ25123892"),
        ("HU12892312", "HU12892313"),
        ("RO18547290", "RO18547291"),
        ("HR33392005961", "HR33392005962"),
        ("SK2022749619", "SK2022749610"),
        ("SI50223054", "SI50223055"),
        ("BG175074752", "BG175074753"),
        ("EE100931558", "EE100931559"),
        ("LV40003521600", "LV40003521601"),
        ("LT119511515", "LT119511516"),
        ("LT100001919017", "LT100001919018"),
        ("MT11679112", "MT11679113"),
        ("CY10259033P", "CY10259033Q"),
    ];

    #[test]
    fn new_eu_vat_found_with_and_without_space() {
        for (vat, _) in NEW_VATS {
            assert_eq!(
                found(&format!("VAT {vat}.")),
                vec![(Category::EuVat, *vat)],
                "{vat}"
            );
            // At most one space after the prefix; the whole thing is redacted.
            let spaced = format!("{} {}", &vat[..2], &vat[2..]);
            assert_eq!(
                found(&format!("id: {spaced}")),
                vec![(Category::EuVat, spaced.as_str())],
                "{vat}"
            );
            assert!(found(&format!("{}  {}", &vat[..2], &vat[2..])).is_empty());
        }
    }

    #[test]
    fn new_eu_vat_wrong_check_lowercase_or_longer_token_rejected() {
        for (vat, bad) in NEW_VATS {
            assert!(found(bad).is_empty(), "{bad}");
            assert!(found(&vat.to_lowercase()).is_empty(), "{vat} lowercase");
            assert!(found(&format!("X{vat}")).is_empty(), "{vat} inside a word");
            assert!(found(&format!("{vat}0")).is_empty(), "{vat} plus a digit");
        }
    }

    /// The remainders each country treats in its own way. The numbers come from
    /// an independent implementation of the published rules.
    #[test]
    fn eu_vat_special_remainders() {
        for vat in [
            "SI29774080",  // check 10 is written 0
            "MT12252037",  // remainder 0 gives 37
            "LT765402414", // second set of weights
            "LT539436110", // second set of weights, 10 is written 0
            "BG911748515", // second set of weights
            "RO729086",    // shortest accepted
        ] {
            assert_eq!(found(vat), vec![(Category::EuVat, vat)], "{vat}");
        }
        for vat in [
            "SI55672311",    // check 11 is never issued
            "MT15310700",    // 37, never 00
            "LV52262393760", // check 10 is never issued
            "SK0731224252",  // never starts with 0
        ] {
            assert!(found(vat).is_empty(), "{vat}");
        }
    }

    #[test]
    fn romania_requires_at_least_six_digits() {
        // Shorter numbers exist, but `RO12` and the like are too common.
        assert!(found("RO185473").is_empty()); // 6 digits, wrong check
        assert!(found("RO12").is_empty());
        assert!(found("RO12345").is_empty());
    }

    #[test]
    fn lithuania_requires_the_fixed_penultimate_digit() {
        // Same digits as the sample, but the second-to-last is not 1.
        assert!(found("LT119511525").is_empty());
        assert!(found("LT100001919027").is_empty());
    }

    #[test]
    fn latvia_requires_a_company_first_digit() {
        // Natural persons (first digit <= 3) are not legal entities.
        assert!(found("LV30003521600").is_empty());
    }

    // ----- end to end -----

    #[test]
    fn invoice_round_trip_with_vault() {
        let input = format!(
            "Fattura 2026/118\nCliente: Mario Rossi, CF {CF}\nFornitore P.IVA {PIVA}\n\
             Bonifico su IT60 X054 2811 1010 0000 0123 456 entro il 30/12.\n"
        );
        let det = EuGdprDetector::new().unwrap();
        let mut vault = Vault::new();
        let scrubbed = vault.scrub(&input, &det.detect(&input)).unwrap();
        assert_eq!(
            scrubbed,
            "Fattura 2026/118\nCliente: Mario Rossi, CF [CODICE_FISCALE_1]\n\
             Fornitore P.IVA [PARTITA_IVA_1]\nBonifico su [IBAN_1] entro il 30/12.\n"
        );
        assert_eq!(vault.rehydrate(&scrubbed).unwrap(), input);
    }
}
