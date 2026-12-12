//! National identity, social-security and tax numbers from Europe, the
//! Americas, Asia and Australia, all confirmed by their national check.
//!
//! Distinctive shapes (SSN, NINO, HETU, AHV, UID, CPF, CNPJ, VAT) are found on
//! their own; the other numbers are found only after a label or in a field of
//! that name, because about one random number in ten passes their check.

use std::ops::Range;

use aho_corasick::AhoCorasick;

use super::pii::{is_word, luhn};
use super::rules::{RuleSet, RuleSpec, char_before};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

/// Shapes distinctive enough to be found anywhere.
const RULES: &[RuleSpec] = &[
    // Spain: DNI and NIE.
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
    // France: NIR.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[12] ?[0-9]{2} ?[0-9]{2} ?(?:[0-9]{2}|2[AB]) ?[0-9]{3} ?[0-9]{3} ?[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_fr),
    },
    // United States: SSN.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b",
        capture_group: None,
        validate: Some(valid_ssn),
    },
    // United Kingdom: National Insurance number.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[A-Z]{2} ?[0-9]{2} ?[0-9]{2} ?[0-9]{2} ?[A-D]\b",
        capture_group: None,
        validate: Some(valid_nino),
    },
    // United Kingdom: VAT.
    RuleSpec {
        category: Category::TaxId,
        pattern: r"\b(?:GB|XI)[-. ]?[0-9]{3}[-. ]?[0-9]{4}[-. ]?[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_gb_vat),
    },
    // Belgium: national number.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[0-9]{2}\.[0-9]{2}\.[0-9]{2}-[0-9]{3}\.[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_be_niss),
    },
    // Switzerland: AHV/AVS.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b756[. ]?[0-9]{4}[. ]?[0-9]{4}[. ]?[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_ch_ahv),
    },
    // Switzerland: UID.
    RuleSpec {
        category: Category::TaxId,
        pattern: r"\bCHE[-. ]?[0-9]{3}[-. ]?[0-9]{3}[-. ]?[0-9]{3}\b",
        capture_group: None,
        validate: Some(valid_ch_uid),
    },
    // Finland: HETU.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[0-9]{6}[-+A-FU-Y][0-9]{3}[0-9A-FHJKLMNPRSTUVWXY]\b",
        capture_group: None,
        validate: Some(valid_fi_hetu),
    },
    // Brazil: CPF.
    RuleSpec {
        category: Category::NationalId,
        pattern: r"\b[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_cpf),
    },
    // Brazil: CNPJ.
    RuleSpec {
        category: Category::TaxId,
        pattern: r"\b[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-[0-9]{2}\b",
        capture_group: None,
        validate: Some(valid_cnpj),
    },
];

/// Plain digits: only after a label. Lines without one of `LABEL_KEYWORDS`
/// don't get here: case-insensitive Unicode patterns are slow.
const LABELLED_RULES: &[RuleSpec] = &[
    // United States: SSN.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:SSN|social[ _-]?security(?:[ _-]?(?:number|no|nr))?)[ \t:.#="'\\]{0,6}([0-9]{3}[- ]?[0-9]{2}[- ]?[0-9]{4})\b"#,
        capture_group: Some(1),
        validate: Some(valid_ssn),
    },
    // Canada: SIN. The acronyms are also words: uppercase only.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"\b(?:SIN|NAS)[ \t:.#="'\\]{0,6}([0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{3})\b"#,
        capture_group: Some(1),
        validate: Some(valid_sin),
    },
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\bsocial[ _-]?insurance(?:[ _-]?(?:number|no|nr))?[ \t:.#="'\\]{0,6}([0-9]{3}[ -]?[0-9]{3}[ -]?[0-9]{3})\b"#,
        capture_group: Some(1),
        validate: Some(valid_sin),
    },
    // United Kingdom: NHS number.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\bNHS(?:[ _-]?(?:number|no|nr))?[ \t:.#="'\\]{0,6}([0-9]{3} ?[0-9]{3} ?[0-9]{4})\b"#,
        capture_group: Some(1),
        validate: Some(valid_nhs),
    },
    // Ireland: PPS.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:PPSN|PPS)(?:[ _-]?(?:number|no|nr))?[ \t:.#="'\\]{0,6}([0-9]{7}[A-W][A-W]?)\b"#,
        capture_group: Some(1),
        validate: Some(valid_ie_pps),
    },
    // Portugal: NIF (the Spanish NIF is a DNI, found above).
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:NIF|contribuinte)[ \t:.#="'\\]{0,6}([0-9]{9})\b"#,
        capture_group: Some(1),
        validate: Some(valid_pt_nif),
    },
    // Belgium: national number.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:NISS|INSZ|rijksregisternummer|registre[ _-]?national)[ \t:.#="'\\]{0,6}([0-9]{6}[-. ]?[0-9]{3}[-. ]?[0-9]{2})\b"#,
        capture_group: Some(1),
        validate: Some(valid_be_niss),
    },
    // Austria: SVNR.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:SVNR|Sozialversicherungsnummer)[ \t:.#="'\\]{0,6}((?:[0-9] ?){9}[0-9])\b"#,
        capture_group: Some(1),
        validate: Some(valid_at_svnr),
    },
    // Poland: PESEL.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\bPESEL[ \t:.#="'\\]{0,6}([0-9]{11})\b"#,
        capture_group: Some(1),
        validate: Some(valid_pesel),
    },
    // Sweden: personnummer.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:personnummer|pnr)[ \t:.#="'\\]{0,6}([0-9]{8}[-+]?[0-9]{4}|[0-9]{6}[-+]?[0-9]{4})\b"#,
        capture_group: Some(1),
        validate: Some(valid_se_personnummer),
    },
    // Denmark: CPR.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"\bCPR[ \t:.#="'\\]{0,6}([0-9]{6}[- ]?[0-9]{4})\b"#,
        capture_group: Some(1),
        validate: Some(valid_dk_cpr),
    },
    // Norway: fødselsnummer.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:fødselsnummer|fodselsnummer|fnr)[ \t:.#="'\\]{0,6}([0-9]{11})\b"#,
        capture_group: Some(1),
        validate: Some(valid_no_fnr),
    },
    // Brazil: CPF.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\bCPF[ \t:.#="'\\]{0,6}([0-9]{3}[.]?[0-9]{3}[.]?[0-9]{3}-?[0-9]{2})\b"#,
        capture_group: Some(1),
        validate: Some(valid_cpf),
    },
    // Brazil: CNPJ.
    RuleSpec {
        category: Category::TaxId,
        pattern: r#"(?i)\bCNPJ[ \t:.#="'\\]{0,6}([0-9A-Z]{2}[./-]?[0-9A-Z]{3}[./-]?[0-9A-Z]{3}[./-]?[0-9A-Z]{4}-?[0-9]{2})\b"#,
        capture_group: Some(1),
        validate: Some(valid_cnpj),
    },
    // India: Aadhaar.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:Aadhaar|UIDAI)(?:[ _-]?(?:number|no|nr))?[ \t:.#="'\\]{0,6}([0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4})\b"#,
        capture_group: Some(1),
        validate: Some(valid_aadhaar),
    },
    // Australia: TFN.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:TFN|tax[ _-]?file[ _-]?number)[ \t:.#="'\\]{0,6}([0-9]{3} ?[0-9]{3} ?[0-9]{3})\b"#,
        capture_group: Some(1),
        validate: Some(valid_tfn),
    },
    // Australia: ABN.
    RuleSpec {
        category: Category::TaxId,
        pattern: r#"\bABN[ \t:.#="'\\]{0,6}([0-9]{2} ?[0-9]{3} ?[0-9]{3} ?[0-9]{3})\b"#,
        capture_group: Some(1),
        validate: Some(valid_abn),
    },
    // Netherlands: BSN.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:BSN|burgerservicenummer|sofinummer)[ \t:.#="'\\]{0,6}([0-9]{9})\b"#,
        capture_group: Some(1),
        validate: Some(valid_bsn),
    },
    // Germany: Steuer-ID.
    RuleSpec {
        category: Category::NationalId,
        pattern: r#"(?i)\b(?:steuer[- ]?id(?:nr|entifikationsnummer)?|idnr)[ \t:.#="'\\]{0,6}((?:[0-9] ?){10}[0-9])\b"#,
        capture_group: Some(1),
        validate: Some(valid_de),
    },
];

/// Each label starts with one of these. Matching ignores case for ASCII only, so
/// `Ø` needs an entry of its own.
const LABEL_KEYWORDS: &[&str] = &[
    "SSN",
    "social",
    "SIN",
    "NAS",
    "NHS",
    "PPS",
    "NIF",
    "contribuinte",
    "NISS",
    "INSZ",
    "rijksregisternummer",
    "registre",
    "SVNR",
    "sozialversicherungsnummer",
    "PESEL",
    "personnummer",
    "pnr",
    "CPR",
    "fødselsnummer",
    "FØDSELSNUMMER",
    "fodselsnummer",
    "fnr",
    "CPF",
    "CNPJ",
    "Aadhaar",
    "UIDAI",
    "TFN",
    "tax",
    "ABN",
    "BSN",
    "burgerservicenummer",
    "sofinummer",
    "steuer",
    "idnr",
];

/// Finds identity and tax numbers only when their national checksum validates.
pub struct NationalIdDetector {
    rules: RuleSet,
    label_keywords: AhoCorasick,
    labelled: RuleSet,
}

impl NationalIdDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            rules: RuleSet::new(RULES)?,
            label_keywords: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(LABEL_KEYWORDS)?,
            labelled: RuleSet::new(LABELLED_RULES)?,
        })
    }
}

impl NationalIdDetector {
    /// A keyword at the start of a word: `apps` and `manifest` contain `PPS` and
    /// `NIF`, and would send most log lines to the slow rules.
    fn has_label(&self, input: &str) -> bool {
        self.label_keywords
            .find_iter(input)
            .any(|m| !char_before(input, m.start()).is_some_and(is_word))
    }
}

impl Detector for NationalIdDetector {
    fn name(&self) -> &'static str {
        "national_id"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        let mut findings = self.rules.detect(input);
        if self.has_label(input) {
            findings.extend(self.labelled.detect(input));
        }
        findings
    }
}

/// Part of a decimal number: `2021-01-02T03:04:05.12345678Z`, `129746337890625.0`.
fn is_decimal(input: &str, span: &Range<usize>) -> bool {
    let bytes = input.as_bytes();
    let digit = |i: Option<usize>| i.and_then(|i| bytes.get(i)).is_some_and(u8::is_ascii_digit);
    let dot = |i: Option<usize>| i.and_then(|i| bytes.get(i)) == Some(&b'.');
    (dot(span.start.checked_sub(1)) && digit(span.start.checked_sub(2)))
        || (dot(Some(span.end)) && digit(Some(span.end + 1)))
}

/// Exactly `N` digits, printed separators skipped. On the stack: no copy of
/// the number is left on the heap. `None` on any other character.
fn digits<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let mut n = 0;
    for b in value.bytes() {
        match b {
            b'0'..=b'9' => {
                *out.get_mut(n)? = b - b'0';
                n += 1;
            }
            b' ' | b'-' | b'.' | b'/' | b'+' => {}
            _ => return None,
        }
    }
    (n == N).then_some(out)
}

fn number(digits: &[u8]) -> u64 {
    digits.iter().fold(0, |n, &d| n * 10 + u64::from(d))
}

fn valid_date(year: u32, month: u32, day: u32) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// A YYMMDD date: a two-digit year may mean the 1900s or the 2000s.
fn date_yy(yy: u32, month: u32, day: u32) -> bool {
    valid_date(1900 + yy, month, day) || valid_date(2000 + yy, month, day)
}

fn pair(digits: &[u8]) -> u32 {
    u32::from(digits[0]) * 10 + u32::from(digits[1])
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

/// United States: the area is never 000, 666 or 9xx; the group is never 00
/// and the serial is never 0000.
pub(crate) fn valid_ssn(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<9>(input.get(span.clone())?)?;
    let area = u32::from(d[0]) * 100 + u32::from(d[1]) * 10 + u32::from(d[2]);
    let group = u32::from(d[3]) * 10 + u32::from(d[4]);
    let serial = number(&d[5..]);
    let ok = area != 0 && area != 666 && area < 900 && group != 0 && serial != 0;
    (ok && !is_decimal(input, &span)).then_some(span)
}

/// Canada: Luhn over 9 digits, and the first digit is never 0 or 8.
pub(crate) fn valid_sin(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<9>(input.get(span.clone())?)?;
    if d[0] == 0 || d[0] == 8 {
        return None;
    }
    luhn(&d).then_some(span)
}

/// United Kingdom NINO: two prefix letters, six digits, a suffix A..D.
pub(crate) fn valid_nino(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut buf = [0u8; 9];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes() {
        if b != b' ' {
            *buf.get_mut(n)? = b;
            n += 1;
        }
    }
    if n != 9 {
        return None;
    }
    // The second letter is never O; the first one can be.
    const LETTERS: &[u8] = b"ABCEGHJKLMNPRSTWXYZ";
    let first = buf[0];
    let second = buf[1];
    if !(first == b'O' || LETTERS.contains(&first)) || !LETTERS.contains(&second) {
        return None;
    }
    let bad_prefix = matches!(
        (first, second),
        (b'B', b'G')
            | (b'G', b'B')
            | (b'N', b'K')
            | (b'K', b'N')
            | (b'T', b'N')
            | (b'N', b'T')
            | (b'Z', b'Z')
    );
    if bad_prefix || !buf[2..8].iter().all(u8::is_ascii_digit) {
        return None;
    }
    matches!(buf[8], b'A'..=b'D').then_some(span)
}

/// United Kingdom NHS number: weights 10..2, mod 11; a remainder of 1 is invalid.
pub(crate) fn valid_nhs(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<10>(input.get(span.clone())?)?;
    let sum: u32 = d[..9]
        .iter()
        .zip((2..=10u32).rev())
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let check = match 11 - sum % 11 {
        11 => 0,
        c => c,
    };
    (check < 10 && check == u32::from(d[9])).then_some(span)
}

/// United Kingdom VAT: `GB`/`XI` and nine digits, mod 97. Numbers issued since
/// 2010 are offset by 55.
pub(crate) fn valid_gb_vat(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(span.clone())?;
    let body = value
        .strip_prefix("GB")
        .or_else(|| value.strip_prefix("XI"))?;
    let d = digits::<9>(body)?;
    let sum: u32 = d[..7]
        .iter()
        .zip([8, 7, 6, 5, 4, 3, 2])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let tail = 10 * u32::from(d[7]) + u32::from(d[8]);
    let total = sum + tail;
    (total.is_multiple_of(97) || (total + 55).is_multiple_of(97)).then_some(span)
}

/// Ireland: weights 8..2 and, in the old shape, 9 × the second letter;
/// mod 23 selects the check letter.
pub(crate) fn valid_ie_pps(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut buf = [0u8; 9];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes() {
        if b != b' ' {
            *buf.get_mut(n)? = b;
            n += 1;
        }
    }
    if !(8..=9).contains(&n) || !buf[..7].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let check = buf[7];
    if !(b'A'..=b'W').contains(&check) {
        return None;
    }
    let mut sum: u32 = buf[..7]
        .iter()
        .zip([8, 7, 6, 5, 4, 3, 2])
        .map(|(&x, w)| u32::from(x - b'0') * w)
        .sum();
    if n == 9 {
        if !(b'A'..=b'W').contains(&buf[8]) {
            return None;
        }
        sum += 9 * u32::from(buf[8] - b'A' + 1);
    }
    (b"WABCDEFGHIJKLMNOPQRSTUV"[(sum % 23) as usize] == check).then_some(span)
}

/// Portugal: weights 9..2 on the first 8 digits; 10 and 11 mean 0.
pub(crate) fn valid_pt_nif(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<9>(input.get(span.clone())?)?;
    let sum: u32 = d[..8]
        .iter()
        .zip((2..=9u32).rev())
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let check = match 11 - sum % 11 {
        10 | 11 => 0,
        c => c,
    };
    (check == u32::from(d[8]) && !is_decimal(input, &span)).then_some(span)
}

/// Belgium: 97 - (first 9 digits mod 97), for people born before or after 2000.
pub(crate) fn valid_be_niss(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<11>(input.get(span.clone())?)?;
    let n = number(&d[..9]);
    let check = number(&d[9..]);
    let ok = check == 97 - n % 97 || check == 97 - (2_000_000_000 + n) % 97;
    (ok && !is_decimal(input, &span)).then_some(span)
}

/// Austria: the fourth digit is the sum of the others weighted
/// 3,7,9,5,8,4,2,1,6, mod 11.
pub(crate) fn valid_at_svnr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<10>(input.get(span.clone())?)?;
    let sum: u32 = d
        .iter()
        .zip([3, 7, 9, 0, 5, 8, 4, 2, 1, 6])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    (sum % 11 == u32::from(d[3])).then_some(span)
}

/// Switzerland AHV/AVS: EAN-13 check over the first 12 digits.
pub(crate) fn valid_ch_ahv(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<13>(input.get(span.clone())?)?;
    if d[0] != 7 || d[1] != 5 || d[2] != 6 {
        return None;
    }
    let sum: u32 = d[..12]
        .iter()
        .enumerate()
        .map(|(i, &x)| u32::from(x) * if i % 2 == 0 { 1 } else { 3 })
        .sum();
    ((10 - sum % 10) % 10 == u32::from(d[12]) && !is_decimal(input, &span)).then_some(span)
}

/// Switzerland UID: weights 5,4,3,2,7,6,5,4; 11 means 0 and 10 is never issued.
pub(crate) fn valid_ch_uid(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let body = input.get(span.clone())?.strip_prefix("CHE")?;
    let d = digits::<9>(body)?;
    let sum: u32 = d[..8]
        .iter()
        .zip([5, 4, 3, 2, 7, 6, 5, 4])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    let check = match 11 - sum % 11 {
        11 => 0,
        c => c,
    };
    (check == u32::from(d[8])).then_some(span)
}

/// Poland: weights 1,3,7,9, mod 10, plus a real date with the PESEL
/// month offsets for the 1800s, 2000s, 2100s and 2200s.
pub(crate) fn valid_pesel(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<11>(input.get(span.clone())?)?;
    let yy = pair(&d[..2]);
    let mut mm = pair(&d[2..4]);
    let dd = pair(&d[4..6]);
    let century = match mm {
        1..=12 => 1900,
        21..=32 => {
            mm -= 20;
            2000
        }
        41..=52 => {
            mm -= 40;
            2100
        }
        61..=72 => {
            mm -= 60;
            2200
        }
        81..=92 => {
            mm -= 80;
            1800
        }
        _ => return None,
    };
    if !valid_date(century + yy, mm, dd) {
        return None;
    }
    let sum: u32 = d[..10]
        .iter()
        .zip([1, 3, 7, 9, 1, 3, 7, 9, 1, 3])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    ((10 - sum % 10) % 10 == u32::from(d[10]) && !is_decimal(input, &span)).then_some(span)
}

/// Sweden: Luhn over the ten digits and a real date; 12-digit numbers carry
/// their own century.
pub(crate) fn valid_se_personnummer(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut d = [0u8; 12];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes() {
        match b {
            b'0'..=b'9' => {
                *d.get_mut(n)? = b - b'0';
                n += 1;
            }
            b' ' | b'-' | b'+' => {}
            _ => return None,
        }
    }
    let (date_ok, number) = match n {
        10 => (
            date_yy(pair(&d[..2]), pair(&d[2..4]), pair(&d[4..6])),
            &d[..10],
        ),
        12 => (
            valid_date(
                u32::from(d[0]) * 1000
                    + u32::from(d[1]) * 100
                    + u32::from(d[2]) * 10
                    + u32::from(d[3]),
                pair(&d[4..6]),
                pair(&d[6..8]),
            ),
            &d[2..12],
        ),
        _ => return None,
    };
    (date_ok && luhn(number) && !is_decimal(input, &span)).then_some(span)
}

/// Denmark: only the date is checked; the check digit was dropped in 2007.
pub(crate) fn valid_dk_cpr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<10>(input.get(span.clone())?)?;
    let ok = date_yy(pair(&d[4..6]), pair(&d[2..4]), pair(&d[..2]));
    (ok && !is_decimal(input, &span)).then_some(span)
}

/// Finland: the nine-digit number mod 31 indexes the check character. The
/// separator also tells the century: `+` 1800s, `-` and `U` to `Y` 1900s, `A` to
/// `F` 2000s.
pub(crate) fn valid_fi_hetu(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(span.clone())?;
    let b = value.as_bytes();
    if b.len() != 11 {
        return None;
    }
    let century = match b[6] {
        b'+' => 1800,
        b'-' | b'U'..=b'Y' => 1900,
        b'A'..=b'F' => 2000,
        _ => return None,
    };
    if !b[..6].iter().all(u8::is_ascii_digit) || !b[7..10].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let month = pair(&[b[2] - b'0', b[3] - b'0']);
    let day = pair(&[b[0] - b'0', b[1] - b'0']);
    if !valid_date(century + pair(&[b[4] - b'0', b[5] - b'0']), month, day) {
        return None;
    }
    let mut number = [0u8; 9];
    for (dst, src) in number.iter_mut().zip(&b[..6]) {
        *dst = src - b'0';
    }
    for (dst, src) in number[6..].iter_mut().zip(&b[7..10]) {
        *dst = src - b'0';
    }
    let check = b"0123456789ABCDEFHJKLMNPRSTUVWXY"[(self::number(&number) % 31) as usize];
    (check == b[10]).then_some(span)
}

/// Norway: two mod 11 check digits; a remainder of 10 makes the number invalid.
fn no_check_digit(digits: &[u8], weights: &[u32]) -> Option<u8> {
    let sum: u32 = digits
        .iter()
        .zip(weights)
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    match 11 - sum % 11 {
        11 => Some(0),
        10 => None,
        c => Some(c as u8),
    }
}

/// Norway: two check digits over the first nine and ten digits.
pub(crate) fn valid_no_fnr(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<11>(input.get(span.clone())?)?;
    let first = no_check_digit(&d[..9], &[3, 7, 6, 1, 8, 9, 4, 5, 2])?;
    let second = no_check_digit(&d[..10], &[5, 4, 3, 2, 7, 6, 5, 4, 3, 2])?;
    (first == d[9] && second == d[10] && !is_decimal(input, &span)).then_some(span)
}

/// One mod 11 check digit: 0 when the remainder is below 2.
fn mod11_check(body: &[u8], weights: &[u32]) -> u8 {
    let sum: u32 = body
        .iter()
        .zip(weights)
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    match sum % 11 {
        r if r < 2 => 0,
        r => (11 - r) as u8,
    }
}

/// Brazil CPF: two mod 11 digits; a number made of one repeated digit is invalid.
pub(crate) fn valid_cpf(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<11>(input.get(span.clone())?)?;
    if d.iter().all(|&x| x == d[0]) {
        return None;
    }
    let first = mod11_check(&d[..9], &[10, 9, 8, 7, 6, 5, 4, 3, 2]);
    let second = mod11_check(&d[..10], &[11, 10, 9, 8, 7, 6, 5, 4, 3, 2]);
    (first == d[9] && second == d[10] && !is_decimal(input, &span)).then_some(span)
}

/// Brazil CNPJ: two mod 11 digits. Since July 2026 the first 12 characters
/// may be letters; each counts as its ASCII code minus 48.
pub(crate) fn valid_cnpj(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut d = [0u8; 14];
    let mut n = 0;
    for b in input.get(span.clone())?.bytes() {
        let value = match b {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'Z' => b - b'A' + 17,
            b' ' | b'.' | b'/' | b'-' => continue,
            _ => return None,
        };
        *d.get_mut(n)? = value;
        n += 1;
    }
    if n != 14 {
        return None;
    }
    let first = mod11_check(&d[..12], &[5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]);
    let second = mod11_check(&d[..13], &[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]);
    (first == d[12] && second == d[13] && !is_decimal(input, &span)).then_some(span)
}

/// Verhoeff multiplication and permutation tables.
const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

fn verhoeff(digits: &[u8]) -> u8 {
    let mut check = 0u8;
    for (i, &x) in digits.iter().rev().enumerate() {
        check = VERHOEFF_D[usize::from(check)][usize::from(VERHOEFF_P[i % 8][usize::from(x)])];
    }
    check
}

/// India Aadhaar: 12 digits, first digit 2..9, Verhoeff check.
pub(crate) fn valid_aadhaar(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<12>(input.get(span.clone())?)?;
    ((2..=9).contains(&d[0]) && verhoeff(&d) == 0).then_some(span)
}

/// Australia TFN: weights 1,4,3,7,5,8,6,9,10; the sum is a multiple of 11.
pub(crate) fn valid_tfn(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let d = digits::<9>(input.get(span.clone())?)?;
    let sum: u32 = d
        .iter()
        .zip([1, 4, 3, 7, 5, 8, 6, 9, 10])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    sum.is_multiple_of(11).then_some(span)
}

/// Australia ABN: subtract 1 from the first digit, then weights
/// 10,1,3,5,7,9,11,13,15,17,19; the sum is a multiple of 89.
pub(crate) fn valid_abn(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let mut d = digits::<11>(input.get(span.clone())?)?;
    if d[0] == 0 {
        return None;
    }
    d[0] -= 1;
    let sum: u32 = d
        .iter()
        .zip([10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19])
        .map(|(&x, w)| u32::from(x) * w)
        .sum();
    (sum.is_multiple_of(89) && !is_decimal(input, &span)).then_some(span)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::resolve_overlaps;

    /// Every sample from the specification, printed as it is found in the
    /// wild: some carry a label, the distinctive shapes stand alone.
    const SAMPLES: &[&str] = &[
        "536-90-4399",
        "130 692 544",
        "AB 12 34 56 C",
        "943 476 5919",
        "GB 980 7806 84",
        "1234567T",
        "1234567FA",
        "123456789",
        "85.07.30-033.28",
        "1237010180",
        "756.9217.0769.85",
        "CHE-116.281.710",
        "44051401359",
        "811218-9876",
        "131052-308T",
        "01010750160",
        "529.982.247-25",
        "11.222.333/0001-81",
        "12.ABC.345/01DE-35",
        "2341 2341 2346",
        "123 456 782",
        "51 824 753 556",
    ];

    /// Deduplicated (text) findings, as the pipeline sees them.
    fn found(input: &str) -> Vec<&str> {
        let detector = NationalIdDetector::new().unwrap();
        resolve_overlaps(&detector.detect(input))
            .iter()
            .map(|f| &input[f.span.clone()])
            .collect()
    }

    fn found_with_category(input: &str) -> Vec<(Category, &str)> {
        let detector = NationalIdDetector::new().unwrap();
        resolve_overlaps(&detector.detect(input))
            .iter()
            .map(|f| (f.category, &input[f.span.clone()]))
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
            // Own shapes.
            ("id 536-90-4399.", "536-90-4399"),
            ("ref AB 12 34 56 C.", "AB 12 34 56 C"),
            ("ref AB123456C.", "AB123456C"),
            ("VAT GB 980 7806 84", "GB 980 7806 84"),
            ("VAT GB980780684", "GB980780684"),
            ("VAT XI980780684", "XI980780684"),
            ("code 85.07.30-033.28", "85.07.30-033.28"),
            ("756.9217.0769.85", "756.9217.0769.85"),
            ("7569217076985", "7569217076985"),
            ("CHE-116.281.710", "CHE-116.281.710"),
            ("131052-308T", "131052-308T"),
            ("529.982.247-25", "529.982.247-25"),
            ("11.222.333/0001-81", "11.222.333/0001-81"),
            ("12.ABC.345/01DE-35", "12.ABC.345/01DE-35"),
            // Labelled numbers.
            ("SSN 536904399", "536904399"),
            ("SSN 536-90-4399", "536-90-4399"),
            ("social security 536-90-4399", "536-90-4399"),
            ("SIN 130 692 544", "130 692 544"),
            ("NAS 130 692 544", "130 692 544"),
            ("social insurance 130692544", "130692544"),
            ("NHS 943 476 5919", "943 476 5919"),
            ("PPS 1234567T", "1234567T"),
            ("PPSN: 1234567FA", "1234567FA"),
            ("NIF 123456789", "123456789"),
            ("contribuinte 123456789", "123456789"),
            ("NISS 85073003328", "85073003328"),
            ("SVNR 1237010180", "1237010180"),
            ("PESEL 44051401359", "44051401359"),
            ("personnummer 811218-9876", "811218-9876"),
            ("pnr 8112189876", "8112189876"),
            ("CPR 010170-1234", "010170-1234"),
            ("fødselsnummer 01010750160", "01010750160"),
            ("fodselsnummer 01010750160", "01010750160"),
            ("fnr 01010750160", "01010750160"),
            ("CPF 52998224725", "52998224725"),
            ("CNPJ 11222333000181", "11222333000181"),
            ("Aadhaar 2341 2341 2346", "2341 2341 2346"),
            ("UIDAI: 234123412346", "234123412346"),
            ("TFN 123 456 782", "123 456 782"),
            ("tax file number 123456782", "123456782"),
            ("ABN 51 824 753 556", "51 824 753 556"),
        ] {
            assert_eq!(found(input), [number], "{input}");
        }
    }

    #[test]
    fn tax_ids_use_the_tax_id_category() {
        for (input, number) in [
            ("VAT GB 980 7806 84", "GB 980 7806 84"),
            ("CHE-116.281.710", "CHE-116.281.710"),
            ("11.222.333/0001-81", "11.222.333/0001-81"),
            ("ABN 51 824 753 556", "51 824 753 556"),
        ] {
            assert_eq!(
                found_with_category(input),
                [(Category::TaxId, number)],
                "{input}"
            );
        }
    }

    #[test]
    fn wrong_check_digits_are_rejected() {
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
            // US SSN: forbidden area and group, zero serial.
            "SSN 000904399",
            "SSN 666904399",
            "SSN 900904399",
            "SSN 536004399",
            "SSN 536900000",
            // Canada SIN.
            "SIN 130 692 545",
            "SIN 030 692 544",
            "SIN 830 692 544",
            // GB NINO and NHS.
            "AB 12 34 56 E",
            "DQ 12 34 56 C",
            "GB 12 34 56 C",
            "NHS 943 476 5918",
            // GB VAT.
            "GB980780685",
            "XI980780685",
            // Ireland PPS.
            "PPS 1234567S",
            "PPSN 1234567FB",
            // Portugal NIF.
            "NIF 123456788",
            // Belgium.
            "85.07.30-033.29",
            "NISS 85073003329",
            // Austria.
            "SVNR 1236010180",
            // Switzerland.
            "756.9217.0769.84",
            "CHE-116.281.711",
            // Poland and Sweden.
            "PESEL 44051401358",
            "personnummer 811218-9875",
            // Denmark: impossible date.
            "CPR 311370-1234",
            // Finland: wrong check character.
            "131052-308U",
            // Norway.
            "01010750161",
            // Brazil.
            "529.982.247-24",
            "111.111.111-11",
            "11.222.333/0001-82",
            "12.ABC.345/01DE-34",
            "CNPJ 11222333000182",
            // India and Australia.
            "Aadhaar 2341 2341 2345",
            "TFN 123 456 781",
            "ABN 51 824 753 557",
        ] {
            assert!(found(input).is_empty(), "{input}");
        }
    }

    #[test]
    fn numbers_that_need_a_label_are_not_found_bare() {
        for input in [
            "536904399",
            "130 692 544",
            "943 476 5919",
            "980780684",
            "1234567T",
            "1234567FA",
            "123456789",
            "85073003328",
            "1237010180",
            "44051401359",
            "811218-9876",
            "010170-1234",
            "01010750160",
            "52998224725",
            "11222333000181",
            "2341 2341 2346",
            "123 456 782",
            "51 824 753 556",
        ] {
            assert!(found(input).is_empty(), "{input}");
        }
    }

    #[test]
    fn numbers_inside_a_longer_token_are_rejected() {
        for input in [
            "111222333",
            "86095742719",
            "ES12345678Z",
            "a12345678Zx",
            "912345678Z",
            "2550814168025380",
            "X536-90-4399",
            "536-90-43990",
            "XAB123456C",
            "AB123456C0",
            "GB9807806840",
            "CHE-116.281.7100",
            "131052-308TZ",
            "529.982.247-250",
            "11.222.333/0001-810",
            "2341 2341 23460",
            "123 456 7820",
            "51 824 753 5560",
            "2021-01-02T03:04:05.12345678Z",
            "129746337890625.0",
        ] {
            assert!(found(input).is_empty(), "{input}");
        }
    }

    #[test]
    fn real_formats_are_not_identity_numbers() {
        for input in [
            "2026-12-12",
            "12/12/2026",
            "2026.12.12",
            "2021-01-02T03:04:05.12345678Z",
            "v1.2.3",
            "2.10.0",
            "ORD-2026-1234567",
            "#1234567",
            "550e8400-e29b-41d4-a716-446655440000",
            "d41d8cd98f00b204e9800998ecf8427e",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "1,234.56",
            "129746337890625.0",
            "12.345,67",
            "+39 333 1234567",
            "192.168.1.1",
        ] {
            assert!(found(input).is_empty(), "{input}");
        }
    }

    /// Every alternative of every label has to get past `LABEL_KEYWORDS`.
    #[test]
    fn every_label_passes_the_keyword_filter() {
        let detector = NationalIdDetector::new().unwrap();
        for label in [
            "SSN",
            "Social Security Number",
            "SIN",
            "NAS",
            "social insurance",
            "NHS number",
            "PPS No.",
            "PPSN",
            "NIF",
            "Contribuinte",
            "NISS",
            "INSZ",
            "Rijksregisternummer",
            "Registre National",
            "SVNR",
            "Sozialversicherungsnummer",
            "PESEL",
            "Personnummer",
            "PNR",
            "CPR",
            "Fødselsnummer",
            "FØDSELSNUMMER",
            "fodselsnummer",
            "fnr",
            "CPF",
            "CNPJ",
            "Aadhaar",
            "UIDAI",
            "TFN",
            "Tax File Number",
            "tax_file_number",
            "social_security_number",
            "nhsNumber",
            "ABN",
            "BSN",
            "Burgerservicenummer",
            "sofinummer",
            "Steuer-ID",
            "IdNr",
        ] {
            assert!(detector.has_label(label), "{label}");
            // The label is one a rule accepts: some sample is found after it.
            let found = SAMPLES
                .iter()
                .chain(&[
                    "111222333",
                    "85073003328",
                    "86095742719",
                    "010170-1234",
                    "52998224725",
                ])
                .any(|n| {
                    !detector
                        .labelled
                        .detect(&format!("{label}: {n}"))
                        .is_empty()
                });
            assert!(found, "{label}");
        }
    }

    /// Other numbers on the line, before or after, hide nothing.
    #[test]
    fn numbers_are_found_next_to_dates_and_counters() {
        for number in [
            "536-90-4399",
            "AB 12 34 56 C",
            "GB980780684",
            "85.07.30-033.28",
            "756.9217.0769.85",
            "CHE-116.281.710",
            "131052-308T",
            "529.982.247-25",
            "11.222.333/0001-81",
            "12.ABC.345/01DE-35",
        ] {
            for line in [
                format!("2026-12-12 {number}"),
                format!("2026-12-12 10:00:01.123 {number} 200"),
                format!("7 {number} 42"),
            ] {
                assert_eq!(found(&line), [number], "{line}");
            }
        }
    }

    /// The numbers come from an independent implementation of the rules.
    #[test]
    fn special_cases_of_the_country_checks() {
        for number in [
            "GB013991422",   // issued since 2010
            "OA 12 34 56 C", // O is fine as the first letter
            "171286W153S",   // century signs added in 2023
            "140153Y121D",
        ] {
            assert_eq!(found(number), [number], "{number}");
        }
        for number in [
            "CHE-800.309.520", // check 10 is never issued
            "AO 12 34 56 C",   // O is never the second letter
        ] {
            assert!(found(number).is_empty(), "{number}");
        }
    }

    #[test]
    fn labels_stay_readable_next_to_the_placeholder() {
        use crate::pipeline::Scrubber;
        for (input, expected) in [
            ("SSN 536-90-4399", "SSN [NATIONAL_ID_1]"),
            ("SIN 130 692 544", "SIN [NATIONAL_ID_1]"),
            ("NHS 943 476 5919", "NHS [NATIONAL_ID_1]"),
            ("PPS 1234567T", "PPS [NATIONAL_ID_1]"),
            ("NISS 85073003328", "NISS [NATIONAL_ID_1]"),
            ("PESEL 44051401359", "PESEL [NATIONAL_ID_1]"),
            ("Aadhaar 2341 2341 2346", "Aadhaar [NATIONAL_ID_1]"),
            ("VAT GB 980 7806 84", "VAT [TAX_ID_1]"),
            ("CHE-116.281.710", "[TAX_ID_1]"),
            ("CNPJ 11.222.333/0001-81", "CNPJ [TAX_ID_1]"),
            ("ABN 51 824 753 556", "ABN [TAX_ID_1]"),
        ] {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            assert_eq!(scrubber.scrub(input).unwrap(), expected, "{input}");
        }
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
            (
                Format::Json,
                r#"{"sin":"130692544","id":"130692544"}"#,
                r#"{"sin":"[NATIONAL_ID_1]","id":"130692544"}"#,
            ),
            (
                Format::Json,
                r#"{"cpf":"52998224725","id":"52998224725"}"#,
                r#"{"cpf":"[NATIONAL_ID_1]","id":"52998224725"}"#,
            ),
            (
                Format::Json,
                r#"{"cnpj":"11222333000181","id":"11222333000181"}"#,
                r#"{"cnpj":"[TAX_ID_1]","id":"11222333000181"}"#,
            ),
            (
                Format::Json,
                r#"{"abn":"51824753556","id":"51824753556"}"#,
                r#"{"abn":"[TAX_ID_1]","id":"51824753556"}"#,
            ),
            (
                Format::Json,
                r#"{"cnpj":11222333000181,"id":11222333000181}"#,
                r#"{"cnpj":"[TAX_ID_1]","id":11222333000181}"#,
            ),
            (
                Format::Csv,
                "sin,cpf,cnpj\n130692544,52998224725,11222333000181\n",
                "sin,cpf,cnpj\n[NATIONAL_ID_1],[NATIONAL_ID_2],[TAX_ID_1]\n",
            ),
            (Format::Csv, "abn\n51824753556\n", "abn\n[TAX_ID_1]\n"),
        ] {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            let mut out = Vec::new();
            scrub_stream(&mut scrubber, format, input.as_bytes(), &mut out).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), expected, "{input}");
        }
    }

    #[test]
    fn a_json_number_is_not_padded_when_a_leading_zero_is_lost() {
        use crate::formats::{Format, scrub_stream};
        use crate::pipeline::Scrubber;
        let mut scrubber = Scrubber::with_default_detectors().unwrap();
        let mut out = Vec::new();
        scrub_stream(
            &mut scrubber,
            Format::Json,
            &br#"{"sin":13069254}"#[..],
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), r#"{"sin":13069254}"#);
    }

    #[test]
    fn the_label_is_reserved() {
        for name in ["NATIONAL_ID", "TAX_ID", "USERNAME"] {
            assert!(Category::custom(name).is_err(), "{name}");
        }
    }

    #[test]
    fn default_pipeline_round_trips_under_both_placeholder_policies() {
        use crate::pipeline::{PlaceholderPolicy, Scrubber};
        let input = "literal [NATIONAL_ID_1] [TAX_ID_1] BSN 111222333 and DNI 12345678Z \
                     and CNPJ 11.222.333/0001-81";
        for policy in [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough] {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            scrubber.set_placeholder_policy(policy);
            scrubber.reserve_placeholders(input);
            let output = scrubber.scrub(input).unwrap();
            assert_eq!(scrubber.vault().rehydrate(&output).unwrap(), input);
        }
    }
}
