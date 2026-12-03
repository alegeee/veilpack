//! JSON / NDJSON: surgical scrubbing of string VALUES on the original bytes.
//!
//! We never parse into `serde_json::Value` and re-serialize: that would turn
//! `1.10` into `1.1`, lose precision past `u64`, drop duplicate keys and
//! reformat everything. Instead:
//! 1. validate the document with `IgnoredAny` (syntax check, no tree built);
//! 2. scan the bytes, copying everything verbatim except string values with
//!    findings, which are replaced in place.
//!
//! Keys are scrubbed only by strong detectors (email, IP, IBAN, CF, ...),
//! never by generic `Secret` heuristics, so maps keyed by user/IP don't leak
//! while ordinary keys stay readable. Non-string values (numbers, bools,
//! null) are left untouched: turning a number into a string would change
//! the document's schema.

use std::io::{BufRead, Write};

use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use super::field::{Role, field_hint, findings_for};
use crate::detector::Category;
use crate::error::Result;
use crate::pipeline::Scrubber;
use crate::vault::Replacement;

/// Where the scanner is, and what the current field name implies.
/// Only the *hint* is stored, never the key text: no `String` allocations.
enum Scope {
    Object {
        expecting_key: bool,
        hint: Option<Category>,
    },
    /// Elements of `"api_keys": [...]` inherit the hint of `api_keys`.
    Array { hint: Option<Category> },
}

/// Hint for a value appearing at the current position.
fn value_hint(stack: &[Scope]) -> Option<Category> {
    match stack.last() {
        Some(Scope::Object {
            expecting_key: false,
            hint,
        })
        | Some(Scope::Array { hint }) => *hint,
        _ => None,
    }
}

/// Index just past the closing quote of the string starting at `open`.
/// The document is already validated, so the closing quote exists.
fn string_end(bytes: &[u8], open: usize) -> usize {
    let mut j = open + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j += 2, // skip the escaped char (covers \" and \\)
            b'"' => return j + 1,
            _ => j += 1,
        }
    }
    bytes.len()
}

/// Scrub a whole JSON document held in memory.
///
/// When the scrubber records spans, they are left pending, relative to the
/// returned document.
pub fn scrub_json(scrubber: &mut Scrubber, doc: &str) -> Result<String> {
    serde_json::from_str::<IgnoredAny>(doc)?;

    let bytes = doc.as_bytes();
    let mut out = String::with_capacity(doc.len());
    let mut spans: Vec<Replacement> = Vec::new();
    let mut stack: Vec<Scope> = Vec::new();
    let mut copied = 0; // everything before `copied` is already in `out`
    let mut i = 0;

    // All structural bytes are ASCII, so every index we slice at is a char boundary.
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let end = string_end(bytes, i);
                let quoted = &doc[i..end];
                let role = match stack.last_mut() {
                    Some(Scope::Object {
                        expecting_key: true,
                        hint,
                    }) => {
                        // The hint comes from the ORIGINAL key, before any scrubbing.
                        *hint = field_hint(&decode(quoted)?);
                        Role::Key
                    }
                    _ => Role::Value(value_hint(&stack)),
                };
                if let Some((new, local)) = scrub_string(scrubber, quoted, role)? {
                    out.push_str(&doc[copied..i]);
                    let base = out.len();
                    spans.extend(local.into_iter().map(|mut r| {
                        r.span = r.span.start + base..r.span.end + base;
                        r
                    }));
                    out.push_str(&new);
                    copied = end;
                }
                i = end;
                continue;
            }
            b'{' => stack.push(Scope::Object {
                expecting_key: true,
                hint: None,
            }),
            b'[' => {
                let hint = value_hint(&stack);
                stack.push(Scope::Array { hint });
            }
            b'}' | b']' => {
                stack.pop();
            }
            b':' => {
                if let Some(Scope::Object { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = false;
                }
            }
            b',' => {
                if let Some(Scope::Object {
                    expecting_key,
                    hint,
                }) = stack.last_mut()
                {
                    *expecting_key = true;
                    *hint = None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push_str(&doc[copied..]);
    scrubber.put_pending(spans);
    Ok(out)
}

/// Scrub NDJSON / JSONL (one JSON document per line), streaming with
/// constant memory. Blank lines and line endings are preserved.
pub fn scrub_ndjson<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let mut line = Zeroizing::new(String::with_capacity(64 * 1024));
    let mut written = 0;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            writer.write_all(line.as_bytes())?;
            written += line.len();
        } else {
            // Trailing `\n`/`\r\n` is JSON whitespace: copied verbatim by the scanner.
            let out = scrub_json(scrubber, &line)?;
            let spans = scrubber.take_pending();
            scrubber.emit(spans, written);
            written += out.len();
            writer.write_all(out.as_bytes())?;
        }
    }
    writer.flush()?;
    Ok(())
}

/// Decode a quoted JSON string (`"a\nb"` -> `a<newline>b`). Wrapped in
/// `Zeroizing` because a decoded value may be personal data.
fn decode(quoted: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(serde_json::from_str::<String>(quoted)?))
}

/// Returns the replacement for a quoted string (quotes included) and the
/// spans of its placeholders within it, or `None` if nothing was found and
/// the original bytes must stay.
fn scrub_string(
    scrubber: &mut Scrubber,
    quoted: &str,
    role: Role,
) -> Result<Option<(String, Vec<Replacement>)>> {
    scrubber.check_cancelled()?;
    let raw = &quoted[1..quoted.len() - 1];

    if !raw.contains('\\') {
        // Fast path (most strings): raw bytes == decoded text, zero copies.
        // Safe to splice back: originals contain no `\`, placeholders no `"`/`\`.
        let findings = findings_for(scrubber, raw, role);
        if findings.is_empty() {
            return Ok(None);
        }
        let scrubbed = scrubber.scrub_findings(raw, &findings)?;
        let spans = scrubber
            .take_pending()
            .into_iter()
            .map(|mut r| {
                r.span = r.span.start + 1..r.span.end + 1; // after the opening quote
                r
            })
            .collect();
        return Ok(Some((format!("\"{scrubbed}\""), spans)));
    }

    // Slow path: escapes (`\n`, `\/`, `é`) would glue onto matches or hide
    // `://`. Detect on the DECODED text; re-encode only if something was found,
    // so strings without findings keep their original escapes byte for byte.
    let decoded = decode(quoted)?;
    let findings = findings_for(scrubber, &decoded, role);
    if findings.is_empty() {
        return Ok(None);
    }
    let scrubbed = Zeroizing::new(scrubber.scrub_findings(&decoded, &findings)?);
    let local = scrubber.take_pending();
    Ok(Some(encode_with_spans(&scrubbed, local)?))
}

/// JSON-encode `text` (quotes included), moving each span to where its
/// placeholder lands after escaping. Escaping is per character and
/// placeholders (`[A-Z0-9_]`) need none, so encoding the pieces between them
/// separately gives exactly `serde_json::to_string(text)`.
fn encode_with_spans(text: &str, spans: Vec<Replacement>) -> Result<(String, Vec<Replacement>)> {
    if spans.is_empty() {
        return Ok((serde_json::to_string(text)?, spans));
    }
    let escape = |piece: &str| -> Result<String> {
        let quoted = serde_json::to_string(piece)?;
        Ok(quoted[1..quoted.len() - 1].to_owned())
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    let mut cursor = 0;
    let mut moved = Vec::with_capacity(spans.len());
    for mut r in spans {
        out.push_str(&escape(&text[cursor..r.span.start])?);
        let start = out.len();
        out.push_str(&text[r.span.clone()]);
        cursor = r.span.end;
        r.span = start..out.len();
        moved.push(r);
    }
    out.push_str(&escape(&text[cursor..])?);
    out.push('"');
    Ok((out, moved))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VeilError;
    use std::io::Cursor;

    fn run(doc: &str) -> (String, Scrubber) {
        let mut s = Scrubber::with_default_detectors().unwrap();
        let out = scrub_json(&mut s, doc).unwrap();
        // Whatever we do, the output must still be valid JSON.
        serde_json::from_str::<IgnoredAny>(&out).expect("output must be valid JSON");
        (out, s)
    }

    #[test]
    fn formatting_numbers_and_duplicate_keys_are_preserved() {
        let doc = "{\n    \"price\": 1.10, \"big\": 123456789012345678901234567890,\n    \
                   \"exp\": 1e3, \"a\": 1, \"a\": 2, \"name\": \"caf\\u00e9\",\n    \
                   \"mail\": \"bob@corp.io\"\n}";
        let (out, _) = run(doc);
        assert_eq!(out, doc.replace("bob@corp.io", "[EMAIL_1]"));
    }

    #[test]
    fn pii_keys_are_scrubbed_with_the_same_placeholders_as_values() {
        let doc = r#"{"bob@corp.io": {"ip": "10.0.0.5"}, "10.0.0.5": 1, "user": "bob@corp.io"}"#;
        let (out, s) = run(doc);
        assert_eq!(
            out,
            r#"{"[EMAIL_1]": {"ip": "[IP_1]"}, "[IP_1]": 1, "user": "[EMAIL_1]"}"#
        );
        assert_eq!(s.vault().rehydrate(&out).unwrap(), doc);
    }

    #[test]
    fn keys_ignore_generic_secret_heuristics() {
        // A high-entropy cache key and a `.env`-looking key stay readable.
        let doc = r#"{"Zx9Qm2Lp7Rt4Vw8Ky3Nb6Hc1Jd5Fg0Ts2Pq8Wr": 1, "api_key=abcdefgh123": 2}"#;
        assert_eq!(run(doc).0, doc);
    }

    #[test]
    fn key_hint_is_computed_on_the_original_key() {
        let doc = r#"{"password": "hunter22", "db_password": "x"}"#;
        assert_eq!(
            run(doc).0,
            r#"{"password": "[SECRET_1]", "db_password": "[SECRET_2]"}"#
        );
    }

    #[test]
    fn escaped_newline_does_not_glue_onto_email() {
        let doc = r#"{"msg": "errore\nbob@esempio.it"}"#;
        let (out, s) = run(doc);
        assert_eq!(out, r#"{"msg": "errore\n[EMAIL_1]"}"#);
        assert_eq!(s.vault().rehydrate("[EMAIL_1]").unwrap(), "bob@esempio.it");
    }

    #[test]
    fn escaped_slashes_do_not_hide_url_credentials() {
        let (out, _) = run(r#"{"url": "https:\/\/admin:pw@db.local"}"#);
        assert_eq!(out, r#"{"url": "https://[URL_CREDENTIALS_1]@db.local"}"#);
    }

    #[test]
    fn escaped_string_without_findings_is_untouched() {
        let doc = r#"{"t": "a\/b é \"q\"", "n": "x\\y"}"#;
        assert_eq!(run(doc).0, doc);
    }

    #[test]
    fn field_names_give_context_to_bare_values() {
        let doc = r#"{ "db_password": "mySecretPassword99", "customer_vat": "01234567897" }"#;
        let (out, _) = run(doc);
        assert_eq!(
            out,
            r#"{ "db_password": "[SECRET_1]", "customer_vat": "[PARTITA_IVA_1]" }"#
        );
    }

    #[test]
    fn nested_objects_start_with_a_clean_context() {
        let doc = r#"{"password": {"hint": "nome del cane"}, "pwd": "s3cret!"}"#;
        assert_eq!(
            run(doc).0,
            r#"{"password": {"hint": "nome del cane"}, "pwd": "[SECRET_1]"}"#
        );
    }

    #[test]
    fn array_elements_inherit_the_key_until_it_closes() {
        let doc = r#"{"api_keys": ["k1_segreta", "k2_segreta"], "user": "mario", "x": [["n"]]}"#;
        assert_eq!(
            run(doc).0,
            r#"{"api_keys": ["[SECRET_1]", "[SECRET_2]"], "user": "mario", "x": [["n"]]}"#
        );
    }

    #[test]
    fn innocent_and_reference_fields_are_left_alone() {
        let doc = r#"{"primary_key": "user_id", "max_tokens": "4096", "vat_rate": "22",
                     "password": "${DB_PASSWORD}", "token": ""}"#;
        assert_eq!(run(doc).0, doc);
    }

    #[test]
    fn top_level_values_and_arrays() {
        assert_eq!(run(r#""a@x.io""#).0, r#""[EMAIL_1]""#);
        assert_eq!(
            run(r#"["a@x.io", 1, null, true]"#).0,
            r#"["[EMAIL_1]", 1, null, true]"#
        );
    }

    #[test]
    fn round_trip_restores_original_values() {
        let doc = r#"{"user": "mario.rossi@azienda.it", "iban": "IT60X0542811101000000123456"}"#;
        let (out, s) = run(doc);
        assert_eq!(s.vault().rehydrate(&out).unwrap(), doc);
    }

    #[test]
    fn invalid_json_is_rejected() {
        let mut s = Scrubber::with_default_detectors().unwrap();
        let err = scrub_json(&mut s, r#"{"a": "#).unwrap_err();
        assert!(matches!(err, VeilError::Json(_)));
    }

    #[test]
    fn ndjson_streams_with_consistent_placeholders() {
        let input = "{\"u\": \"a@x.io\"}\n\n   \t\n{\"u\": \"a@x.io\", \"ip\": \"10.0.0.1\"}\r\n";
        let mut s = Scrubber::with_default_detectors().unwrap();
        let mut out = Vec::new();
        scrub_ndjson(&mut s, Cursor::new(input), &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"u\": \"[EMAIL_1]\"}\n\n   \t\n{\"u\": \"[EMAIL_1]\", \"ip\": \"[IP_1]\"}\r\n"
        );
    }
}
