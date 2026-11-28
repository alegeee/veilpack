//! CSV: streamed record by record, constant memory, column-aware.
//!
//! The header row gives each column a hint (`partita_iva`, `password`...),
//! so bare cell values are recognized without labels. Delimiter (`,` `;` tab),
//! line terminator (`\r\n` / `\n`) and Excel's UTF-8 BOM are preserved.
//!
//! Encoding: each cell is read as UTF-8; cells that aren't valid UTF-8 are
//! decoded as Windows-1252 (what Italian Excel saves by default). Decided
//! per cell, so a `è` first appearing on row 5,000 is still handled.
//! Output is always UTF-8. NUL bytes mean a binary file: rejected.
//!
//! Quoting is normalized by the `csv` writer (quotes only where needed):
//! the output is equivalent CSV, not byte-identical. No data is altered.

use std::borrow::Cow;
use std::io::{BufRead, Cursor, Read, Write};

// `::csv` = the external crate, not this module (which is also named `csv`).
use ::csv::{ByteRecord, ReaderBuilder, Terminator, WriterBuilder};
use encoding_rs::WINDOWS_1252;

use super::field::{Role, field_hint, findings_for};
use crate::detector::Category;
use crate::error::{Result, VeilError};
use crate::pipeline::Scrubber;

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// Pick the delimiter that appears most often OUTSIDE quotes in the first
/// line: `"Note, dettagli";Email;CF` has a comma, but only `;` separates.
/// Ties (including "none found") fall back to `,`.
fn detect_delimiter(first_line: &[u8]) -> u8 {
    let mut in_quotes = false;
    let mut counts = [(b',', 0usize), (b';', 0), (b'\t', 0)];
    for &b in first_line {
        if b == b'"' {
            in_quotes = !in_quotes; // `""` (escaped quote) toggles twice: no effect
        } else if !in_quotes && let Some(entry) = counts.iter_mut().find(|(d, _)| *d == b) {
            entry.1 += 1;
        }
    }
    // `max_by_key` returns the LAST maximum; reversing makes `,` win ties.
    counts
        .iter()
        .rev()
        .max_by_key(|(_, n)| *n)
        .map_or(b',', |(d, _)| *d)
}

/// UTF-8 fast path (borrowed, zero copies) with a per-cell Windows-1252
/// fallback. Windows-1252 maps almost every byte to a character, so without
/// the NUL check a renamed `.xlsx` would come out as garbage instead of an error.
fn decode_cell(raw: &[u8]) -> Result<Cow<'_, str>> {
    if raw.contains(&0) {
        return Err(VeilError::BinaryInput);
    }
    Ok(match std::str::from_utf8(raw) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => WINDOWS_1252.decode_without_bom_handling(raw).0,
    })
}

/// Scrub a CSV stream. The first row is treated as the header.
///
/// Header cells are never redacted by field-name or entropy heuristics, but
/// strong detectors (email, IP, IBAN...) still apply: if the file has no
/// header, its first data row doesn't leak.
pub fn scrub_csv<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    // Read the first line ourselves to sniff BOM, delimiter and terminator,
    // then glue it back in front of the stream with `chain`: no `Seek` needed,
    // so this works on stdin too.
    let mut first = Vec::new();
    reader.read_until(b'\n', &mut first)?;
    if first.is_empty() {
        return Ok(());
    }
    if first.starts_with(BOM) {
        writer.write_all(BOM)?;
        first.drain(..BOM.len());
    }
    let delimiter = detect_delimiter(&first);
    let terminator = if first.ends_with(b"\r\n") {
        Terminator::CRLF
    } else {
        Terminator::Any(b'\n')
    };

    let mut csv_in = ReaderBuilder::new()
        .has_headers(false) // we handle the header row ourselves
        .delimiter(delimiter)
        .flexible(true) // ragged rows are common in exports: don't fail
        .from_reader(Cursor::new(first).chain(reader));
    let mut csv_out = WriterBuilder::new()
        .delimiter(delimiter)
        .terminator(terminator)
        .flexible(true)
        .from_writer(writer);

    // Hints are computed once from the header, then looked up by column index.
    let mut hints: Vec<Option<Category>> = Vec::new();
    // `ByteRecord`: raw bytes, so a non-UTF-8 cell doesn't abort the whole file.
    let mut record = ByteRecord::new();
    let mut is_header = true;
    while csv_in.read_byte_record(&mut record)? {
        scrubber.check_cancelled()?;
        // `Cow`: clean UTF-8 cells are borrowed from `record`; only decoded or
        // scrubbed cells allocate.
        let mut cells: Vec<Cow<'_, str>> = Vec::with_capacity(record.len());
        for (col, raw) in record.iter().enumerate() {
            let cell = decode_cell(raw)?;
            let role = if is_header {
                hints.push(field_hint(&cell));
                Role::Key
            } else {
                Role::Value(hints.get(col).copied().flatten())
            };
            let findings = findings_for(scrubber, &cell, role);
            cells.push(if findings.is_empty() {
                cell
            } else {
                Cow::Owned(scrubber.scrub_findings(&cell, &findings)?)
            });
        }
        csv_out.write_record(cells.iter().map(|c| c.as_bytes()))?;
        is_header = false;
    }
    csv_out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &[u8]) -> Result<(String, Scrubber)> {
        let mut s = Scrubber::with_default_detectors()?;
        let mut out = Vec::new();
        scrub_csv(&mut s, Cursor::new(input), &mut out)?;
        Ok((String::from_utf8(out).expect("UTF-8 output"), s))
    }

    #[test]
    fn delimiter_detection_ignores_quoted_commas() {
        assert_eq!(detect_delimiter(br#""Note, dettagli";Email;CF"#), b';');
        assert_eq!(detect_delimiter(b"a,b,c"), b',');
        assert_eq!(detect_delimiter(b"a\tb\tc"), b'\t');
        assert_eq!(detect_delimiter(b"single_column"), b',');
        assert_eq!(detect_delimiter(b"a;b,c"), b','); // tie -> comma
    }

    #[test]
    fn italian_excel_export_bom_semicolon_crlf() {
        let input = "\u{FEFF}partita_iva;email;note\r\n\
                     01234567897;a@x.io;\"Note, dettagli\"\r\n";
        let (out, _) = run(input.as_bytes()).unwrap();
        // BOM kept, `;` kept, CRLF kept, header intact, bare P.IVA caught by the
        // column hint. The comma no longer needs quotes with `;` as delimiter.
        assert_eq!(
            out,
            "\u{FEFF}partita_iva;email;note\r\n[PARTITA_IVA_1];[EMAIL_1];Note, dettagli\r\n"
        );
    }

    #[test]
    fn column_hints_redact_bare_secret_values_only_in_their_column() {
        let input = "user,db_password,max_tokens\nmario,hunter2!,4096\nluigi,${DB_PASSWORD},128\n";
        let (out, _) = run(input.as_bytes()).unwrap();
        assert_eq!(
            out,
            "user,db_password,max_tokens\nmario,[SECRET_1],4096\nluigi,${DB_PASSWORD},128\n"
        );
    }

    #[test]
    fn quoted_multiline_and_embedded_delimiters_survive() {
        let input = "id,note\n1,\"line one\nmail: bob@x.io, thanks\"\n2,ok\n";
        let (out, _) = run(input.as_bytes()).unwrap();
        assert_eq!(
            out,
            "id,note\n1,\"line one\nmail: [EMAIL_1], thanks\"\n2,ok\n"
        );
    }

    #[test]
    fn headerless_file_does_not_leak_first_row() {
        let input = "a@x.io,10.0.0.1\nb@y.io,10.0.0.2\n";
        let (out, _) = run(input.as_bytes()).unwrap();
        assert_eq!(out, "[EMAIL_1],[IP_1]\n[EMAIL_2],[IP_2]\n");
    }

    #[test]
    fn ragged_rows_and_tabs() {
        let input = "a\tb\n1\n2\t3\tc@z.io\n";
        let (out, _) = run(input.as_bytes()).unwrap();
        assert_eq!(out, "a\tb\n1\n2\t3\t[EMAIL_1]\n");
    }

    #[test]
    fn empty_input_gives_empty_output() {
        assert_eq!(run(b"").unwrap().0, "");
    }

    #[test]
    fn round_trip_restores_values() {
        let input = "name;iban;cf\r\nMario;IT60X0542811101000000123456;RSSMRA85T10A562S\r\n";
        let (out, s) = run(input.as_bytes()).unwrap();
        assert!(!out.contains("RSSMRA85T10A562S"));
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
    }

    #[test]
    fn empty_and_bom_only_inputs_are_echoed_without_phantom_newline() {
        assert_eq!(run(b"").unwrap().0, "");
        // Output == input: the BOM is preserved, nothing else is added.
        assert_eq!(run(BOM).unwrap().0, "\u{FEFF}");
    }

    #[test]
    fn windows_1252_cells_are_decoded_to_utf8() {
        // Italian Excel export: `;`, Windows-1252 (`\xe0` = à, `\xe9` = é, `\xec` = ì).
        let input = b"nome;citt\xe0;email\r\nJos\xe9;Forl\xec;jos\xe9@esempio.it\r\n";
        let (out, s) = run(input).unwrap();
        assert_eq!(out, "nome;città;email\r\nJosé;Forlì;[EMAIL_1]\r\n");
        assert_eq!(s.vault().rehydrate("[EMAIL_1]").unwrap(), "josé@esempio.it");
    }

    #[test]
    fn first_non_utf8_byte_on_row_5000_is_still_handled() {
        let mut input = b"name;city\n".to_vec();
        for i in 0..5000 {
            input.extend_from_slice(format!("user{i};Roma\n").as_bytes());
        }
        input.extend_from_slice(b"Nicol\xf2;Cant\xf9\n");
        let (out, _) = run(&input).unwrap();
        assert!(out.ends_with("Nicolò;Cantù\n"));
    }

    #[test]
    fn binary_file_is_rejected_not_garbled() {
        // A renamed .xlsx (zip) starts with "PK\x03\x04" and contains NULs.
        let err = run(b"PK\x03\x04\x14\x00\x06\x00,x\n")
            .err()
            .expect("must fail");
        assert!(matches!(err, VeilError::BinaryInput));
    }
}
