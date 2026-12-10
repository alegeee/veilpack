//! Format-aware readers/writers. Each one streams from `impl BufRead`
//! to `impl Write`, so it works on files, stdin/stdout and in-memory buffers.

pub mod csv;
mod field;
pub mod json;
pub mod plain;

use std::io::{BufRead, Write};
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::Result;
use crate::pipeline::Scrubber;
use crate::vault::Replacement;

/// A concrete input format.
///
/// There is no `Auto` variant on purpose: "auto" is not a format, it's the
/// absence of a choice. Callers use `Option<Format>` (`None` = auto) and
/// resolve it with `Format::from_path`, so code that scrubs always holds a
/// real format and never has to handle an unresolved one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Plain,
    Json,
    Ndjson,
    Csv,
}

impl Format {
    /// Guess from the file extension (case-insensitive). Unknown -> `Plain`.
    pub fn from_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("json") => Format::Json,
            Some("jsonl" | "ndjson") => Format::Ndjson,
            Some("csv" | "tsv") => Format::Csv,
            _ => Format::Plain,
        }
    }
}

/// Scrub `reader` into `writer` using the given format.
///
/// If an error occurs after partial output has been written, the vault keeps
/// entries allocated for that output so their placeholders cannot be reused.
pub fn scrub_stream<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    format: Format,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    match format {
        Format::Plain => plain::scrub_lines(scrubber, reader, writer),
        Format::Ndjson => json::scrub_ndjson(scrubber, reader, writer),
        Format::Csv => csv::scrub_csv(scrubber, reader, writer),
        Format::Json => {
            // A JSON document is validated as a whole, so it's read fully (1x its size).
            let mut doc = Zeroizing::new(String::new());
            reader.read_to_string(&mut doc)?;
            let out = json::scrub_json(scrubber, &doc)?;
            let spans = scrubber.take_pending();
            scrubber.emit(spans, 0);
            writer.write_all(out.as_bytes())?;
            writer.flush()?;
            Ok(())
        }
    }
}

/// Like `scrub_stream`, also returning where every placeholder sits in the
/// bytes written to `writer` (UTF-8 offsets from the start of the stream,
/// CSV BOM included). Spans come out in output order.
pub fn scrub_stream_with_spans<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    format: Format,
    reader: R,
    writer: W,
) -> Result<Vec<Replacement>> {
    scrubber.recording_spans(|s| scrub_stream(s, format, reader, writer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn format_from_extension() {
        let cases = [
            ("a.json", Format::Json),
            ("a.JSONL", Format::Ndjson),
            ("a.ndjson", Format::Ndjson),
            ("dir/a.csv", Format::Csv),
            ("a.TSV", Format::Csv),
            ("a.log", Format::Plain),
            ("Makefile", Format::Plain),
        ];
        for (path, expected) in cases {
            assert_eq!(Format::from_path(Path::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn dispatch_reaches_every_format() {
        let cases = [
            (Format::Plain, "mail a@x.io\n", "mail [EMAIL_1]\n"),
            (Format::Json, r#"{"m": "a@x.io"}"#, r#"{"m": "[EMAIL_1]"}"#),
            (
                Format::Ndjson,
                "{\"m\": \"a@x.io\"}\n",
                "{\"m\": \"[EMAIL_1]\"}\n",
            ),
            (Format::Csv, "m\na@x.io\n", "m\n[EMAIL_1]\n"),
        ];
        for (format, input, expected) in cases {
            let mut s = Scrubber::with_default_detectors().unwrap();
            let mut out = Vec::new();
            scrub_stream(&mut s, format, Cursor::new(input), &mut out).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), expected, "{format:?}");
        }
    }
}
