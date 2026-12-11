//! Resolve "what to scrub" (stdin, a file, a folder) and "where to write it".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::Path;

use veil_core::{Category, Format, Scrubber, scrub_stream, scrub_stream_with_spans, walk};

pub type CliResult<T> = Result<T, Box<dyn Error>>;

/// Scrub `path` (stdin when `None` or `-`) into `output` (stdout when `None`).
/// All files share `scrubber`, so placeholders stay consistent across them.
pub fn scrub_target(
    scrubber: &mut Scrubber,
    path: Option<&Path>,
    output: Option<&Path>,
    format: Option<Format>,
) -> CliResult<()> {
    match path {
        None => scrub_stdin(scrubber, output, format),
        Some(p) if p == Path::new("-") => scrub_stdin(scrubber, output, format),
        Some(p) if p.is_dir() => scrub_dir(scrubber, p, output, format),
        Some(p) => scrub_file(scrubber, p, output, format),
    }
}

fn scrub_stdin(
    scrubber: &mut Scrubber,
    output: Option<&Path>,
    format: Option<Format>,
) -> CliResult<()> {
    let format = format.unwrap_or(Format::Plain);
    write_to(output, |writer| {
        scrub_stream(scrubber, format, io::stdin().lock(), writer)?;
        Ok(())
    })
}

fn scrub_file(
    scrubber: &mut Scrubber,
    path: &Path,
    output: Option<&Path>,
    format: Option<Format>,
) -> CliResult<()> {
    if let Some(out) = output {
        refuse_same_file(path, out)?;
    }
    let format = format.unwrap_or_else(|| Format::from_path(path));
    let reader = BufReader::new(File::open(path).map_err(|e| with_path(e, path))?);
    write_to(output, |writer| {
        scrub_stream(scrubber, format, reader, writer)?;
        Ok(())
    })
}

/// Mirror the folder tree into `output`. One failing file doesn't stop the
/// others; the command still exits with an error at the end.
fn scrub_dir(
    scrubber: &mut Scrubber,
    root: &Path,
    output: Option<&Path>,
    format: Option<Format>,
) -> CliResult<()> {
    let out_root = output.ok_or("scrubbing a folder needs an output folder: use -o <DIR>")?;
    fs::create_dir_all(out_root)?;
    // Writing inside the input folder would make the next scan re-read our own output.
    if is_inside(out_root, root)? {
        return Err("the output folder must not be inside the input folder".into());
    }

    let walk = walk(root)?;
    for skipped in &walk.skipped_binary {
        eprintln!("skipped (binary): {}", skipped.display());
    }
    for err in &walk.errors {
        eprintln!("warning: {err}");
    }

    let mut failures = 0;
    for file in &walk.files {
        let rel = file.strip_prefix(root)?;
        let dest = out_root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match scrub_file(scrubber, file, Some(&dest), format) {
            Ok(()) => eprintln!("scrubbed: {}", rel.display()),
            Err(err) => {
                failures += 1;
                eprintln!("failed: {}: {err}", rel.display());
            }
        }
    }
    eprintln!(
        "{} file(s) scrubbed, {} failed, {} binary skipped, {} distinct value(s) hidden",
        walk.files.len() - failures,
        failures,
        walk.skipped_binary.len(),
        scrubber.vault().len()
    );
    if failures > 0 {
        return Err(format!("{failures} file(s) could not be scrubbed").into());
    }
    Ok(())
}

/// Run `body` against stdout or a file. If writing to a file fails midway,
/// the partial file is removed: no half-written output is left behind.
fn write_to(
    output: Option<&Path>,
    body: impl FnOnce(&mut dyn Write) -> CliResult<()>,
) -> CliResult<()> {
    match output {
        None => {
            let mut stdout = BufWriter::new(io::stdout().lock());
            body(&mut stdout)?;
            stdout.flush()?;
            Ok(())
        }
        Some(path) => {
            let file = File::create(path).map_err(|e| with_path(e, path))?;
            let mut writer = BufWriter::new(file);
            let result = body(&mut writer).and_then(|()| Ok(writer.flush()?));
            if result.is_err() {
                drop(writer);
                let _ = fs::remove_file(path);
            }
            result
        }
    }
}

/// `veil scrub a.log -o a.log` would truncate the input before reading it.
///
/// Compares file IDENTITY (device + inode on Unix, file index on Windows),
/// not names: catches `-o A.log` on case-insensitive file systems, symlinks
/// (`/var` -> `/private/var` on macOS), relative vs absolute paths, hard links.
/// An output that doesn't exist yet can't be the input.
fn refuse_same_file(input: &Path, output: &Path) -> CliResult<()> {
    if output.exists() && same_file::is_same_file(input, output)? {
        return Err(format!("refusing to overwrite the input file {}", input.display()).into());
    }
    Ok(())
}

/// True if `inner` is `outer` or lies anywhere below it (identity-based, see above).
fn is_inside(inner: &Path, outer: &Path) -> CliResult<bool> {
    Ok(fs::canonicalize(inner)?
        .ancestors()
        .any(|ancestor| same_file::is_same_file(ancestor, outer).unwrap_or(false)))
}

fn with_path(err: io::Error, path: &Path) -> io::Error {
    io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

/// Result of `veil scrub --check` over all inputs.
#[derive(Default)]
pub struct CheckReport {
    /// Counted findings per category, over all inputs.
    pub totals: BTreeMap<Category, usize>,
    /// Inputs attempted: stdin counts as one, skipped binary files don't.
    pub checked: usize,
    /// Inputs with at least one counted or ignored finding, in walk order.
    pub inputs: Vec<CheckedInput>,
    /// Inputs that could not be checked: name and error text.
    pub failures: Vec<(String, String)>,
}

pub struct CheckedInput {
    pub path: String,
    /// Line and category of every counted finding, in output order.
    pub findings: Vec<(usize, Category)>,
    /// Findings on a line marked `veil:ignore`: not counted.
    pub ignored: usize,
}

/// Marks a line whose findings `--check` does not count.
const IGNORE_MARKER: &[u8] = b"veil:ignore";

/// A sink for the scrubbed output that keeps only where lines end and which
/// lines carry `IGNORE_MARKER`, so findings can be placed on a line.
#[derive(Default)]
struct OutputLines {
    /// Output offset of every `\n`: 8 bytes per line.
    newlines: Vec<u64>,
    /// 0-based indices of the lines with the marker.
    marked: BTreeSet<usize>,
    written: u64,
    /// Last bytes of the current line, so a marker split across two
    /// `write` calls is still seen.
    carry: Vec<u8>,
}

impl Write for OutputLines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        const KEEP: usize = IGNORE_MARKER.len() - 1;
        let mut start = self.written;
        for line in buf.split_inclusive(|&b| b == b'\n') {
            let (body, ends_line) = match line.split_last() {
                Some((b'\n', body)) => (body, true),
                _ => (line, false),
            };
            // A marker split across writes: the carried tail joined with the
            // head of this chunk.
            let mut joint = self.carry.clone();
            joint.extend_from_slice(&body[..body.len().min(KEEP)]);
            if contains_marker(&joint) || contains_marker(body) {
                self.marked.insert(self.newlines.len());
            }
            if ends_line {
                self.newlines.push(start + body.len() as u64);
                self.carry.clear();
            } else {
                self.carry
                    .extend_from_slice(&body[body.len().saturating_sub(KEEP)..]);
                let excess = self.carry.len().saturating_sub(KEEP);
                self.carry.drain(..excess);
            }
            start += line.len() as u64;
        }
        self.written = start;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn contains_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(IGNORE_MARKER.len())
        .any(|w| w == IGNORE_MARKER)
}

impl OutputLines {
    /// 1-based line of an output offset.
    fn line_of(&self, offset: usize) -> usize {
        1 + self.newlines.partition_point(|&nl| nl < offset as u64)
    }
}

/// `--check`: run the normal scrub pipeline into `OutputLines`, so the
/// verdict is the one a real scrub would give, and report only paths, line
/// numbers and labels. Each input is counted on its own; nothing is written
/// anywhere. With `print`, one line per input goes to stderr.
pub fn check_target(
    scrubber: &mut Scrubber,
    path: Option<&Path>,
    format: Option<Format>,
    print: bool,
) -> CliResult<CheckReport> {
    let mut report = CheckReport::default();
    let mut check = |report: &mut CheckReport, name: &str, guessed, open| {
        check_one(scrubber, report, name, guessed, format, print, open);
    };
    match path {
        None => check(&mut report, "<stdin>", Format::Plain, open_stdin()),
        Some(p) if p == Path::new("-") => {
            check(&mut report, "<stdin>", Format::Plain, open_stdin())
        }
        Some(p) if p.is_dir() => {
            let walk = walk(p)?;
            for err in &walk.errors {
                eprintln!("warning: {err}");
            }
            for file in &walk.files {
                // Text: relative to the folder, short. JSON: the walked path,
                // usable as is by CI annotations.
                let name = if print {
                    file.strip_prefix(p).unwrap_or(file).display().to_string()
                } else {
                    file.to_string_lossy().into_owned()
                };
                check(&mut report, &name, Format::from_path(file), open_file(file));
            }
        }
        Some(p) => check(
            &mut report,
            &p.display().to_string(),
            Format::from_path(p),
            open_file(p),
        ),
    }
    Ok(report)
}

type Opener<'a> = Box<dyn FnOnce() -> CliResult<Box<dyn io::BufRead>> + 'a>;

fn open_stdin<'a>() -> Opener<'a> {
    Box::new(|| Ok(Box::new(io::stdin().lock())))
}

fn open_file(path: &Path) -> Opener<'_> {
    Box::new(move || {
        let file = File::open(path).map_err(|e| with_path(e, path))?;
        Ok(Box::new(BufReader::new(file)))
    })
}

fn check_one(
    scrubber: &mut Scrubber,
    report: &mut CheckReport,
    name: &str,
    guessed: Format,
    format: Option<Format>,
    print: bool,
    open: Opener<'_>,
) {
    report.checked += 1;
    scrubber.clear_vault();
    let mut lines = OutputLines::default();
    let result = open().and_then(|reader| {
        Ok(scrub_stream_with_spans(
            scrubber,
            format.unwrap_or(guessed),
            reader,
            &mut lines,
        )?)
    });
    let spans = match result {
        Ok(spans) => spans,
        Err(err) => {
            eprintln!("failed: {name}: {err}");
            report.failures.push((name.to_owned(), err.to_string()));
            return;
        }
    };
    let mut findings = Vec::new();
    let mut ignored = 0;
    for span in &spans {
        let line = lines.line_of(span.span.start);
        if lines.marked.contains(&(line - 1)) {
            ignored += 1;
        } else {
            findings.push((line, span.category));
            *report.totals.entry(span.category).or_default() += 1;
        }
    }
    if findings.is_empty() && ignored == 0 {
        return;
    }
    if print {
        let text = if findings.is_empty() {
            format!("{ignored} ignored")
        } else if ignored > 0 {
            format!("{}, {ignored} ignored", count_text(&ranked(&findings)))
        } else {
            count_text(&ranked(&findings))
        };
        eprintln!("{name}: {text}");
    }
    report.inputs.push(CheckedInput {
        path: name.to_owned(),
        findings,
        ignored,
    });
}

/// Per-category counts, most frequent first, ties by label (as `Scrubber::counts`).
fn ranked(findings: &[(usize, Category)]) -> Vec<(Category, usize)> {
    let mut counts = BTreeMap::<Category, usize>::new();
    for (_, category) in findings {
        *counts.entry(*category).or_default() += 1;
    }
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    ranked
}

/// `--report json`: one compact document. Paths, line numbers and labels
/// only, never a value or a placeholder.
pub fn json_report(report: &CheckReport) -> String {
    use serde_json::json;
    let inputs: Vec<_> = report
        .inputs
        .iter()
        .map(|input| {
            let findings: Vec<_> = input
                .findings
                .iter()
                .map(|(line, category)| json!({ "line": line, "label": category.label() }))
                .collect();
            json!({ "path": input.path, "findings": findings, "ignored": input.ignored })
        })
        .collect();
    let failures: Vec<_> = report
        .failures
        .iter()
        .map(|(path, error)| json!({ "path": path, "error": error }))
        .collect();
    let totals: BTreeMap<&str, usize> = report
        .totals
        .iter()
        .map(|(category, n)| (category.label(), *n))
        .collect();
    json!({
        "version": 1,
        "checked": report.checked,
        "inputs": inputs,
        "failures": failures,
        "totals": totals,
    })
    .to_string()
}

/// `3 items (2 EMAIL, 1 IP)`: counts and labels only, never a value.
pub fn count_text(counts: &[(Category, usize)]) -> String {
    let total: usize = counts.iter().map(|(_, n)| n).sum();
    let noun = if total == 1 { "item" } else { "items" };
    if counts.is_empty() {
        return format!("{total} {noun}");
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(category, n)| format!("{n} {}", category.label()))
        .collect();
    format!("{total} {noun} ({})", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_lines_handles_chunked_marker_and_newlines() {
        let text = b"one\nveil:ignore\ntwo\n";
        let mut whole = OutputLines::default();
        whole.write_all(text).unwrap();
        let mut bytes = OutputLines::default();
        for b in text {
            bytes.write_all(&[*b]).unwrap();
        }
        assert_eq!(whole.newlines, [3, 15, 19]);
        assert_eq!(whole.newlines, bytes.newlines);
        assert_eq!(whole.marked, [1].into_iter().collect());
        assert_eq!(whole.marked, bytes.marked);
        let mut split = OutputLines::default();
        split.write_all(b"veil:ig\nnore").unwrap();
        assert!(split.marked.is_empty());
    }
}
