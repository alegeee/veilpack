//! Resolve "what to scrub" (stdin, a file, a folder) and "where to write it".

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::Path;

use veil_core::{Category, Format, Scrubber, scrub_stream, walk};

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

/// Result of `veil scrub --check`: per-category totals over all inputs, and
/// how many inputs could not be read.
#[derive(Default)]
pub struct CheckReport {
    pub totals: BTreeMap<Category, usize>,
    pub failures: usize,
}

/// `--check`: run the normal scrub pipeline into a sink, so the verdict is
/// the one a real scrub would give, and report only paths, counts and labels.
/// Each input is counted on its own; nothing is written anywhere.
pub fn check_target(
    scrubber: &mut Scrubber,
    path: Option<&Path>,
    format: Option<Format>,
) -> CliResult<CheckReport> {
    let mut report = CheckReport::default();
    match path {
        None => check_one(
            scrubber,
            &mut report,
            "<stdin>",
            Format::Plain,
            format,
            || Ok(Box::new(io::stdin().lock())),
        ),
        Some(p) if p == Path::new("-") => check_one(
            scrubber,
            &mut report,
            "<stdin>",
            Format::Plain,
            format,
            || Ok(Box::new(io::stdin().lock())),
        ),
        Some(p) if p.is_dir() => {
            let walk = walk(p)?;
            for err in &walk.errors {
                eprintln!("warning: {err}");
            }
            for file in &walk.files {
                let name = file.strip_prefix(p).unwrap_or(file).display().to_string();
                check_file(scrubber, &mut report, &name, file, format);
            }
        }
        Some(p) => check_file(scrubber, &mut report, &p.display().to_string(), p, format),
    }
    Ok(report)
}

fn check_file(
    scrubber: &mut Scrubber,
    report: &mut CheckReport,
    name: &str,
    path: &Path,
    format: Option<Format>,
) {
    check_one(
        scrubber,
        report,
        name,
        Format::from_path(path),
        format,
        || {
            let file = File::open(path).map_err(|e| with_path(e, path))?;
            Ok(Box::new(BufReader::new(file)))
        },
    );
}

fn check_one(
    scrubber: &mut Scrubber,
    report: &mut CheckReport,
    name: &str,
    guessed: Format,
    format: Option<Format>,
    open: impl FnOnce() -> CliResult<Box<dyn io::BufRead>>,
) {
    scrubber.clear_vault();
    let result = open().and_then(|reader| {
        scrub_stream(scrubber, format.unwrap_or(guessed), reader, io::sink())?;
        Ok(())
    });
    if let Err(err) = result {
        report.failures += 1;
        eprintln!("failed: {name}: {err}");
        return;
    }
    let counts = scrubber.counts();
    if counts.is_empty() {
        return;
    }
    for (category, n) in &counts {
        *report.totals.entry(*category).or_default() += n;
    }
    eprintln!("{name}: {}", count_text(&counts));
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
