//! `veil session`: scrub, keep the vault in RAM, rehydrate the AI's answer.
//!
//! Nothing is ever written to disk except outputs the user asks for: the
//! placeholder map lives only in this process and is wiped when it ends,
//! including on Ctrl+C (see `install_ctrlc_wipe`).

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use veil_core::{Format, Scrubber};
use zeroize::Zeroizing;

use crate::target::{CliResult, scrub_target};

const HELP: &str = "\
commands:
  rehydrate             paste the AI's answer, end with a line containing only `.`
  rehydrate <file>      restore the original values in <file>, print to stdout
  scrub <path> [-o out] scrub more input in this session (same numbering)
  stats                 how many distinct values are hidden
  help                  show this help
  quit                  wipe the map from memory and exit";

/// The scrubber is shared with the Ctrl+C handler thread.
pub type Shared = Arc<Mutex<Scrubber>>;

/// Lock, recovering from poisoning: if a command panicked while holding the
/// lock, we still want to be able to wipe the vault.
pub fn lock(shared: &Shared) -> MutexGuard<'_, Scrubber> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// On Ctrl+C: wipe the vault, then exit with 130 (128 + SIGINT).
///
/// By default SIGINT kills the process without running any destructor, so
/// the vault would never be zeroized. `ctrlc` runs this closure on a normal
/// thread (not inside the raw signal handler), so locking a `Mutex` is fine.
/// The handler waits for the command in progress to release the lock: at
/// most the duration of one scrub. The prompt never holds the lock while
/// waiting for input, so an idle session is wiped immediately.
pub fn install_ctrlc_wipe(shared: &Shared) -> CliResult<()> {
    let shared = Arc::clone(shared);
    ctrlc::set_handler(move || {
        lock(&shared).clear_vault();
        eprintln!("\ninterrupted: map wiped from memory");
        std::process::exit(130);
    })?;
    Ok(())
}

pub fn run(
    shared: &Shared,
    path: Option<&Path>,
    output: Option<&Path>,
    format: Option<Format>,
    summary: bool,
) -> CliResult<()> {
    if path.is_some_and(|p| p == Path::new("-")) {
        return Err("a session reads commands from stdin: pass a file or folder, not `-`".into());
    }
    if path.is_some() {
        scrub_target(&mut lock(shared), path, output, format)?;
        if summary {
            eprintln!("{}", crate::summary_line(&lock(shared).counts()));
        }
    }
    eprintln!(
        "\nveil session: {} value(s) hidden. The map exists only in this process's RAM.\n{HELP}",
        lock(shared).vault().len()
    );

    let mut stdin = io::stdin().lock();
    let mut line = String::new();
    loop {
        eprint!("veil> ");
        io::stderr().flush()?;
        line.clear();
        // Waiting for input WITHOUT holding the lock.
        if stdin.read_line(&mut line)? == 0 {
            break; // EOF (Ctrl+D)
        }
        let input = line.trim();
        let (command, arg) = input.split_once(' ').unwrap_or((input, ""));
        let arg = arg.trim();
        // A failing command must not end the session (and wipe the map).
        let result = match command {
            "" => Ok(()),
            "rehydrate" if arg.is_empty() => rehydrate_pasted(shared, &mut stdin),
            "rehydrate" => rehydrate_file(&lock(shared), Path::new(arg)),
            "scrub" => scrub_command(&mut lock(shared), arg),
            "stats" => {
                eprintln!("{} distinct value(s) hidden", lock(shared).vault().len());
                Ok(())
            }
            "help" => {
                eprintln!("{HELP}");
                Ok(())
            }
            "quit" | "exit" => break,
            other => Err(format!("unknown command `{other}` (type `help`)").into()),
        };
        if let Err(err) = result {
            eprintln!("error: {err}");
        }
    }
    lock(shared).clear_vault();
    eprintln!("session closed, map wiped from memory");
    Ok(())
}

/// Read pasted text until a line with only `.` (or EOF), then print it rehydrated.
/// The paste is collected FIRST, without the lock, so Ctrl+C during a paste
/// still wipes the vault immediately.
fn rehydrate_pasted(shared: &Shared, stdin: &mut impl BufRead) -> CliResult<()> {
    eprintln!("paste the text, then a line with only `.`:");
    let mut pasted = Zeroizing::new(String::new());
    let mut line = String::new();
    loop {
        line.clear();
        if stdin.read_line(&mut line)? == 0 || line.trim_end() == "." {
            break;
        }
        pasted.push_str(&line);
    }
    let scrubber = lock(shared);
    let rehydrated = Zeroizing::new(scrubber.vault().rehydrate(&pasted)?);
    let mut out = io::stdout().lock();
    out.write_all(rehydrated.as_bytes())?;
    out.flush()?;
    Ok(())
}

fn rehydrate_file(scrubber: &Scrubber, path: &Path) -> CliResult<()> {
    // Built once, reused for every line. It borrows the vault: while it lives,
    // nothing can add entries to the vault (enforced by the compiler).
    let rehydrator = scrubber.vault().rehydrator()?;
    let mut reader = BufReader::new(File::open(path)?);
    let mut out = io::stdout().lock();
    let mut line = String::new();
    while reader.read_line(&mut line)? != 0 {
        out.write_all(rehydrator.rehydrate(&line).as_bytes())?;
        line.clear();
    }
    out.flush()?;
    Ok(())
}

/// `scrub <path>` or `scrub <path> -o <out>`.
fn scrub_command(scrubber: &mut Scrubber, arg: &str) -> CliResult<()> {
    if arg.is_empty() {
        return Err("usage: scrub <path> [-o <out>]".into());
    }
    let (path, output) = match arg.split_once(" -o ") {
        Some((p, o)) => (p.trim(), Some(Path::new(o.trim()))),
        None => (arg, None),
    };
    // stdin is already locked by the prompt: reading it again would deadlock.
    if path == "-" {
        return Err("inside a session, stdin is the prompt: pass a file or folder".into());
    }
    scrub_target(scrubber, Some(Path::new(path)), output, None)
}
