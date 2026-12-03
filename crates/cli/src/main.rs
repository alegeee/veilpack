//! `veil`: command-line interface for VeilPack.
//!
//! Data goes to stdout, messages go to stderr, so `veil scrub` composes with
//! pipes: `cat prod.log | veil scrub | pbcopy`.

mod session;
mod target;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use veil_core::{Config, Format, Scrubber};

use crate::target::CliResult;

#[derive(Parser)]
#[command(
    name = "veil",
    version,
    about = "Offline, reversible sanitizer for logs, JSON and CSV: \
             hide secrets and personal data before pasting into an LLM."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scrub a file, a folder or stdin. Stateless: the placeholder map is discarded.
    Scrub(ScrubArgs),
    /// Scrub, then keep the map in RAM and open a prompt to rehydrate the AI's answer.
    Session(SessionArgs),
}

#[derive(Args)]
struct ScrubArgs {
    /// File or folder to scrub. Omit (or use `-`) to read stdin.
    path: Option<PathBuf>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct SessionArgs {
    /// File or folder to scrub when the session starts (optional).
    path: Option<PathBuf>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Args)]
struct CommonArgs {
    /// Output file, or output folder when the input is a folder. Default: stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Input format. Default: guessed from the file extension (plain for stdin).
    #[arg(short, long, value_enum)]
    format: Option<FormatArg>,
    /// Config file (allowlist, custom rules). Without it, only the user file
    /// ~/.config/veil/config.toml is read, if it exists. A `.veil.toml` in
    /// the current folder is never loaded on its own.
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Ignore ~/.config/veil/config.toml.
    #[arg(long)]
    no_config: bool,
    /// Print one summary line to stderr: `veil: masked 12 items (5 EMAIL, ...)`.
    #[arg(long)]
    summary: bool,
}

/// The user-level config, the only one loaded without `--config`.
fn user_config_path() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".config").join("veil").join("config.toml"))
}

/// Explicit `--config`, else the user file if present, else nothing.
/// Fail-closed: a config that exists but can't be read or parsed is an
/// error, never silently skipped. Whatever is loaded is announced on stderr.
fn load_config(common: &CommonArgs) -> CliResult<Option<Config>> {
    let path = match (&common.config, common.no_config) {
        (Some(path), _) => path.clone(),
        (None, true) => return Ok(None),
        (None, false) => match user_config_path() {
            Some(path) if path.is_file() => path,
            _ => return Ok(None),
        },
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
    let config = Config::from_toml(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    eprintln!(
        "veil: using config {} ({} allowlist entries, {} custom rules)",
        path.display(),
        config.allowlist.len(),
        config.custom_rules.len()
    );
    Ok(Some(config))
}

/// `veil: masked 12 items (5 EMAIL, 4 IP, 3 API_KEY)`.
fn summary_line(scrubber: &Scrubber) -> String {
    let counts = scrubber.counts();
    let total: usize = counts.iter().map(|(_, n)| n).sum();
    let noun = if total == 1 { "item" } else { "items" };
    if counts.is_empty() {
        return format!("veil: masked {total} {noun}");
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(category, n)| format!("{n} {}", category.label()))
        .collect();
    format!("veil: masked {total} {noun} ({})", parts.join(", "))
}

fn run(cli: Cli) -> CliResult<()> {
    let common = match &cli.command {
        Command::Scrub(args) => &args.common,
        Command::Session(args) => &args.common,
    };
    let mut scrubber = match load_config(common)? {
        Some(config) => Scrubber::from_config(&config)?,
        None => Scrubber::with_default_detectors()?,
    };
    let summary = common.summary;
    match cli.command {
        Command::Scrub(args) => {
            let result = target::scrub_target(
                &mut scrubber,
                args.path.as_deref(),
                args.common.output.as_deref(),
                args.common.format.map(Into::into),
            );
            // Also after a partial failure (e.g. one file of a folder): it says what was done.
            if summary {
                eprintln!("{}", summary_line(&scrubber));
            }
            result
        }
        Command::Session(args) => {
            let shared = std::sync::Arc::new(std::sync::Mutex::new(scrubber));
            session::install_ctrlc_wipe(&shared)?;
            session::run(
                &shared,
                args.path.as_deref(),
                args.common.output.as_deref(),
                args.common.format.map(Into::into),
                summary,
            )
        }
    }
}

/// CLI-side mirror of `veil_core::Format`, so the core doesn't depend on clap.
#[derive(Clone, Copy, ValueEnum)]
enum FormatArg {
    Plain,
    Json,
    Ndjson,
    Csv,
}

impl From<FormatArg> for Format {
    fn from(arg: FormatArg) -> Self {
        match arg {
            FormatArg::Plain => Format::Plain,
            FormatArg::Json => Format::Json,
            FormatArg::Ndjson => Format::Ndjson,
            FormatArg::Csv => Format::Csv,
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
