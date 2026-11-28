//! `veil`: command-line interface for VeilPack.
//!
//! Data goes to stdout, messages go to stderr, so `veil scrub` composes with
//! pipes: `cat prod.log | veil scrub | pbcopy`.

mod session;
mod target;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use veil_core::{Format, Scrubber};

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
    let cli = Cli::parse();
    let result = Scrubber::with_default_detectors()
        .map_err(Into::into)
        .and_then(|mut scrubber| match cli.command {
            Command::Scrub(args) => target::scrub_target(
                &mut scrubber,
                args.path.as_deref(),
                args.common.output.as_deref(),
                args.common.format.map(Into::into),
            ),
            Command::Session(args) => {
                let shared = std::sync::Arc::new(std::sync::Mutex::new(scrubber));
                session::install_ctrlc_wipe(&shared)?;
                session::run(
                    &shared,
                    args.path.as_deref(),
                    args.common.output.as_deref(),
                    args.common.format.map(Into::into),
                )
            }
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
