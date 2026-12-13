//! `veil`: command-line interface for VeilPack.
//!
//! Data goes to stdout, messages go to stderr, so `veil scrub` composes with
//! pipes: `cat prod.log | veil scrub | pbcopy`.

mod guard;
mod hooks;
mod mcp;
mod session;
mod target;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use veil_core::{CategoryFilter, Config, Format, Scrubber};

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
    /// Serve an AI agent over MCP (stdin/stdout): it reads and edits the files
    /// of the current folder and sees placeholders only. The map stays in RAM.
    Mcp(McpArgs),
    /// Start Claude Code so that it sees placeholders instead of secrets and
    /// personal data: `veil guard claude`. No settings file is changed.
    Guard(GuardArgs),
}

#[derive(Args)]
struct GuardArgs {
    #[command(flatten)]
    rules: RulesArgs,
    /// Test the protection with a made-up value, then exit.
    #[arg(long)]
    check: bool,
    /// Claude Code and its own arguments, e.g. `claude --continue`.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<std::ffi::OsString>,
}

#[derive(Args)]
struct McpArgs {
    #[command(flatten)]
    rules: RulesArgs,
    /// Also answer the hooks of an AI agent, so that what its own tools print
    /// is scrubbed too.
    #[arg(long)]
    hooks: bool,
    /// Where to keep the counts for the report of `veil guard`.
    #[arg(long, hide = true)]
    report_file: Option<PathBuf>,
}

#[derive(Args)]
struct ScrubArgs {
    /// File or folder to scrub. Omit (or use `-`) to read stdin.
    path: Option<PathBuf>,
    #[command(flatten)]
    common: CommonArgs,
    /// Only check: write nothing, print `path: N items (labels)` to stderr for
    /// each input with findings (never a value). Exit code 0 = nothing found,
    /// 1 = something found, 2 = error. For pre-commit hooks and CI.
    /// Findings on a line containing `veil:ignore` are not counted; this
    /// applies only to `--check`, a normal scrub still hides them.
    #[arg(long, conflicts_with = "output")]
    check: bool,
    /// With `--check`: `text` (stderr lines) or `json` (one document on
    /// stdout with paths, line numbers and labels).
    #[arg(long, value_enum, default_value = "text", requires = "check")]
    report: ReportArg,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ReportArg {
    Text,
    Json,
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
    #[command(flatten)]
    rules: RulesArgs,
    /// Print one summary line to stderr: `veil: masked 12 items (5 EMAIL, ...)`.
    #[arg(long)]
    summary: bool,
}

/// What to hide: shared by every command.
#[derive(Args)]
struct RulesArgs {
    /// Config file (allowlist, custom rules). Without it, only the user file
    /// ~/.config/veil/config.toml is read, if it exists. A `.veil.toml` in
    /// the current folder is never loaded on its own.
    #[arg(long, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Ignore ~/.config/veil/config.toml.
    #[arg(long)]
    no_config: bool,
    /// Hide only these categories, e.g. `--only secrets,IBAN`. Names are the
    /// placeholder labels, custom rules included, plus the group `secrets`
    /// (API_KEY, SECRET, URL_CREDENTIALS). Replaces `[categories]` of the config.
    #[arg(
        long,
        value_name = "LABELS",
        value_delimiter = ',',
        conflicts_with = "skip"
    )]
    only: Option<Vec<String>>,
    /// Hide everything but these categories, e.g. `--skip IP`. Same names.
    #[arg(long, value_name = "LABELS", value_delimiter = ',')]
    skip: Option<Vec<String>>,
}

/// The user-level config, the only one loaded without `--config`.
fn user_config_path() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".config").join("veil").join("config.toml"))
}

/// Explicit `--config`, else the user file if present, else nothing.
/// Fail-closed: a config that exists but can't be read or parsed is an
/// error, never silently skipped. Whatever is loaded is announced on stderr.
fn load_config(rules: &RulesArgs) -> CliResult<Option<Config>> {
    let path = match (&rules.config, rules.no_config) {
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
fn summary_line(counts: &[(veil_core::Category, usize)]) -> String {
    format!("veil: masked {}", target::count_text(counts))
}

/// What a successful run found, for the exit code of `--check`.
enum Outcome {
    Done,
    Clean,
    Found,
    /// The exit code of another program.
    Exit(ExitCode),
}

fn run(cli: Cli) -> CliResult<Outcome> {
    let (rules, summary) = match &cli.command {
        Command::Scrub(args) => (&args.common.rules, args.common.summary),
        Command::Session(args) => (&args.common.rules, args.common.summary),
        Command::Mcp(args) => (&args.rules, false),
        Command::Guard(args) => (&args.rules, false),
    };
    let mut config = load_config(rules)?.unwrap_or_default();
    if rules.only.is_some() || rules.skip.is_some() {
        config.categories = CategoryFilter {
            only: rules.only.clone(),
            skip: rules.skip.clone(),
        };
    }
    // An agent can't open `/Users/[USERNAME_1]/app`: names in paths stay,
    // unless the user chose the categories.
    if matches!(cli.command, Command::Mcp(_) | Command::Guard(_))
        && config.categories.only.is_none()
        && config.categories.skip.is_none()
    {
        config.categories.skip = Some(vec!["USERNAME".to_owned()]);
    }
    let mut scrubber = Scrubber::from_config(&config)?;
    // Something is left in clear on purpose: never silently.
    if let Some(text) = config.categories.describe() {
        eprintln!("veil: {text}");
    }
    match cli.command {
        Command::Scrub(args) => {
            if args.check {
                let report = target::check_target(
                    &mut scrubber,
                    args.path.as_deref(),
                    args.common.format.map(Into::into),
                    args.report == ReportArg::Text,
                )?;
                if args.report == ReportArg::Json {
                    println!("{}", target::json_report(&report));
                }
                if summary {
                    // Same order as the per-input lines: most frequent first.
                    let mut totals: Vec<_> = report.totals.iter().map(|(c, n)| (*c, *n)).collect();
                    totals.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
                    eprintln!("{}", summary_line(&totals));
                }
                // An error wins over findings: the check did not see everything.
                if !report.failures.is_empty() {
                    let n = report.failures.len();
                    return Err(format!("{n} input(s) could not be checked").into());
                }
                return Ok(if report.totals.is_empty() {
                    Outcome::Clean
                } else {
                    Outcome::Found
                });
            }
            let result = target::scrub_target(
                &mut scrubber,
                args.path.as_deref(),
                args.common.output.as_deref(),
                args.common.format.map(Into::into),
            );
            // Also after a partial failure (e.g. one file of a folder): it says what was done.
            if summary {
                eprintln!("{}", summary_line(&scrubber.counts()));
            }
            result.map(|()| Outcome::Done)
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
            .map(|()| Outcome::Done)
        }
        Command::Mcp(args) => {
            let shared = std::sync::Arc::new(std::sync::Mutex::new(scrubber));
            session::install_ctrlc_wipe(&shared)?;
            mcp::run(&shared, args.hooks, args.report_file.as_deref()).map(|()| Outcome::Done)
        }
        // The config was loaded above: a mistake in it is reported here, not
        // inside Claude Code.
        Command::Guard(args) => {
            guard::run(&args.rules, args.check, &args.command).map(Outcome::Exit)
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
    let cli = Cli::parse();
    let check = matches!(&cli.command, Command::Scrub(args) if args.check);
    match run(cli) {
        Ok(Outcome::Done | Outcome::Clean) => ExitCode::SUCCESS,
        Ok(Outcome::Found) => ExitCode::from(1),
        Ok(Outcome::Exit(code)) => code,
        Err(err) => {
            eprintln!("error: {err}");
            // `--check` keeps 1 for "found", so an error must be told apart.
            ExitCode::from(if check { 2 } else { 1 })
        }
    }
}
