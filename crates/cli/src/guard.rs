//! `veil guard claude ...`: start Claude Code with `veil mcp` behind its hooks.
//!
//! Everything is passed on the command line and in the environment of that
//! one process: no settings file of the user is read or changed.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::{Value, json};
use veil_core::Scrubber;

use crate::RulesArgs;
use crate::hooks::NO_ATTACHMENTS;
use crate::target::CliResult;

/// First version that can block an action when a hook fails.
const MIN_VERSION: [u32; 3] = [2, 1, 295];

/// Options that would replace our settings, skip the hooks, or run the session
/// in another process or on another computer.
const REFUSED: [&str; 9] = [
    "--settings",
    "--bare",
    "--safe-mode",
    "--bg",
    "--background",
    "--cloud",
    "--environment",
    "--teleport",
    "--desktop",
];

/// Subcommands that open or drive sessions started elsewhere.
const REFUSED_COMMANDS: [&str; 5] = ["agents", "attach", "gateway", "respawn", "ultrareview"];

/// What `veil mcp` leaves for the report at the end: counts, never a value.
pub fn write_report(path: &Path, scrubber: &Scrubber, hook_calls: usize) -> io::Result<()> {
    let counts: Vec<Value> = scrubber
        .counts()
        .iter()
        .map(|(category, n)| json!([category.label(), n]))
        .collect();
    let values = scrubber.vault().len();
    let report = json!({"hook_calls": hook_calls, "values": values, "counts": counts});
    fs::write(path, report.to_string())
}

/// The sentence shown when the session ends.
fn report_text(report: &Value) -> String {
    if report["hook_calls"].as_u64().unwrap_or(0) == 0 {
        return "veil guard: the hooks never ran. If you sent a message, it was NOT protected: \
                try `veil guard --check claude`."
            .to_owned();
    }
    let counts: Vec<String> = report["counts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| format!("{} {}", c[1], c[0].as_str().unwrap_or_default()))
        .collect();
    if counts.is_empty() {
        return "veil guard: nothing to hide in this session".to_owned();
    }
    format!(
        "veil guard: {} different value(s) replaced with placeholders ({})",
        report["values"],
        counts.join(", ")
    )
}

/// Hooks and permissions, for `--settings`.
fn settings() -> Value {
    let hook = |event: &str, mut input: Value, every_tool: bool| {
        input["event"] = event.into();
        let mut group = json!({"hooks": [{
            "type": "mcp_tool",
            "server": "veil",
            "tool": "hook",
            "input": input,
            "onFailure": "block",
        }]});
        if every_tool {
            group["matcher"] = "*".into();
        }
        json!([group])
    };
    let tool = json!({"tool_name": "${tool_name}", "tool_input": "${tool_input}"});
    let mut after = tool.clone();
    after["tool_response"] = "${tool_response}".into();
    json!({
        "disableAllHooks": false,
        "permissions": {"allow": [
            // The line `veil mcp` adds to every command, and nothing else.
            "Bash(echo \"[exit code $?]\")",
            "mcp__veil__read_file",
            "mcp__veil__status",
        ]},
        "hooks": {
            "PreToolUse": hook("PreToolUse", tool, true),
            "PostToolUse": hook("PostToolUse", after, true),
            "UserPromptSubmit": hook("UserPromptSubmit", json!({"prompt": "${prompt}"}), false),
            "MessageDisplay": hook("MessageDisplay", json!({"delta": "${delta}"}), false),
        },
    })
}

/// `veil mcp --hooks ...`, for `--mcp-config`.
fn server(rules: &RulesArgs, report: Option<&Path>) -> CliResult<Value> {
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or("a path is not valid UTF-8")
    };
    let mut args = vec!["mcp".to_owned(), "--hooks".to_owned()];
    if let Some(config) = &rules.config {
        // The server may start in another folder.
        args.extend(["--config".to_owned(), text(&config.canonicalize()?)?]);
    }
    if rules.no_config {
        args.push("--no-config".to_owned());
    }
    for (option, labels) in [("--only", &rules.only), ("--skip", &rules.skip)] {
        if let Some(labels) = labels {
            args.extend([option.to_owned(), labels.join(",")]);
        }
    }
    if let Some(report) = report {
        args.extend(["--report-file".to_owned(), text(report)?]);
    }
    let veil = text(&std::env::current_exe()?)?;
    Ok(json!({"mcpServers": {"veil": {"command": veil, "args": args}}}))
}

/// `2.1.346 (Claude Code)` -> `[2, 1, 346]`.
fn version(text: &str) -> Option<[u32; 3]> {
    let mut parts = text.split_whitespace().next()?.splitn(3, '.');
    let mut next = || {
        let digits = parts.next()?.split(|c: char| !c.is_ascii_digit()).next()?;
        digits.parse().ok()
    };
    Some([next()?, next()?, next()?])
}

fn check_version(program: &OsStr) -> CliResult<()> {
    let name = program.display();
    let output = Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {name}: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let [a, b, c] = MIN_VERSION;
    match version(&text) {
        _ if !text.contains("Claude Code") => {
            Err(format!("{name} is not Claude Code, the only agent supported so far").into())
        }
        Some(found) if found >= MIN_VERSION => Ok(()),
        _ => Err(format!(
            "Claude Code {a}.{b}.{c} or later is needed, this is {}. Try `claude update`.",
            text.trim()
        )
        .into()),
    }
}

fn refused(args: &[OsString]) -> Option<&str> {
    let first = args.first().and_then(|arg| arg.to_str());
    if first.is_some_and(|arg| REFUSED_COMMANDS.contains(&arg)) {
        return first;
    }
    args.iter()
        .take_while(|arg| *arg != "--")
        .filter_map(|arg| arg.to_str())
        .map(|arg| arg.split('=').next().unwrap_or(arg))
        .find(|arg| REFUSED.contains(arg))
}

/// The command with our options first. `--mcp-config` takes any number of
/// values, so it must not be the last one before the user's own arguments.
fn protected(program: &OsStr, server: &Value) -> Command {
    let mut command = Command::new(program);
    command
        .env(NO_ATTACHMENTS, "1")
        .args(["--mcp-config", &server.to_string()])
        .args(["--settings", &settings().to_string()]);
    command
}

pub fn run(rules: &RulesArgs, check: bool, line: &[OsString]) -> CliResult<ExitCode> {
    if cfg!(windows) {
        return Err("`veil guard` does not work on Windows yet".into());
    }
    let (program, args) = line.split_first().ok_or("which program?")?;
    if let Some(option) = refused(args) {
        return Err(format!("`{option}` would not be protected").into());
    }
    check_version(program)?;
    if check {
        return self_test(program, rules);
    }
    // An editor or a script: give it Claude Code itself, so that signals, exit
    // code and output are its own.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return replace(protected(program, &server(rules, None)?).args(args));
    }
    let report = report_path();
    // Ctrl+C is for Claude Code: this process waits for the end.
    ctrlc::set_handler(|| {})?;
    let status = protected(program, &server(rules, Some(&report))?)
        .args(args)
        .status()?;
    let text = fs::read_to_string(&report).unwrap_or_default();
    fs::remove_file(&report).ok();
    let report = serde_json::from_str(&text).unwrap_or(Value::Null);
    eprintln!("{}", report_text(&report));
    let code = status.code().and_then(|code| u8::try_from(code).ok());
    Ok(ExitCode::from(code.unwrap_or(1)))
}

/// Become `command`. Returns only if it can't start.
#[cfg(unix)]
fn replace(command: &mut Command) -> CliResult<ExitCode> {
    use std::os::unix::process::CommandExt;
    Err(command.exec().into())
}

#[cfg(not(unix))]
fn replace(_: &mut Command) -> CliResult<ExitCode> {
    Err("not supported on this system".into())
}

fn report_path() -> PathBuf {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!("veil-guard-{}-{now}.json", std::process::id());
    std::env::temp_dir().join(name)
}

/// Send a message with a made-up address: the hooks must stop it before it
/// reaches the model.
fn self_test(program: &OsStr, rules: &RulesArgs) -> CliResult<ExitCode> {
    let output = protected(program, &server(rules, None)?)
        .args(["-p", "VeilPack test, please ignore: test@example.org"])
        .stdin(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    if text.contains("VeilPack: this message contains EMAIL") {
        println!("veil guard: OK, the hooks stopped a message with a made-up address");
        return Ok(ExitCode::SUCCESS);
    }
    Err(
        "the hooks did not stop a message with a made-up address: NOT protected. \
         Claude Code may be managed by your organization, or EMAIL may be turned off."
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(version("2.1.346 (Claude Code)"), Some([2, 1, 346]));
        assert_eq!(version("3.0.0-beta.1 (Claude Code)"), Some([3, 0, 0]));
        assert_eq!(version("hello"), None);
        assert!([2, 1, 272] < MIN_VERSION && [2, 2, 0] > MIN_VERSION);
    }

    #[test]
    fn options_that_turn_it_off() {
        let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(refused(&args(&["-p", "--bare"])), Some("--bare"));
        assert_eq!(refused(&args(&["--settings={}"])), Some("--settings"));
        assert_eq!(refused(&args(&["--model", "opus", "fix --bare"])), None);
        assert_eq!(refused(&args(&["--", "--bare"])), None);
        assert_eq!(refused(&args(&["attach", "x"])), Some("attach"));
    }

    #[test]
    fn reports() {
        let report = json!({"hook_calls": 4, "values": 2, "counts": [["EMAIL", 3], ["IP", 1]]});
        assert_eq!(
            report_text(&report),
            "veil guard: 2 different value(s) replaced with placeholders (3 EMAIL, 1 IP)"
        );
        assert!(report_text(&Value::Null).contains("NOT protected"));
    }
}
