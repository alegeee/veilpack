//! `veil guard`: a shell script plays the part of Claude Code.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

/// A fake `claude`: prints its version, or its environment and arguments.
fn fake_claude(dir: &Path, version: &str) -> String {
    let path = dir.join("claude");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; exit; fi\n\
         echo \"env=$CLAUDE_CODE_DISABLE_ATTACHMENTS\"\n\
         for a in \"$@\"; do printf '%s\\n' \"$a\"; done\nexit 7\n"
    );
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_owned()
}

fn guard(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_veil"))
        .arg("guard")
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env_remove("CLAUDE_CODE_DISABLE_ATTACHMENTS")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn starts_claude_with_the_protection_on() {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path(), "2.1.346 (Claude Code)");
    let out = guard(
        dir.path(),
        &["--skip", "IP", &claude, "-p", "fix it", "--verbose"],
    );
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "env=1");
    assert_eq!((lines[1], lines[3]), ("--mcp-config", "--settings"));
    assert_eq!(lines[5..], ["-p", "fix it", "--verbose"]);

    let server: Value = serde_json::from_str(lines[2]).unwrap();
    let server = &server["mcpServers"]["veil"];
    assert_eq!(
        server["args"],
        serde_json::json!(["mcp", "--hooks", "--skip", "IP"])
    );
    assert!(Path::new(server["command"].as_str().unwrap()).is_file());

    let settings: Value = serde_json::from_str(lines[4]).unwrap();
    assert_eq!(settings["disableAllHooks"], false);
    for event in [
        "PreToolUse",
        "PostToolUse",
        "UserPromptSubmit",
        "MessageDisplay",
    ] {
        let hook = &settings["hooks"][event][0]["hooks"][0];
        assert_eq!(hook["input"]["event"], event);
        assert_eq!(hook["onFailure"], "block");
    }
    // Nothing is left in the project or in the user's settings.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn refuses_what_it_cannot_protect() {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path(), "2.1.346 (Claude Code)");
    for args in [["--bare", "-p"], ["--settings", "{}"], ["agents", "--json"]] {
        let out = guard(dir.path(), &[&[claude.as_str()], &args[..]].concat());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("not be protected"), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty());
    }
    for (version, expected) in [
        ("2.1.294 (Claude Code)", "2.1.295 or later"),
        ("vim 9", "not Claude Code"),
    ] {
        let claude = fake_claude(dir.path(), version);
        let out = guard(dir.path(), &[&claude]);
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn the_check_fails_when_nothing_stops_the_message() {
    let dir = tempfile::tempdir().unwrap();
    let claude = fake_claude(dir.path(), "2.1.346 (Claude Code)");
    let out = guard(dir.path(), &["--check", &claude]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("NOT protected")
    );
}
