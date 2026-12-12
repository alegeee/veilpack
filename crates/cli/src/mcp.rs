//! `veil mcp`: a Model Context Protocol server on stdin/stdout.
//!
//! An AI agent reads and edits files through it and sees placeholders only.
//! No network: the client starts this process and talks to it through pipes.
//! The placeholder map lives in this process's RAM and is wiped when the
//! client closes stdin, or on Ctrl+C.

use std::io::{self, BufRead, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use veil_core::{Format, PlaceholderPolicy, Scrubber, scrub_stream};
use zeroize::Zeroizing;

use crate::hooks;
use crate::session::{Shared, lock};
use crate::target::CliResult;

/// The newest protocol version this server was written against.
const PROTOCOL: &str = "2025-06-18";

/// Larger files are refused: the answer would not fit in a model's context.
const MAX_FILE: u64 = 32 * 1024 * 1024;

const INSTRUCTIONS: &str = "\
VeilPack hides secrets and personal data. Placeholders such as [EMAIL_1] stand \
for real values that stay on the user's computer; the same value always has \
the same placeholder. Use them as they are, and never ask the user for the \
real value. To change text that contains a placeholder, use `edit_file`: the \
real values are put back in the file. Placeholders inside shell commands are \
NOT replaced, so don't use a command to write them to a file.";

/// What the tools and the hooks work on.
pub struct Guard<'a> {
    pub scrubber: &'a mut Scrubber,
    /// Canonical path of the folder the server was started in.
    pub root: &'a Path,
}

pub fn run(shared: &Shared, hooks: bool, report: Option<&Path>) -> CliResult<()> {
    let root = std::env::current_dir()?.canonicalize()?;
    // A panic message could quote the text being processed.
    std::panic::set_hook(Box::new(|_| eprintln!("veil mcp: internal error")));

    let mut stdin = io::stdin().lock();
    let mut line = Zeroizing::new(Vec::new());
    let mut hook_calls = 0;
    loop {
        line.clear();
        // Waiting for input WITHOUT holding the lock (see `session`).
        if stdin.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let answer = match serde_json::from_slice::<Value>(&line) {
            Ok(request) => {
                let mut scrubber = lock(shared);
                let mut guard = Guard {
                    scrubber: &mut scrubber,
                    root: &root,
                };
                let answer = respond(&mut guard, &request, hooks);
                if let Some(path) = report
                    && request["params"]["name"] == "hook"
                {
                    // After every call: the client may kill this process.
                    hook_calls += 1;
                    crate::guard::write_report(path, &scrubber, hook_calls).ok();
                }
                answer
            }
            Err(_) => Some(error(Value::Null, -32700, "invalid JSON")),
        };
        if let Some(answer) = answer {
            let mut out = io::stdout().lock();
            let text = Zeroizing::new(serde_json::to_string(&answer)?);
            writeln!(out, "{}", *text)?;
            out.flush()?;
        }
    }
    lock(shared).clear_vault();
    Ok(())
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The answer to one message, or `None` for a notification.
fn respond(guard: &mut Guard, request: &Value, hooks: bool) -> Option<Value> {
    let id = request.get("id")?.clone();
    let params = &request["params"];
    let result = match request["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "veil", "version": env!("CARGO_PKG_VERSION")},
            "instructions": INSTRUCTIONS,
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools(hooks)}),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or_default();
            let (text, is_error) = match call(guard, name, &params["arguments"], hooks) {
                Ok(text) => (text, false),
                Err(message) => (message, true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": is_error})
        }
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn tools(hooks: bool) -> Vec<Value> {
    let path = json!({"type": "string", "description": "File path, inside the project folder"});
    let mut tools = vec![
        json!({
            "name": "read_file",
            "description": "Read a text file. Secrets and personal data are shown as \
                            placeholders such as [EMAIL_1].",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "offset": {"type": "integer", "minimum": 1, "description": "First line, from 1"},
                    "limit": {"type": "integer", "minimum": 1, "description": "Number of lines"},
                },
                "required": ["path"],
            },
            "annotations": {"readOnlyHint": true},
        }),
        json!({
            "name": "edit_file",
            "description": "Replace text that occurs exactly once in a file. Placeholders \
                            in both strings are turned back into the real values, which \
                            are never shown. A value can only be put back in a file that \
                            already contains it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": path,
                    "old_string": {"type": "string"},
                    "new_string": {"type": "string"},
                },
                "required": ["path", "old_string", "new_string"],
            },
        }),
        json!({
            "name": "status",
            "description": "How many values have been hidden so far, per category.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": true},
        }),
    ];
    if hooks {
        tools.push(json!({
            "name": "hook",
            "description": "Internal: called by the hooks of `veil guard`. Not for the model.",
            "inputSchema": {"type": "object"},
        }));
    }
    tools
}

/// Run a tool. Errors never contain a value found in a file.
fn call(guard: &mut Guard, name: &str, args: &Value, hooks: bool) -> Result<String, String> {
    if name == "hook" && hooks {
        return Ok(hooks::answer(guard, args).to_string());
    }
    let run = AssertUnwindSafe(|| match name {
        "read_file" => read_file(guard, args),
        "edit_file" => edit_file(guard, args),
        "status" => Ok(status(guard.scrubber)),
        _ => Err(format!("unknown tool {name:?}")),
    });
    catch_unwind(run).unwrap_or_else(|_| Err("internal error".to_owned()))
}

fn text_arg<'v>(args: &'v Value, name: &str) -> Result<&'v str, String> {
    args[name]
        .as_str()
        .ok_or_else(|| format!("`{name}` is missing"))
}

/// Resolve symlinks, then refuse anything outside the project folder.
fn project_file(root: &Path, path: &str) -> Result<PathBuf, String> {
    let full = root
        .join(path)
        .canonicalize()
        .map_err(|e| format!("cannot open the file: {}", e.kind()))?;
    if !full.starts_with(root) {
        return Err("the file is outside the project folder".to_owned());
    }
    Ok(full)
}

/// The whole file as text.
pub fn load(path: &Path) -> Result<Zeroizing<String>, String> {
    let failed = |e: io::Error| format!("cannot read the file: {}", e.kind());
    let meta = std::fs::metadata(path).map_err(failed)?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    if meta.len() > MAX_FILE {
        return Err("the file is larger than 32 MiB".to_owned());
    }
    std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(failed)
}

/// Scrub `text`. A document that is not valid in `format` (a piece of JSON,
/// say) is scrubbed as plain text instead.
pub fn scrub(
    scrubber: &mut Scrubber,
    text: &str,
    format: Format,
    policy: PlaceholderPolicy,
) -> Result<String, String> {
    scrubber.set_placeholder_policy(policy);
    let mut attempt = |format| {
        scrubber
            .commit(&[] as &[&str], |s| {
                if policy == PlaceholderPolicy::Passthrough {
                    s.reserve_placeholders(text);
                }
                let mut out = Vec::with_capacity(text.len());
                scrub_stream(s, format, text.as_bytes(), &mut out)?;
                Ok(out)
            })
            .map(|(out, _)| out)
    };
    let out = match attempt(format) {
        Err(_) if format != Format::Plain => attempt(Format::Plain),
        result => result,
    };
    out.ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| "the text could not be checked, so it is not shown".to_owned())
}

/// Scrub a whole file. Text that only looks like one of our placeholders gets
/// its own, so that writing it back is exact.
pub fn scrub_file(scrubber: &mut Scrubber, path: &Path, text: &str) -> Result<String, String> {
    scrub(
        scrubber,
        text,
        Format::from_path(path),
        PlaceholderPolicy::Escape,
    )
}

fn read_file(guard: &mut Guard, args: &Value) -> Result<String, String> {
    let path = project_file(guard.root, text_arg(args, "path")?)?;
    // The whole file is scrubbed even when a part is asked for: the header of
    // a CSV column or the first line of a key may be outside that part.
    let text = scrub_file(guard.scrubber, &path, &load(&path)?)?;
    let first = args["offset"].as_u64().unwrap_or(1).max(1) as usize;
    let limit = args["limit"].as_u64().map_or(usize::MAX, |n| n as usize);
    Ok(text
        .split_inclusive('\n')
        .skip(first - 1)
        .take(limit)
        .collect())
}

/// Placeholders in `text` whose real value is NOT in `current`.
pub fn values_not_in(scrubber: &Scrubber, text: &str, current: &str) -> Result<usize, String> {
    let restorer = scrubber.vault().rehydrator().map_err(|e| e.to_string())?;
    let mut missing: Vec<&str> = Vec::new();
    for (start, _) in text.match_indices('[') {
        let Some(len) = text[start..].find(']') else {
            break;
        };
        let token = &text[start..=start + len];
        if token[1..].contains('[') {
            continue;
        }
        let value = Zeroizing::new(restorer.rehydrate(token));
        if *value != token && !current.contains(value.as_str()) && !missing.contains(&token) {
            missing.push(token);
        }
    }
    Ok(missing.len())
}

pub fn restore(scrubber: &Scrubber, text: &str) -> Result<Zeroizing<String>, String> {
    scrubber
        .vault()
        .rehydrate(text)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

fn edit_file(guard: &mut Guard, args: &Value) -> Result<String, String> {
    let path = project_file(guard.root, text_arg(args, "path")?)?;
    let (old, new) = (text_arg(args, "old_string")?, text_arg(args, "new_string")?);
    let current = load(&path)?;
    if values_not_in(guard.scrubber, new, &current)? > 0 {
        return Err(
            "`new_string` has a placeholder whose value is not in this file. \
                    Ask the user to add it."
                .to_owned(),
        );
    }
    let old = restore(guard.scrubber, old)?;
    let new = restore(guard.scrubber, new)?;
    match current.matches(old.as_str()).count() {
        _ if old.is_empty() => return Err("`old_string` is empty".to_owned()),
        1 => {}
        0 => return Err("`old_string` is not in the file".to_owned()),
        n => return Err(format!("`old_string` occurs {n} times: add more context")),
    }
    let edited = Zeroizing::new(current.replacen(old.as_str(), &new, 1));
    std::fs::write(&path, edited.as_bytes())
        .map_err(|e| format!("cannot write the file: {}", e.kind()))?;
    Ok("edited".to_owned())
}

fn status(scrubber: &Scrubber) -> String {
    match scrubber.counts() {
        counts if counts.is_empty() => "nothing hidden so far".to_owned(),
        counts => format!("hidden {}", crate::target::count_text(&counts)),
    }
}
