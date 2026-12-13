//! Answers to the hooks of Claude Code, for `veil mcp --hooks`.
//!
//! The hooks call the `hook` tool with the event and its fields. Claude Code
//! passes objects as JSON text. On any error the output of a tool is
//! withheld: letting it through would show the real values to the model.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use serde_json::{Value, json};
use veil_core::{Format, PlaceholderPolicy, Scrubber};

use crate::mcp::{Guard, load, restore, scrub, scrub_file, values_not_in};

const WITHHELD: &str = "[VeilPack could not check this output, so it is not shown]";

/// `Edit` looks for the placeholder itself in the file, and fails.
const EDIT_ADVICE: &str = "This file has VeilPack placeholders. To change text that \
     contains one, use the `edit_file` tool of the veil server, not Edit.";

/// Most text one answer may carry. Claude Code drops answers that are too
/// large, and then shows the model the original output.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;

/// Fields of Claude Code's own tools that are not shown as text, or that stop
/// working if changed: identifiers, paths and image data.
const KEEP: [&str; 9] = [
    "type",
    "mode",
    "filePath",
    "base64",
    "agentId",
    "taskId",
    "backgroundTaskId",
    "outputFile",
    "persistedOutputPath",
];

/// Names this server can have in Claude Code: configured, or in a plugin.
const OWN_TOOLS: [&str; 2] = ["mcp__veil__", "mcp__plugin_veil_veil__"];

/// Claude Code sends some file contents to the model without any tool, so no
/// hook sees them: `@file`, the editor selection, and a file that changed after
/// it was read. This variable turns that off. It must be set, or the real
/// values would leak there.
pub const NO_ATTACHMENTS: &str = "CLAUDE_CODE_DISABLE_ATTACHMENTS";

/// The JSON a hook must return. Never fails and never panics.
pub fn answer(guard: &mut Guard, args: &Value) -> Value {
    let event = args["event"].as_str().unwrap_or_default().to_owned();
    if event == "UserPromptSubmit" && std::env::var(NO_ATTACHMENTS).as_deref() != Ok("1") {
        return block(&format!(
            "VeilPack: not protected. Start Claude Code with {NO_ATTACHMENTS}=1."
        ));
    }
    let run = AssertUnwindSafe(|| match event.as_str() {
        "PreToolUse" => before_tool(guard, args),
        "PostToolUse" => after_tool(guard, args),
        "UserPromptSubmit" => prompt(guard, args),
        "MessageDisplay" => display(guard, args),
        _ => Ok(json!({})),
    });
    match catch_unwind(run).unwrap_or_else(|_| Err("internal error".to_owned())) {
        Ok(answer) => answer,
        Err(message) => match event.as_str() {
            "PreToolUse" => deny(&format!("VeilPack: {message}")),
            "PostToolUse" => {
                let mut output = response(args);
                withhold(&mut output);
                replace_output(output)
            }
            "UserPromptSubmit" => block(&format!("VeilPack: {message}")),
            _ => json!({}),
        },
    }
}

fn deny(reason: &str) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
}

fn block(reason: &str) -> Value {
    json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": true,
        },
    })
}

fn replace_output(output: Value) -> Value {
    json!({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": output,
    }})
}

fn own_tool(name: &str) -> Option<&str> {
    OWN_TOOLS
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
}

/// A hook field that holds an object: JSON text, or the object itself.
fn object(field: &Value) -> Value {
    match field {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        other => other.clone(),
    }
}

/// The tool's output with its original shape: a replacement with another
/// shape is ignored by Claude Code. The output of another MCP server can be
/// plain text that happens to be valid JSON, and must then stay text.
fn response(args: &Value) -> Value {
    let raw = &args["tool_response"];
    let Value::String(text) = raw else {
        return raw.clone();
    };
    let other_server = args["tool_name"]
        .as_str()
        .is_some_and(|name| name.starts_with("mcp__"));
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Array(blocks))
            if other_server && blocks.iter().all(|b| b["type"].is_string()) =>
        {
            Value::Array(blocks)
        }
        Ok(value) if !other_server && (value.is_object() || value.is_array()) => value,
        _ => raw.clone(),
    }
}

/// Replace every text of an output that can't be checked.
fn withhold(value: &mut Value) {
    each_text(value, true, &mut |text| {
        *text = WITHHELD.to_owned();
        Ok(())
    })
    .ok();
}

/// Call `change` on every text in `value`, skipping `KEEP` fields if `keep`.
fn each_text(
    value: &mut Value,
    keep: bool,
    change: &mut dyn FnMut(&mut String) -> Result<(), String>,
) -> Result<(), String> {
    match value {
        Value::String(text) => change(text),
        Value::Array(items) => items
            .iter_mut()
            .try_for_each(|item| each_text(item, keep, change)),
        // Image data of an MCP server.
        Value::Object(fields) if fields.get("type").is_some_and(|t| t == "image") => Ok(()),
        Value::Object(fields) => fields
            .iter_mut()
            .filter(|(name, _)| !(keep && KEEP.contains(&name.as_str())))
            .try_for_each(|(_, field)| each_text(field, keep, change)),
        _ => Ok(()),
    }
}

fn before_tool(guard: &mut Guard, args: &Value) -> Result<Value, String> {
    let name = args["tool_name"].as_str().unwrap_or_default();
    let mut input = object(&args["tool_input"]);
    match name {
        "Bash" => {
            let command = input["command"].as_str().ok_or("no command")?;
            input["command"] = checked_command(command).into();
            Ok(json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "updatedInput": input,
            }}))
        }
        "Write" => restore_input(guard.scrubber, input, "file_path", "content"),
        "Edit" => restore_input(guard.scrubber, input, "file_path", "new_string"),
        "NotebookEdit" => restore_input(guard.scrubber, input, "notebook_path", "new_source"),
        "PowerShell" | "Monitor" => Ok(deny(&format!(
            "VeilPack can't check the output of {name}. Use Bash."
        ))),
        // Only the hooks may call it: its answers can contain real values.
        _ if own_tool(name) == Some("hook") => Ok(deny("This tool is for the hooks only.")),
        _ => Ok(json!({})),
    }
}

/// Make a command succeed whatever happens: Claude Code does not let a hook
/// change the output of a failed command. The last line is an `echo`, so the
/// user's permission rules keep working and need only one more entry.
fn checked_command(command: &str) -> String {
    const REPORT: &str = "echo \"[exit code $?]\"";
    if may_end_shell(command) {
        // The subshell takes the exit; Claude Code may ask before running it.
        format!("(\n{command}\n)\n{REPORT}")
    } else {
        format!("{command}\n{REPORT}")
    }
}

/// Whether a command might end the shell before its last line.
fn may_end_shell(command: &str) -> bool {
    const WORDS: [&str; 10] = [
        "exit", "exec", "set", "setopt", "kill", "return", "source", "eval", "trap", "readonly",
    ];
    let word = |c: char| !(c.is_alphanumeric() || c == '_');
    if command.split(word).any(|w| WORDS.contains(&w)) {
        return true;
    }
    // `$((1/0))`, `${NAME:?}` (but not `${NAME}`), `~nobody` (but not `~/`)
    // and `. script` can be fatal in zsh or bash.
    let after = |mark: &str, risky: fn(&str) -> bool| {
        command
            .match_indices(mark)
            .any(|(at, _)| risky(&command[at + mark.len()..]))
    };
    command.contains("$((")
        || after("${", |rest| {
            !rest
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .starts_with('}')
        })
        || after("~", |rest| rest.starts_with(|c: char| c.is_alphabetic()))
        || command
            .split(['\n', ';', '&', '|', '(', '{'])
            .any(|part| part.trim_start().starts_with(". "))
}

/// Put the real values back in what a tool is about to write. A value that
/// the file doesn't have yet is written only if the user agrees.
fn restore_input(
    scrubber: &Scrubber,
    mut input: Value,
    path: &str,
    field: &str,
) -> Result<Value, String> {
    let Some(text) = input[field].as_str() else {
        return Ok(json!({}));
    };
    let restored = restore(scrubber, text)?;
    if *restored == text {
        return Ok(json!({}));
    }
    let path = input[path].as_str().unwrap_or_default();
    let current = load(Path::new(path)).unwrap_or_default();
    let added = values_not_in(scrubber, text, &current)?;
    input[field] = restored.as_str().into();
    let mut output = json!({"hookEventName": "PreToolUse", "updatedInput": input});
    if added > 0 {
        output["permissionDecision"] = "ask".into();
        output["permissionDecisionReason"] =
            format!("VeilPack: this writes {added} real value(s) to a file without them.").into();
    }
    Ok(json!({"hookSpecificOutput": output}))
}

fn after_tool(guard: &mut Guard, args: &Value) -> Result<Value, String> {
    let name = args["tool_name"].as_str().unwrap_or_default();
    // Already scrubbed. `hook` is not: the model must not have called it.
    if own_tool(name).is_some_and(|tool| tool != "hook") {
        return Ok(json!({}));
    }
    let mut output = response(args);
    if args["tool_response"].as_str().map_or(0, str::len) > MAX_OUTPUT {
        return Err("too large".to_owned());
    }
    let keep = !name.starts_with("mcp__");
    let shown = if name == "Read" && output["file"]["content"].is_string() {
        let path = object(&args["tool_input"])["file_path"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Some(read_output(
            guard.scrubber,
            Path::new(&path),
            &output["file"],
        )?)
    } else {
        None
    };
    let mut advice = None;
    if let Some(text) = shown {
        if output["file"]["content"] != text.as_str() {
            advice = Some(EDIT_ADVICE);
        }
        output["file"]["content"] = text.into();
    } else {
        let scrubber = &mut *guard.scrubber;
        each_text(&mut output, keep, &mut |text| {
            *text = scrub(
                scrubber,
                text,
                Format::Plain,
                PlaceholderPolicy::Passthrough,
            )?;
            Ok(())
        })?;
    }
    if name == "Bash"
        && let Some(stdout) = output["stdout"].as_str()
        && let Some(rest) = stdout.strip_suffix("[exit code 0]")
    {
        output["stdout"] = rest.trim_end_matches('\n').into();
    }
    let mut answer = replace_output(output);
    if let Some(advice) = advice {
        answer["hookSpecificOutput"]["additionalContext"] = advice.into();
    }
    Ok(answer)
}

/// What `Read` shows, as a part of the whole scrubbed file: the header of a
/// CSV column or the first line of a key may be outside the part shown.
fn read_output(scrubber: &mut Scrubber, path: &Path, file: &Value) -> Result<String, String> {
    let shown = file["content"].as_str().unwrap_or_default();
    let whole = load(path)?;
    let scrubbed = scrub_file(scrubber, path, &whole)?;
    let plain = |text: &str| text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let (whole, scrubbed) = (plain(&whole), plain(&scrubbed));
    if whole == shown {
        return Ok(scrubbed);
    }
    let first = (file["startLine"].as_u64().unwrap_or(1).max(1) - 1) as usize;
    let count = shown.split('\n').count();
    let part = |text: &str| {
        let lines: Vec<&str> = text.split('\n').skip(first).take(count).collect();
        lines.join("\n")
    };
    // A value over several lines becomes one: the line numbers would be wrong.
    if whole.split('\n').count() != scrubbed.split('\n').count() || part(&whole) != shown {
        return Err("only a part was read".to_owned());
    }
    Ok(part(&scrubbed))
}

fn prompt(guard: &mut Guard, args: &Value) -> Result<Value, String> {
    let text = args["prompt"].as_str().unwrap_or_default();
    let found = labels_in(guard.scrubber, text)?;
    if !found.is_empty() {
        return Ok(block(&format!(
            "VeilPack: this message contains {found}. Remove it, or save it in a file and name \
             the file."
        )));
    }
    Ok(json!({}))
}

/// `EMAIL, IP`: the categories found in `text`, without hiding anything.
fn labels_in(scrubber: &mut Scrubber, text: &str) -> Result<String, String> {
    scrubber.set_placeholder_policy(PlaceholderPolicy::Passthrough);
    let (_, values) = scrubber
        .preview(&[] as &[&str], |s| {
            s.reserve_placeholders(text);
            veil_core::scrub_stream(s, Format::Plain, text.as_bytes(), std::io::sink())
        })
        .map_err(|_| "the text could not be checked".to_owned())?;
    let mut labels: Vec<&str> = Vec::new();
    for value in values.iter().filter(|v| v.placeholder.is_some()) {
        if !labels.contains(&value.category.label()) {
            labels.push(value.category.label());
        }
    }
    Ok(labels.join(", "))
}

/// Real values on the user's screen only: the model and the saved
/// conversation keep the placeholders.
fn display(guard: &mut Guard, args: &Value) -> Result<Value, String> {
    let text = args["delta"].as_str().unwrap_or_default();
    let restored = restore(guard.scrubber, text)?;
    if *restored == text {
        return Ok(json!({}));
    }
    Ok(json!({"hookSpecificOutput": {
        "hookEventName": "MessageDisplay",
        "displayContent": restored.as_str(),
    }}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_risky_commands_get_a_subshell() {
        for safe in [
            "cat a.conf",
            "cd .. && ls . ",
            "cat ~/notes ${HOME}/x | grep y",
            "git commit -m 'Done. Next'",
            "cat <<EOF\ntext\nEOF",
        ] {
            assert!(!may_end_shell(safe), "{safe}");
        }
        for risky in [
            "cat a; exit 3",
            "set -e; false",
            "echo ${NOPE:?missing}",
            "echo $((1/0))",
            "ls ~nobody",
            "cat a; . ./env.sh",
            "source env.sh",
        ] {
            assert!(may_end_shell(risky), "{risky}");
        }
    }
}
