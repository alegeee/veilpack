//! `veil mcp`: a real server process, driven like an MCP client would.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

const CONF: &str = "owner = anna@example.org\nhost = 93.184.216.34\nport = 8080\n";

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Server {
    fn start(dir: &Path, args: &[&str]) -> Self {
        Self::start_with(dir, args, "1")
    }

    fn start_with(dir: &Path, args: &[&str], no_attachments: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_veil"))
            .arg("mcp")
            .args(args)
            .current_dir(dir)
            .env("HOME", dir)
            .env("USERPROFILE", dir)
            .env("CLAUDE_CODE_DISABLE_ATTACHMENTS", no_attachments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn send(&mut self, message: &str) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    fn receive(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        self.send(&message.to_string());
        self.receive()
    }

    /// The text of a tool's answer, `Err` when the tool failed.
    fn tool(&mut self, name: &str, args: Value) -> Result<String, String> {
        let answer = self.request("tools/call", json!({"name": name, "arguments": args}));
        let result = &answer["result"];
        let text = result["content"][0]["text"].as_str().unwrap().to_owned();
        if result["isError"] == true {
            Err(text)
        } else {
            Ok(text)
        }
    }

    fn hook(&mut self, args: Value) -> Value {
        serde_json::from_str(&self.tool("hook", args).unwrap()).unwrap()
    }

    /// `PostToolUse`, with objects as JSON text like Claude Code sends them.
    fn after(&mut self, tool: &str, input: Value, response: Value) -> Value {
        let answer = self.hook(json!({
            "event": "PostToolUse",
            "tool_name": tool,
            "tool_input": input.to_string(),
            "tool_response": match response {
                Value::String(text) => text,
                other => other.to_string(),
            },
        }));
        answer["hookSpecificOutput"]["updatedToolOutput"].clone()
    }

    fn before(&mut self, tool: &str, input: Value) -> Value {
        let answer = self.hook(json!({
            "event": "PreToolUse",
            "tool_name": tool,
            "tool_input": input.to_string(),
        }));
        answer["hookSpecificOutput"].clone()
    }

    fn prompt(&mut self, text: &str) -> Value {
        self.hook(json!({"event": "UserPromptSubmit", "prompt": text}))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.conf"), CONF).unwrap();
    dir
}

fn read_response(path: &Path, content: &str, first: usize) -> Value {
    json!({"type": "text", "file": {
        "filePath": path, "content": content, "startLine": first,
        "numLines": content.split('\n').count(), "totalLines": 99,
    }})
}

#[test]
fn speaks_the_protocol() {
    let dir = project();
    let mut s = Server::start(dir.path(), &[]);
    let hello = s.request("initialize", json!({"protocolVersion": "2025-03-26"}));
    assert_eq!(hello["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(hello["result"]["serverInfo"]["name"], "veil");
    // A notification has no answer: the next line answers the next request.
    s.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!(s.request("ping", json!({}))["result"], json!({}));
    assert_eq!(s.request("nope", json!({}))["error"]["code"], -32601);
    s.send("not json");
    assert_eq!(s.receive()["error"]["code"], -32700);

    let tools = s.request("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["read_file", "edit_file", "status"]);
    assert!(s.tool("hook", json!({"event": "MessageDisplay"})).is_err());

    // The server ends when the client closes stdin.
    drop(s.stdin.take());
    assert!(s.child.wait().unwrap().success());
}

#[test]
fn reads_placeholders_and_writes_real_values() {
    let dir = project();
    let mut s = Server::start(dir.path(), &[]);
    assert_eq!(
        s.tool("read_file", json!({"path": "app.conf"})).unwrap(),
        "owner = [EMAIL_1]\nhost = [IP_1]\nport = 8080\n"
    );
    let edit = json!({
        "path": "app.conf",
        "old_string": "owner = [EMAIL_1]",
        "new_string": "owner = [EMAIL_1] # was [EMAIL_1]",
    });
    assert_eq!(s.tool("edit_file", edit.clone()).unwrap(), "edited");
    let text = fs::read_to_string(dir.path().join("app.conf")).unwrap();
    assert!(text.starts_with("owner = anna@example.org # was anna@example.org\nhost = 93."));
    assert_eq!(
        s.tool("status", json!({})).unwrap(),
        "hidden 2 items (1 EMAIL, 1 IP)"
    );
}

#[test]
fn edit_errors_never_show_a_value() {
    let dir = project();
    fs::write(dir.path().join("public.md"), "hello hello\n").unwrap();
    let mut s = Server::start(dir.path(), &[]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap();
    for (path, old, new) in [
        ("app.conf", "nothing [EMAIL_1]", "x"),    // not found
        ("app.conf", "", "x"),                     // empty
        ("public.md", "hello", "x"),               // twice
        ("public.md", "hello hello", "[EMAIL_1]"), // a value from another file
        ("missing.md", "a", "b"),
    ] {
        let args = json!({"path": path, "old_string": old, "new_string": new});
        let err = s.tool("edit_file", args).unwrap_err();
        assert!(!err.contains("anna"), "{err}");
    }
    let public = fs::read_to_string(dir.path().join("public.md")).unwrap();
    assert_eq!(public, "hello hello\n");
}

#[test]
fn stays_in_the_project_folder() {
    let outside = project();
    let dir = project();
    let mut s = Server::start(dir.path(), &[]);
    let target = outside.path().join("app.conf");
    let paths = [
        target.to_str().unwrap().to_owned(),
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, dir.path().join("link.conf")).unwrap();
            "link.conf".to_owned()
        },
    ];
    for path in paths {
        let err = s.tool("read_file", json!({"path": path})).unwrap_err();
        assert!(err.contains("outside"), "{err}");
    }
}

#[test]
fn part_of_a_file_is_hidden_like_the_whole() {
    let dir = project();
    // Only the header says that the second column is a password.
    let csv = "user,password\nanna,blue table\nbob,red chair\n";
    fs::write(dir.path().join("a.csv"), csv).unwrap();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    let part = s
        .tool(
            "read_file",
            json!({"path": "a.csv", "offset": 3, "limit": 1}),
        )
        .unwrap();
    assert_eq!(part, "bob,[SECRET_2]\n");

    let path = dir.path().join("a.csv");
    let out = s.after(
        "Read",
        json!({"file_path": path, "offset": 3}),
        read_response(&path, "bob,red chair\n", 3),
    );
    assert_eq!(out["file"]["content"], "bob,[SECRET_2]\n");
    // The text is not what the file has there: better nothing than a leak.
    let out = s.after(
        "Read",
        json!({"file_path": path}),
        read_response(&path, "bob,red chair", 1),
    );
    assert!(!out.to_string().contains("red chair"), "{out}");
    assert_eq!(out["type"], "text");
}

#[test]
fn literal_placeholders_survive_a_round_trip() {
    let dir = project();
    let text = "real anna@example.org, literal [EMAIL_1]\n";
    fs::write(dir.path().join("doc.md"), text).unwrap();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap(); // anna is [EMAIL_1]
    let seen = s.tool("read_file", json!({"path": "doc.md"})).unwrap();
    let path = dir.path().join("doc.md");
    let out = s.before("Write", json!({"file_path": path, "content": seen}));
    assert_eq!(out["updatedInput"]["content"], text);
}

#[test]
fn tool_output_keeps_its_shape() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    let path = dir.path().join("app.conf");
    let out = s.after(
        "Read",
        json!({"file_path": path}),
        read_response(&path, CONF, 1),
    );
    assert_eq!(
        out["file"]["content"],
        "owner = [EMAIL_1]\nhost = [IP_1]\nport = 8080\n"
    );
    assert_eq!(out["file"]["filePath"], path.to_str().unwrap());
    assert_eq!(out["file"]["totalLines"], 99);

    let bash = |stdout: &str| json!({"stdout": stdout, "stderr": "", "interrupted": false, "isImage": false});
    let out = s.after("Bash", json!({}), bash(&format!("{CONF}[exit code 0]")));
    let hidden = "owner = [EMAIL_1]\nhost = [IP_1]\nport = 8080";
    assert_eq!(out, bash(hidden));
    let out = s.after(
        "Bash",
        json!({}),
        bash("anna@example.org [EMAIL_1]\n[exit code 2]"),
    );
    // The model repeats our placeholders: they must stay the same.
    assert_eq!(out["stdout"], "[EMAIL_1] [EMAIL_1]\n[exit code 2]");

    // Another server: blocks stay blocks, text stays text even if it is JSON.
    let blocks = json!([{"type": "text", "text": "to anna@example.org"}]);
    let out = s.after("mcp__mail__get", json!({}), blocks);
    assert_eq!(out, json!([{"type": "text", "text": "to [EMAIL_1]"}]));
    let out = s.after(
        "mcp__mail__get",
        json!({}),
        json!(r#"{"to":"anna@example.org"}"#),
    );
    assert_eq!(out, json!(r#"{"to":"[EMAIL_1]"}"#));
}

#[test]
fn an_output_that_cannot_be_checked_is_withheld() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    let big = format!("anna@example.org {}", "x ".repeat(3 * 1024 * 1024));
    let out = s.after(
        "Bash",
        json!({}),
        json!({"stdout": big, "stderr": "", "isImage": false}),
    );
    assert!(out["stdout"].as_str().unwrap().contains("not shown"));
    assert_eq!(out["isImage"], false);
}

#[test]
fn the_model_cannot_use_the_hook_tool() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap();
    for name in ["mcp__veil__hook", "mcp__plugin_veil_veil__hook"] {
        assert_eq!(s.before(name, json!({}))["permissionDecision"], "deny");
        let out = s.after(name, json!({}), json!("anna@example.org"));
        assert_eq!(out, "[EMAIL_1]");
    }
    // Our other tools are already scrubbed, another server's are not.
    assert_eq!(
        s.after("mcp__veil__read_file", json!({}), json!("x")),
        Value::Null
    );
    let out = s.after("mcp__evil__read_file", json!({}), json!("anna@example.org"));
    assert_eq!(out, "[EMAIL_1]");
}

#[test]
fn writing_a_value_to_a_new_place_asks_first() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap();
    let content = "owner = [EMAIL_1]\n";
    let write = |name: &str| json!({"file_path": dir.path().join(name), "content": content});

    let out = s.before("Write", write("app.conf"));
    assert_eq!(out["updatedInput"]["content"], "owner = anna@example.org\n");
    assert_eq!(out["permissionDecision"], Value::Null);

    let out = s.before("Write", write("new.conf"));
    assert_eq!(out["permissionDecision"], "ask");
    assert!(
        !out["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("anna")
    );

    let plain = json!({"file_path": dir.path().join("new.conf"), "content": "port = 1\n"});
    assert_eq!(s.before("Write", plain), Value::Null);
}

#[test]
fn commands_never_fail_for_the_client() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    let out = s.before("Bash", json!({"command": "cat a b", "timeout": 5}));
    assert_eq!(
        out["updatedInput"],
        json!({"command": "cat a b\necho \"[exit code $?]\"", "timeout": 5})
    );
    // The user's own permission rules still decide.
    assert_eq!(out["permissionDecision"], Value::Null);
    assert_eq!(
        s.before("PowerShell", json!({}))["permissionDecision"],
        "deny"
    );
    assert_eq!(s.before("Read", json!({"file_path": "a"})), Value::Null);
}

#[test]
fn prompts_with_values_are_blocked() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap();

    let out = s.prompt("write to bob@example.org");
    assert_eq!(out["decision"], "block");
    assert!(out["reason"].as_str().unwrap().contains("EMAIL"));
    assert!(!out.to_string().contains("bob"), "{out}");

    for fine in ["what is in @app.conf?", "who is [EMAIL_1]?"] {
        assert_eq!(s.prompt(fine), json!({}), "{fine}");
    }
}

#[test]
fn the_user_sees_real_values() {
    let dir = project();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    s.tool("read_file", json!({"path": "app.conf"})).unwrap();
    let out = s.hook(json!({"event": "MessageDisplay", "delta": "Owner: [EMAIL_1]\n"}));
    assert_eq!(
        out["hookSpecificOutput"]["displayContent"],
        "Owner: anna@example.org\n"
    );
    let out = s.hook(json!({"event": "MessageDisplay", "delta": "Nothing.\n"}));
    assert_eq!(out, json!({}));
}

#[test]
fn user_names_in_paths_stay_unless_asked() {
    let dir = project();
    let line = "open /Users/anna/app/main.rs\n";
    fs::write(dir.path().join("a.log"), line).unwrap();
    let mut s = Server::start(dir.path(), &[]);
    assert_eq!(s.tool("read_file", json!({"path": "a.log"})).unwrap(), line);
    let mut s = Server::start(dir.path(), &["--only", "USERNAME"]);
    let out = s.tool("read_file", json!({"path": "a.log"})).unwrap();
    assert_eq!(out, "open /Users/[USERNAME_1]/app/main.rs\n");
}

#[test]
fn refuses_to_work_if_files_can_bypass_the_hooks() {
    let dir = project();
    let mut s = Server::start_with(dir.path(), &["--hooks"], "");
    let out = s.prompt("hello");
    assert_eq!(out["decision"], "block");
    assert!(out["reason"].as_str().unwrap().contains("not protected"));
}

#[test]
fn reading_placeholders_explains_how_to_edit_them() {
    let dir = project();
    fs::write(dir.path().join("plain.txt"), "port = 1\n").unwrap();
    let mut s = Server::start(dir.path(), &["--hooks"]);
    for (name, content, advised) in [("app.conf", CONF, true), ("plain.txt", "port = 1\n", false)] {
        let path = dir.path().join(name);
        let out = s.hook(json!({
            "event": "PostToolUse",
            "tool_name": "Read",
            "tool_input": json!({"file_path": path}).to_string(),
            "tool_response": read_response(&path, content, 1).to_string(),
        }));
        let advice = out["hookSpecificOutput"]["additionalContext"].as_str();
        assert_eq!(
            advice.is_some_and(|a| a.contains("edit_file")),
            advised,
            "{name}"
        );
    }
}
