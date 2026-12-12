//! End-to-end tests: run the real `veil` binary as a child process.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `veil` with HOME pointing at an empty folder, so the developer's own
/// ~/.config/veil/config.toml can never change a test's outcome.
fn veil_cmd() -> Command {
    veil_cmd_home(&std::env::temp_dir().join("veil-cli-tests-empty-home"))
}

fn veil_cmd_home(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_veil"));
    cmd.env("HOME", home).env("USERPROFILE", home);
    cmd
}

fn veil(args: &[&str], stdin: &str) -> Output {
    run_with_stdin(veil_cmd(), args, stdin)
}

fn run_with_stdin(mut cmd: Command, args: &[&str], stdin: &str) -> Output {
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn veil");
    let written = child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes());
    // veil may exit before reading stdin (a bad config fails first): a broken
    // pipe then just means the input was not needed.
    if let Err(err) = written {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe,
            "write stdin: {err}"
        );
    }
    child.wait_with_output().expect("wait veil")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn scrub_stdin_to_stdout() {
    let out = veil(&["scrub"], "login a@x.io from 10.0.0.9\n");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "login [EMAIL_1] from [IP_1]\n");
}

#[test]
fn check_reports_findings_without_values_or_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let clean = dir.path().join("clean.txt");
    fs::write(&clean, "nothing sensitive here").unwrap();
    let out = veil(&["scrub", "--check", path_str(&clean)], "");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());

    fs::write(&clean, "contact a@x.io").unwrap();
    let out = veil(&["scrub", "--check", path_str(&clean)], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        stderr(&out).trim(),
        format!("{}: 1 item (1 EMAIL)", clean.display())
    );
    assert!(!stderr(&out).contains("a@x.io"));
}

#[test]
fn check_ignore_marker_and_json_report() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mail.log");
    fs::write(&file, "a@x.io\nclean\nb@y.io # veil:ignore\n").unwrap();
    let out = veil(&["scrub", "--check", path_str(&file)], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("1 item (1 EMAIL), 1 ignored"));
    let only_ignored = dir.path().join("only.log");
    fs::write(
        &only_ignored,
        "clean\na@x.io # veil:ignore\nb@y.io # veil:ignore\n",
    )
    .unwrap();
    let out = veil(&["scrub", "--check", path_str(&only_ignored)], "");
    assert_eq!(out.status.code(), Some(0));
    assert!(stderr(&out).contains("2 ignored"));
    let out = veil(&["scrub", path_str(&file)], "");
    assert_eq!(stdout(&out), "[EMAIL_1]\nclean\n[EMAIL_2] # veil:ignore\n");

    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("clean.log"), "all good").unwrap();
    fs::write(folder.path().join("dirty.log"), "first\na@x.io\n").unwrap();
    let out = veil(
        &[
            "scrub",
            "--check",
            "--report",
            "json",
            path_str(folder.path()),
        ],
        "",
    );
    assert_eq!(out.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["checked"], 2);
    assert_eq!(doc["inputs"][0]["findings"][0]["line"], 2);
    assert_eq!(doc["inputs"][0]["findings"][0]["label"], "EMAIL");
    assert_eq!(doc["inputs"].as_array().unwrap().len(), 1);
    assert!(!stdout(&out).contains("a@x.io") && !stderr(&out).contains("a@x.io"));
    let pretty = veil(
        &["scrub", "--check", "--report", "json", "-f", "json"],
        "{\n  \"email\": \"a@x.io\"\n}",
    );
    let doc: serde_json::Value = serde_json::from_slice(&pretty.stdout).unwrap();
    assert_eq!(doc["inputs"][0]["findings"][0]["line"], 2);
    let bad = veil(
        &["scrub", "--check", "--report", "json", "-f", "json"],
        "{broken",
    );
    assert_eq!(bad.status.code(), Some(2));
    let doc: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(doc["failures"].as_array().unwrap().len(), 1);
    let rejected = veil(&["scrub", "--report", "json"], "");
    assert_eq!(rejected.status.code(), Some(2));
}

#[test]
fn check_json_report_counts_stdin_as_one_input() {
    let out = veil(
        &["scrub", "--check", "--report", "json"],
        "x\nmail a@x.io\n",
    );
    assert_eq!(out.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["checked"], 1);
    assert_eq!(doc["inputs"][0]["path"], "<stdin>");
    assert_eq!(doc["inputs"][0]["findings"][0]["line"], 2);
    assert_eq!(doc["totals"]["EMAIL"], 1);
    assert!(stderr(&out).is_empty(), "no per-input line in json mode");
}

#[test]
fn check_stdin_and_conflicting_output() {
    let out = veil(&["scrub", "--check"], "a@x.io");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("<stdin>: 1 item (1 EMAIL)"));

    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("must-not-exist");
    let out = veil(&["scrub", "--check", "-o", path_str(&output)], "");
    assert_eq!(out.status.code(), Some(2));
    assert!(!output.exists());
}

#[test]
fn check_folder_reports_each_dirty_file_once() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("dirty.log"),
        "ip 10.0.0.7 and 10.0.0.7, mail b@y.io",
    )
    .unwrap();
    fs::write(dir.path().join("clean.log"), "all good").unwrap();
    let out = veil(&["scrub", "--check", "--summary", path_str(dir.path())], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert_eq!(
        err.lines().collect::<Vec<_>>(),
        [
            "dirty.log: 3 items (2 IP, 1 EMAIL)",
            "veil: masked 3 items (2 IP, 1 EMAIL)"
        ]
    );
    assert!(!err.contains("10.0.0.7") && !err.contains("b@y.io"));
}

#[test]
fn check_honours_the_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("veil.toml");
    fs::write(&config, "[allowlist]\nvalues = [\"10.0.0.7\"]\n").unwrap();
    let out = veil(
        &["scrub", "--check", "--config", path_str(&config)],
        "ip 10.0.0.7",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!stderr(&out).contains("<stdin>"));
}

#[test]
fn check_error_wins_over_findings() {
    let out = veil(&["scrub", "--check", "-f", "json"], "{\"mail\": \"a@x.io\"");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!stderr(&out).contains("a@x.io"));

    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.json"), "{\"mail\": \"a@x.io\"}").unwrap();
    fs::write(dir.path().join("b.json"), "{broken").unwrap();
    let out = veil(&["scrub", "--check", path_str(dir.path())], "");
    assert_eq!(out.status.code(), Some(2));
    let err = stderr(&out);
    assert!(err.contains("a.json: 1 item (1 EMAIL)"), "{err}");
    assert!(err.contains("failed: b.json"), "{err}");
}

#[test]
fn scrub_without_check_keeps_exit_code_1_on_error() {
    let out = veil(&["scrub", "-f", "json"], "{broken");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn format_is_guessed_from_extension_and_can_be_forced() {
    let dir = tempfile::tempdir().unwrap();
    let csv = dir.path().join("data.csv");
    fs::write(&csv, "partita_iva;email\n01234567897;a@x.io\n").unwrap();
    let out = veil(&["scrub", path_str(&csv)], "");
    assert_eq!(
        stdout(&out),
        "partita_iva;email\n[PARTITA_IVA_1];[EMAIL_1]\n"
    );

    let txt = dir.path().join("payload.txt");
    fs::write(&txt, r#"{"db_password": "hunter2!"}"#).unwrap();
    let out = veil(&["scrub", path_str(&txt), "--format", "json"], "");
    assert_eq!(stdout(&out), r#"{"db_password": "[SECRET_1]"}"#);
}

#[test]
fn scrub_folder_mirrors_tree_with_shared_numbering() {
    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    fs::create_dir_all(input.path().join("sub")).unwrap();
    fs::write(input.path().join("a.log"), "user a@x.io\n").unwrap();
    fs::write(input.path().join("sub/b.log"), "again a@x.io and b@y.io\n").unwrap();
    fs::write(input.path().join("img.bin"), b"\x00\x01\x02").unwrap();

    let out = veil(
        &[
            "scrub",
            path_str(input.path()),
            "-o",
            path_str(output.path()),
        ],
        "",
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(output.path().join("a.log")).unwrap(),
        "user [EMAIL_1]\n"
    );
    assert_eq!(
        fs::read_to_string(output.path().join("sub/b.log")).unwrap(),
        "again [EMAIL_1] and [EMAIL_2]\n"
    );
    assert!(!output.path().join("img.bin").exists());
    assert!(stderr(&out).contains("skipped (binary)"));
}

#[test]
fn folder_without_output_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let out = veil(&["scrub", path_str(dir.path())], "");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("-o <DIR>"));
}

#[test]
fn refuses_to_overwrite_the_input() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.log");
    fs::write(&file, "a@x.io\n").unwrap();
    let out = veil(&["scrub", path_str(&file), "-o", path_str(&file)], "");
    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(&file).unwrap(), "a@x.io\n"); // untouched
}

#[test]
fn invalid_json_fails_and_leaves_no_partial_output() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("bad.json");
    let output = dir.path().join("out.json");
    fs::write(&input, r#"{"a": "#).unwrap();
    let out = veil(&["scrub", path_str(&input), "-o", path_str(&output)], "");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("invalid JSON"));
    assert!(!output.exists());
}

#[test]
fn session_round_trip_entirely_in_ram() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("prod.log");
    fs::write(
        &log,
        "db=postgres://svc:Pa55w0rd@10.1.2.3/app owner=mario@corp.it\n",
    )
    .unwrap();

    // What a user would type: paste the AI's answer, end with `.`, then quit.
    let commands = "rehydrate\n\
                    Rotate [URL_CREDENTIALS_1] and notify [EMAIL_1] about [IP_1].\n\
                    Unknown [EMAIL_9] stays.\n\
                    .\n\
                    stats\n\
                    quit\n";
    let out = veil(&["session", path_str(&log)], commands);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "db=postgres://[URL_CREDENTIALS_1]@[IP_1]/app owner=[EMAIL_1]\n\
         Rotate svc:Pa55w0rd and notify mario@corp.it about 10.1.2.3.\n\
         Unknown [EMAIL_9] stays.\n"
    );
    assert!(stderr(&out).contains("3 distinct value(s) hidden"));
    // Nothing besides the input file was written to the folder.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn session_errors_do_not_end_the_session() {
    let commands = "scrub /no/such/file\nbogus\nscrub -\nstats\nquit\n";
    let out = veil(&["session"], commands);
    assert!(out.status.success());
    let err = stderr(&out);
    assert!(err.contains("unknown command `bogus`"));
    assert!(err.contains("stdin is the prompt"));
    assert!(err.contains("0 distinct value(s) hidden")); // still alive after errors
}

// ---------- path identity (case, symlinks, relative paths, hard links) ----------

fn veil_in(cwd: &Path, args: &[&str]) -> Output {
    veil_cmd()
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run veil")
}

#[test]
fn refuses_input_aliases_relative_symlinked_and_hard_linked() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.log");
    fs::write(&file, "a@x.io\n").unwrap();

    // Relative input vs absolute output (on macOS the temp dir also lives behind
    // the /var -> /private/var symlink, so one side goes through it).
    let canonical = fs::canonicalize(&file).unwrap();
    let out = veil_in(
        dir.path(),
        &["scrub", "./a.log", "-o", path_str(&canonical)],
    );
    assert!(!out.status.success(), "relative vs canonical");

    #[cfg(unix)]
    {
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let out = veil_in(dir.path(), &["scrub", "a.log", "-o", "link.log"]);
        assert!(!out.status.success(), "symlink");

        let hard = dir.path().join("hard.log");
        fs::hard_link(&file, &hard).unwrap();
        let out = veil_in(dir.path(), &["scrub", "a.log", "-o", "hard.log"]);
        assert!(!out.status.success(), "hard link");
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "a@x.io\n");
}

#[test]
fn refuses_differently_cased_output_on_case_insensitive_fs() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.log"), "a@x.io\n").unwrap();
    if !dir.path().join("A.LOG").exists() {
        return; // case-sensitive file system (typical Linux): nothing to test
    }
    let out = veil_in(dir.path(), &["scrub", "a.log", "-o", "A.log"]);
    assert!(!out.status.success());
    assert_eq!(
        fs::read_to_string(dir.path().join("a.log")).unwrap(),
        "a@x.io\n"
    );
}

#[test]
fn refuses_output_folder_inside_input_via_relative_path() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("in")).unwrap();
    fs::write(dir.path().join("in/a.log"), "a@x.io\n").unwrap();
    let out = veil_in(dir.path(), &["scrub", "in", "-o", "./in/../in/clean"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("must not be inside"));
}

// ---------- Ctrl+C ----------

#[cfg(unix)]
#[test]
fn ctrl_c_wipes_the_vault_and_exits_130() {
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("a.log");
    fs::write(&log, "a@x.io\n").unwrap();
    let mut child = veil_cmd()
        .args(["session", path_str(&log)])
        .stdin(Stdio::piped()) // kept open: the prompt waits on read_line
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the prompt is idle on stdin (handler installed, lock released).
    let mut stderr = child.stderr.take().unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    while !String::from_utf8_lossy(&seen).contains("veil> ") {
        let n = stderr.read(&mut buf).unwrap();
        assert!(n > 0, "veil exited before showing the prompt");
        seen.extend_from_slice(&buf[..n]);
    }

    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    // `Child::wait` closes the child's stdin before waiting: the EOF would
    // race the SIGINT (main returns 0 vs handler exits 130). Keep our end
    // open until the child has exited, so SIGINT is the only way out.
    let stdin = child.stdin.take();
    let status = child.wait().unwrap();
    drop(stdin);
    stderr.read_to_end(&mut seen).unwrap();

    assert_eq!(status.code(), Some(130));
    assert!(String::from_utf8_lossy(&seen).contains("interrupted: map wiped from memory"));
}

// ---------- --summary and config (v0.2.0) ----------

#[test]
fn summary_is_one_stderr_line_and_stdout_stays_clean() {
    let input = "a@x.io b@y.io a@x.io 10.0.0.1\n";
    let plain = veil(&["scrub"], input);
    let with = veil(&["scrub", "--summary"], input);
    assert!(with.status.success());
    assert_eq!(stdout(&with), stdout(&plain));
    assert_eq!(stderr(&with), "veil: masked 4 items (3 EMAIL, 1 IP)\n");
    assert_eq!(
        stderr(&veil(&["scrub", "--summary"], "nothing\n")),
        "veil: masked 0 items\n"
    );
}

const CONFIG: &str = "[allowlist]\nvalues = [\"10.0.0.1\"]\n\
                      [[custom_rules]]\nname = \"TICKET\"\npattern = 'JIRA-\\d+'\n";

#[test]
fn a_veil_toml_in_the_current_folder_is_never_loaded_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(".veil.toml"), CONFIG).unwrap();
    let out = run_with_stdin(
        {
            let mut c = veil_cmd();
            c.current_dir(dir.path());
            c
        },
        &["scrub"],
        "10.0.0.1 JIRA-7\n",
    );
    assert_eq!(stdout(&out), "[IP_1] JIRA-7\n");
    assert!(!stderr(&out).contains("using config"));
}

#[test]
fn explicit_config_is_applied_and_announced() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("rules.toml");
    fs::write(&cfg, CONFIG).unwrap();
    let out = veil(
        &["scrub", "--config", path_str(&cfg), "--summary"],
        "10.0.0.1 10.0.0.2 JIRA-7\n",
    );
    assert!(out.status.success());
    assert_eq!(stdout(&out), "10.0.0.1 [IP_1] [TICKET_1]\n");
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "veil: using config {} (1 allowlist entries, 1 custom rules)",
            cfg.display()
        )),
        "{err}"
    );
    assert!(
        err.ends_with("veil: masked 2 items (1 IP, 1 TICKET)\n"),
        "{err}"
    );
}

#[test]
fn user_config_is_loaded_unless_no_config() {
    let home = tempfile::tempdir().unwrap();
    let cfg_dir = home.path().join(".config").join("veil");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(cfg_dir.join("config.toml"), CONFIG).unwrap();

    let loaded = run_with_stdin(veil_cmd_home(home.path()), &["scrub"], "10.0.0.1\n");
    assert_eq!(stdout(&loaded), "10.0.0.1\n");
    assert!(stderr(&loaded).contains("veil: using config"));

    let skipped = run_with_stdin(
        veil_cmd_home(home.path()),
        &["scrub", "--no-config"],
        "10.0.0.1\n",
    );
    assert_eq!(stdout(&skipped), "[IP_1]\n");
    assert!(!stderr(&skipped).contains("using config"));
}

#[test]
fn a_bad_config_fails_closed_with_a_readable_error() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("bad.toml");
    fs::write(&cfg, "[[custom_rules]]\nname = \"T\"\npattern = 'a(b'\n").unwrap();
    let out = veil(&["scrub", "--config", path_str(&cfg)], "a@x.io\n");
    assert!(!out.status.success());
    assert_eq!(stdout(&out), ""); // nothing scrubbed with a half-applied config
    assert!(
        stderr(&out).contains("invalid config: custom rule T: "),
        "{}",
        stderr(&out)
    );

    let missing = veil(
        &["scrub", "--config", "/definitely/not/here.toml"],
        "a@x.io\n",
    );
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("cannot read config"));

    let both = veil(&["scrub", "--config", path_str(&cfg), "--no-config"], "");
    assert!(!both.status.success());
}

// ---------- --only / --skip (v0.7.0) ----------

#[test]
fn only_and_skip_choose_the_categories_and_say_so() {
    let input = "a@x.io 10.1.2.3\n";
    let only = veil(&["scrub", "--no-config", "--only", "IP"], input);
    assert_eq!(stdout(&only), "a@x.io [IP_1]\n");
    assert!(stderr(&only).contains("veil: only looking for: IP\n"));

    let skip = veil(&["scrub", "--no-config", "--skip", "IP,IBAN"], input);
    assert_eq!(stdout(&skip), "[EMAIL_1] 10.1.2.3\n");
    assert!(stderr(&skip).contains("veil: not looking for: IP, IBAN\n"));

    let check = veil(
        &["scrub", "--no-config", "--check", "--only", "secrets"],
        input,
    );
    assert_eq!(check.status.code(), Some(0));
    assert!(stderr(&check).contains("only looking for: API_KEY, SECRET, URL_CREDENTIALS"));
}

#[test]
fn category_flags_replace_the_config_table() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("veil.toml");
    fs::write(
        &cfg,
        "[categories]\nonly = [\"IP\"]\n[[custom_rules]]\nname = \"TICKET\"\npattern = 'JIRA-\\d+'\n",
    )
    .unwrap();
    let input = "a@x.io 10.1.2.3 JIRA-7\n";
    let from_file = veil(&["scrub", "--config", path_str(&cfg)], input);
    assert_eq!(stdout(&from_file), "a@x.io [IP_1] JIRA-7\n");
    let flag = veil(
        &["scrub", "--config", path_str(&cfg), "--only", "TICKET"],
        input,
    );
    assert_eq!(stdout(&flag), "a@x.io 10.1.2.3 [TICKET_1]\n");
}

#[test]
fn bad_category_choices_fail_before_any_output() {
    for (args, message) in [
        (&["--only", "EMIAL"][..], "unknown category \"EMIAL\""),
        (&["--only", ""][..], "unknown category"),
        (
            &["--only", "IP", "--skip", "IBAN"][..],
            "cannot be used with",
        ),
    ] {
        let args = [&["scrub", "--no-config"], args].concat();
        let out = veil(&args, "a@x.io\n");
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(stdout(&out), "", "{args:?}");
        assert!(stderr(&out).contains(message), "{args:?}: {}", stderr(&out));
    }
}
