//! v0.2.0: exact output spans, literal placeholders in the input, config.

use std::io::Cursor;

use veil_core::{
    Category, Config, CustomRule, Finding, Format, PlaceholderPolicy, Replacement, Scrubber,
    scrub_stream, scrub_stream_with_spans,
};

fn scrubber() -> Scrubber {
    Scrubber::with_default_detectors().unwrap()
}

/// Scrub with spans, check every span points at its placeholder, and that
/// span-less scrubbing gives byte-identical output.
fn run(s: &mut Scrubber, format: Format, input: &str) -> (String, Vec<Replacement>) {
    let mut out = Vec::new();
    let spans = scrub_stream_with_spans(s, format, Cursor::new(input), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    for r in &spans {
        assert_eq!(
            &out[r.span.clone()],
            r.placeholder,
            "{format:?}: {r:?} in {out:?}"
        );
        assert!(
            r.placeholder
                .starts_with(&format!("[{}_", r.category.label()))
        );
    }
    assert!(
        spans.windows(2).all(|w| w[0].span.end <= w[1].span.start),
        "spans out of order or overlapping: {spans:?}"
    );
    let mut plain = Vec::new();
    scrub_stream(&mut scrubber(), format, Cursor::new(input), &mut plain).unwrap();
    // Same numbering only if `s` started empty; callers that pre-fill `s` skip this.
    if s.vault().len() == count_distinct(&spans) {
        assert_eq!(String::from_utf8(plain).unwrap(), out, "{format:?}");
    }
    (out, spans)
}

fn count_distinct(spans: &[Replacement]) -> usize {
    let mut p: Vec<&str> = spans.iter().map(|r| r.placeholder.as_str()).collect();
    p.sort();
    p.dedup();
    p.len()
}

fn placeholders(spans: &[Replacement]) -> Vec<&str> {
    spans.iter().map(|r| r.placeholder.as_str()).collect()
}

// ---------- spans per format ----------

#[test]
fn plain_multiline_with_multibyte_and_emoji() {
    let input = "Città 🚀 a@x.io\nè\tb@y.io é 10.0.0.7\n\nfine 🎉 a@x.io";
    let mut s = scrubber();
    let (out, spans) = run(&mut s, Format::Plain, input);
    assert_eq!(
        out,
        "Città 🚀 [EMAIL_1]\nè\t[EMAIL_2] é [IP_1]\n\nfine 🎉 [EMAIL_1]"
    );
    assert_eq!(
        placeholders(&spans),
        ["[EMAIL_1]", "[EMAIL_2]", "[IP_1]", "[EMAIL_1]"]
    );
    assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
}

#[test]
fn json_spans_survive_escapes_around_findings() {
    // `\"`, `\n`, `é`, `\/` in the same string as the findings: the
    // string takes the re-encoding path, so offsets shift.
    let doc = r#"{"note": "say \"hi\" to a@x.io\nthen café \/ b@y.io", "k": "è 10.0.0.1"}"#;
    let mut s = scrubber();
    let (out, spans) = run(&mut s, Format::Json, doc);
    assert_eq!(
        out,
        r#"{"note": "say \"hi\" to [EMAIL_1]\nthen café / [EMAIL_2]", "k": "è [IP_1]"}"#
    );
    assert_eq!(placeholders(&spans), ["[EMAIL_1]", "[EMAIL_2]", "[IP_1]"]);
    serde_json::from_str::<serde_json::Value>(&out).unwrap();
}

#[test]
fn ndjson_spans_are_offsets_in_the_whole_stream() {
    let input = "{\"a\": \"a@x.io\"}\n\n{\"b\": \"x\\ty b@y.io\", \"c\": [\"a@x.io\"]}\r\n";
    let mut s = scrubber();
    let (out, spans) = run(&mut s, Format::Ndjson, input);
    assert_eq!(
        out,
        "{\"a\": \"[EMAIL_1]\"}\n\n{\"b\": \"x\\ty [EMAIL_2]\", \"c\": [\"[EMAIL_1]\"]}\r\n"
    );
    assert_eq!(spans.len(), 3);
}

#[test]
fn csv_spans_account_for_bom_quotes_and_delimiters() {
    let input = "\u{FEFF}note;email;password\r\n\
                 \"Say \"\"hi\"\"; to a@x.io\";b@y.io;hunter2!\r\n\
                 plain;\"é; a@x.io\";\r\n";
    let mut s = scrubber();
    let (out, spans) = run(&mut s, Format::Csv, input);
    assert_eq!(
        out,
        "\u{FEFF}note;email;password\r\n\
         \"Say \"\"hi\"\"; to [EMAIL_1]\";[EMAIL_2];[SECRET_1]\r\n\
         plain;\"é; [EMAIL_1]\";\r\n"
    );
    assert_eq!(
        placeholders(&spans),
        ["[EMAIL_1]", "[EMAIL_2]", "[SECRET_1]", "[EMAIL_1]"]
    );
}

#[test]
fn spans_without_findings_are_empty_and_output_unchanged() {
    for format in [Format::Plain, Format::Json, Format::Ndjson, Format::Csv] {
        let input = if format == Format::Csv {
            "a,b\n1,2\n"
        } else {
            "{\"a\": 1}\n"
        };
        let (out, spans) = run(&mut scrubber(), format, input);
        assert_eq!(out, input);
        assert!(spans.is_empty());
    }
}

#[test]
fn scrub_with_spans_on_a_string() {
    let mut s = scrubber();
    let (out, spans) = s.scrub_with_spans("ü a@x.io 10.0.0.9").unwrap();
    assert_eq!(out, "ü [EMAIL_1] [IP_1]");
    assert_eq!(spans[0].span, 3..12);
    assert_eq!(spans[0].category, Category::Email);
    assert_eq!(spans[1].span, 13..19);
    // Recording is off again afterwards.
    assert_eq!(s.scrub("b@y.io").unwrap(), "[EMAIL_2]");
}

// ---------- literal placeholders in the input ----------

#[test]
fn literal_placeholder_before_a_real_value_reserves_its_number() {
    let input = "docs say [EMAIL_1] means a@x.io";
    let mut s = scrubber();
    let (out, spans) = s.scrub_with_spans(input).unwrap();
    assert_eq!(out, "docs say [EMAIL_1] means [EMAIL_2]");
    assert_eq!(placeholders(&spans), ["[EMAIL_2]"]); // the literal is not ours
    assert_eq!(&out[spans[0].span.clone()], "[EMAIL_2]");
    assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
}

#[test]
fn literal_placeholder_after_the_counter_assigned_it_round_trips_in_every_format() {
    let cases = [
        (Format::Plain, "user a@x.io\nliteral [EMAIL_1] and a@x.io\n"),
        (
            Format::Ndjson,
            "{\"u\": \"a@x.io\"}\n{\"[EMAIL_1]\": \"[EMAIL_1] a@x.io\"}\n",
        ),
        (
            Format::Json,
            "[\"a@x.io\", \"esc\\n[EMAIL_1]\", \"[IP_1]\"]",
        ),
        (
            Format::Csv,
            "who,what\na@x.io,x\n[EMAIL_1],\"[EMAIL_1], a@x.io\"\n",
        ),
    ];
    for (format, input) in cases {
        let mut s = scrubber();
        let (out, spans) = run(&mut s, format, input);
        // The real value keeps [EMAIL_1]; the later literal gets a fresh number.
        assert!(out.contains("[EMAIL_2]"), "{format:?}: {out}");
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input, "{format:?}");
        // Every [EMAIL_1] in the output is the real e-mail, and it's a span.
        let ones = out.matches("[EMAIL_1]").count();
        let one_spans = spans
            .iter()
            .filter(|r| r.placeholder == "[EMAIL_1]")
            .count();
        assert_eq!(ones, one_spans, "{format:?}: {out}");
    }
}

#[test]
fn unknown_literal_is_left_alone_and_its_number_skipped() {
    let mut s = scrubber();
    let out = s
        .scrub("[EMAIL_2] [FOO_1] [EMAIL_01] a@x.io b@y.io")
        .unwrap();
    // `[EMAIL_2]` reserved, so the 2nd e-mail gets 3; the others aren't placeholders of ours.
    assert_eq!(out, "[EMAIL_2] [FOO_1] [EMAIL_01] [EMAIL_1] [EMAIL_3]");
    assert_eq!(
        s.vault().rehydrate(&out).unwrap(),
        "[EMAIL_2] [FOO_1] [EMAIL_01] a@x.io b@y.io"
    );
}

#[test]
fn unassigned_email_nine_is_reserved() {
    let mut s = scrubber();
    let mut input = String::from("[EMAIL_9]");
    let mut expected = String::from("[EMAIL_9]");
    for i in 0..9 {
        input.push_str(&format!(" u{i}@x.io"));
        expected.push_str(&format!(" [EMAIL_{}]", if i < 8 { i + 1 } else { 10 }));
    }
    assert_eq!(s.scrub(&input).unwrap(), expected);
    assert_eq!(s.vault().rehydrate(&expected).unwrap(), input);
}

#[test]
fn failed_scrub_does_not_commit_literal_reservations_or_vault_changes() {
    let mut s = scrubber();
    let invalid = Finding::new(0..100, Category::Email);
    assert!(s.scrub_findings("[EMAIL_9]", &[invalid]).is_err());
    assert!(s.counts().is_empty());
    // The failed operation did not reserve 9; the ninth value can use it.
    let mut input = String::new();
    for i in 0..9 {
        if i > 0 {
            input.push(' ');
        }
        input.push_str(&format!("u{i}@x.io"));
    }
    let out = s.scrub(&input).unwrap();
    assert!(out.ends_with("[EMAIL_9]"), "{out}");
}

#[test]
fn failed_stream_keeps_earlier_output_and_placeholder_reservations() {
    let mut s = scrubber();
    let mut output = Vec::new();
    let input = std::io::Cursor::new(b"[EMAIL_9]\na@x.io\nbad\xff\n");
    assert!(scrub_stream(&mut s, Format::Plain, input, &mut output).is_err());
    assert_eq!(output, b"[EMAIL_9]\n[EMAIL_1]\n");
    assert_eq!(s.counts(), vec![(Category::Email, 1)]);
    assert_eq!(s.scrub("b@x.io").unwrap(), "[EMAIL_2]");
}

#[test]
fn preview_rolls_back_reservations_too() {
    let mut s = scrubber();
    let none: &[&str] = &[];
    s.preview(none, |s| s.scrub("[EMAIL_1]")).unwrap();
    // The reservation was part of the preview: gone after rollback.
    assert_eq!(s.scrub("a@x.io").unwrap(), "[EMAIL_1]");
}

// ---------- config ----------

const CONFIG: &str = r#"
[allowlist]
values = ["127.0.0.1"]
prefixes = ["10.0."]
domains = ["example.com"]

[[custom_rules]]
name = "TICKET"
pattern = 'JIRA-\d+'
"#;

#[test]
fn allowlist_and_custom_rules_apply() {
    let mut s = Scrubber::from_config(&Config::from_toml(CONFIG).unwrap()).unwrap();
    let input = "127.0.0.1 10.0.0.5 10.1.0.5 bob@example.com eve@evil.io JIRA-42 JIRA-42";
    let (out, spans) = s.scrub_with_spans(input).unwrap();
    assert_eq!(
        out,
        "127.0.0.1 10.0.0.5 [IP_1] bob@example.com [EMAIL_1] [TICKET_1] [TICKET_1]"
    );
    assert_eq!(spans[2].category, Category::custom("TICKET").unwrap());
    assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
}

#[test]
fn allowlist_never_leaves_a_literal_copy_of_our_placeholder_in_clear() {
    let config = Config::from_toml("[allowlist]\nprefixes = [\"[\"]").unwrap();
    let mut s = Scrubber::from_config(&config).unwrap();
    let out = s.scrub("a@x.io\n").unwrap();
    let out2 = s.scrub("[EMAIL_1]\n").unwrap();
    assert_eq!(out2, "[EMAIL_2]\n");
    assert_eq!(
        s.vault().rehydrate(&format!("{out}{out2}")).unwrap(),
        "a@x.io\n[EMAIL_1]\n"
    );
}

#[test]
fn counts_are_occurrences_per_category_most_frequent_first() {
    let mut s = scrubber();
    s.scrub("a@x.io b@y.io a@x.io 10.0.0.1 10.0.0.2 AKIAIOSFODNN7EXAMPLE")
        .unwrap();
    let counts: Vec<(&str, usize)> = s.counts().iter().map(|(c, n)| (c.label(), *n)).collect();
    assert_eq!(counts, [("EMAIL", 3), ("IP", 2), ("API_KEY", 1)]);
    s.clear_vault();
    assert!(s.counts().is_empty());
}

#[test]
fn custom_rules_can_never_collide_with_a_builtin_placeholder() {
    // No way to build a custom category labelled EMAIL: neither directly...
    assert!(Category::custom("EMAIL").is_err());
    // ...nor through a config rule that would also match e-mails.
    let config = "[[custom_rules]]\nname = \"EMAIL\"\npattern = '[a-z]+@[a-z.]+'";
    assert!(Config::from_toml(config).is_err());

    // A custom rule matching the same text as the e-mail detector still gets
    // its own label, and every [EMAIL_N] maps back to exactly one value.
    let config = "[[custom_rules]]\nname = \"MAIL\"\npattern = 'b@y\\.io'";
    let mut s = Scrubber::from_config(&Config::from_toml(config).unwrap()).unwrap();
    let input = "a@x.io b@y.io [EMAIL_2]";
    let (out, spans) = s.scrub_with_spans(input).unwrap();
    assert_eq!(out, "[EMAIL_1] [MAIL_1] [EMAIL_2]");
    assert_eq!(out.matches("[EMAIL_1]").count(), 1);
    assert_eq!(placeholders(&spans), ["[EMAIL_1]", "[MAIL_1]"]);
    assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
}

#[test]
fn assigned_placeholder_passthrough_preserves_spans_counts_and_rehydration() {
    let mut s = scrubber();
    assert_eq!(s.scrub("a@x.io").unwrap(), "[EMAIL_1]");
    let before = s.counts();
    s.set_placeholder_policy(PlaceholderPolicy::Passthrough);

    let (only_token, token_spans) = s.scrub_with_spans("[EMAIL_1]").unwrap();
    assert_eq!(only_token, "[EMAIL_1]");
    assert_eq!(s.counts(), before);
    assert_eq!(token_spans.len(), 1);
    assert_eq!(token_spans[0].span, 0..9);
    assert_eq!(token_spans[0].placeholder, "[EMAIL_1]");
    assert!(token_spans[0].passthrough);

    let input = "[EMAIL_1] and b@x.io";
    let (out, spans) = s.scrub_with_spans(input).unwrap();
    assert_eq!(out, "[EMAIL_1] and [EMAIL_2]");
    assert_eq!(&out[spans[0].span.clone()], "[EMAIL_1]");
    assert_eq!(spans[0].span, 0..9);
    assert!(spans[0].passthrough);
    assert!(!spans[1].passthrough);
    assert_eq!(spans[1].span, 14..23);
    assert_eq!(s.vault().rehydrate(&out).unwrap(), "a@x.io and b@x.io");
}

#[test]
fn passthrough_protects_tokens_from_custom_findings_and_ignores_placeholder_allowlist() {
    let mut s = scrubber();
    s.scrub("a@x.io").unwrap();
    let config = Config::from_toml(
        "[allowlist]\nvalues = [\"[EMAIL_1]\"]\n[[custom_rules]]\nname = \"UPPER\"\npattern = '[A-Z_]+'",
    )
    .unwrap();
    s.set_config(&config).unwrap();
    s.set_placeholder_policy(PlaceholderPolicy::Passthrough);

    let (out, spans) = s.scrub_with_spans("[EMAIL_1]").unwrap();
    assert_eq!(out, "[EMAIL_1]");
    assert_eq!(spans.len(), 1);
    assert!(spans[0].passthrough);
    assert_eq!(s.vault().len(), 1);

    let ignored = ["[EMAIL_1]"];
    let (preview, _) = s
        .preview(&ignored, |s| s.scrub("[EMAIL_1] and c@x.io"))
        .unwrap();
    assert_eq!(preview, "[EMAIL_1] and [EMAIL_2]");
}

#[test]
fn passthrough_drops_only_findings_contained_in_assigned_tokens() {
    let mut s = scrubber();
    s.scrub("a@x.io").unwrap();
    s.set_placeholder_policy(PlaceholderPolicy::Passthrough);

    let crossing =
        Config::from_toml("[[custom_rules]]\nname = \"TOKEN\"\npattern = 'tok_\\S+'").unwrap();
    s.set_config(&crossing).unwrap();
    let input = "auth tok_s3cr3tV4lue[EMAIL_1]";
    assert_eq!(s.scrub(input).unwrap(), "auth [TOKEN_1]");

    let contained =
        Config::from_toml("[[custom_rules]]\nname = \"TOKEN\"\npattern = 'EMAIL'").unwrap();
    s.set_config(&contained).unwrap();
    let (out, spans) = s.scrub_with_spans("[EMAIL_1]").unwrap();
    assert_eq!(out, "[EMAIL_1]");
    assert_eq!(spans.len(), 1);
    assert!(spans[0].passthrough);

    let adjacent =
        Config::from_toml("[[custom_rules]]\nname = \"TOKEN\"\npattern = 'prefix|suffix'").unwrap();
    s.set_config(&adjacent).unwrap();
    let (out, spans) = s.scrub_with_spans("prefix[EMAIL_1]suffix").unwrap();
    assert_eq!(out, "[TOKEN_2][EMAIL_1][TOKEN_3]");
    assert!(spans.iter().any(|span| span.passthrough));
    assert_eq!(spans.len(), 3);
}

#[test]
fn custom_rule_alternatives_keep_the_written_leftmost_first_semantics() {
    let cases = [
        (
            r"(?i:\bMario Rossi S\.r\.l\.)|(?:\bMario Rossi\b)",
            "Mario Rossi S.r.l.",
        ),
        (r"(?:\bab)|(?:a)", "ab"),
    ];
    for (pattern, input) in cases {
        let config = Config::from_toml(&format!(
            "[[custom_rules]]\nname = \"CLIENT\"\npattern = '{pattern}'"
        ))
        .unwrap();
        let mut s = Scrubber::from_config(&config).unwrap();
        assert_eq!(s.scrub(input).unwrap(), "[CLIENT_1]");
    }
}

#[test]
fn passthrough_spans_work_for_all_formats_and_streams() {
    let cases = [
        (Format::Plain, "[EMAIL_1] b@x.io", "[EMAIL_1] [EMAIL_2]"),
        (
            Format::Json,
            "{\"m\":\"[EMAIL_1] b@x.io\"}",
            "{\"m\":\"[EMAIL_1] [EMAIL_2]\"}",
        ),
        (
            Format::Ndjson,
            "{\"m\":\"[EMAIL_1] b@x.io\"}\n",
            "{\"m\":\"[EMAIL_1] [EMAIL_2]\"}\n",
        ),
        (
            Format::Csv,
            "m\n[EMAIL_1] b@x.io\n",
            "m\n[EMAIL_1] [EMAIL_2]\n",
        ),
    ];
    for (format, input, expected) in cases {
        let mut s = scrubber();
        s.scrub("a@x.io").unwrap();
        s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
        let mut output = Vec::new();
        let spans =
            scrub_stream_with_spans(&mut s, format, Cursor::new(input), &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output, expected, "{format:?}");
        let pass = spans.iter().find(|r| r.passthrough).unwrap();
        assert_eq!(&output[pass.span.clone()], "[EMAIL_1]", "{format:?}");
        assert_eq!(
            s.vault().rehydrate(&output).unwrap(),
            input.replace("[EMAIL_1]", "a@x.io"),
            "{format:?}"
        );
    }
}

#[test]
fn passthrough_preview_rolls_back_but_commit_keeps_new_secret() {
    let mut s = scrubber();
    s.scrub("a@x.io").unwrap();
    s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
    let before = s.counts();
    let job = |s: &mut Scrubber| s.scrub("[EMAIL_1] b@x.io");
    let (preview, _) = s.preview(&[] as &[&str], job).unwrap();
    assert_eq!(preview, "[EMAIL_1] [EMAIL_2]");
    assert_eq!(s.counts(), before);
    let (committed, _) = s.commit(&[] as &[&str], job).unwrap();
    assert_eq!(committed, preview);
    assert_eq!(s.vault().rehydrate(&committed).unwrap(), "a@x.io b@x.io");
}

#[test]
fn set_config_keeps_vault_counters_and_is_atomic_on_error() {
    let first =
        Config::from_toml("[[custom_rules]]\nname = \"CLIENT\"\npattern = 'alice'").unwrap();
    let mut s = Scrubber::from_config(&first).unwrap();
    assert_eq!(s.scrub("alice").unwrap(), "[CLIENT_1]");
    assert_eq!(
        Category::custom("CLIENT").unwrap(),
        Category::custom("CLIENT").unwrap()
    );

    let second = Config::from_toml(
        "[allowlist]\nvalues = [\"alice\"]\n[[custom_rules]]\nname = \"CLIENT\"\npattern = 'bob'",
    )
    .unwrap();
    s.set_config(&second).unwrap();
    assert_eq!(s.scrub("alice bob").unwrap(), "alice [CLIENT_2]");
    assert_eq!(s.vault().rehydrate("[CLIENT_1]").unwrap(), "alice");

    let before = s.counts();
    let invalid = Config {
        allowlist: Default::default(),
        custom_rules: vec![CustomRule {
            name: "CLIENT".into(),
            pattern: "[".into(),
        }],
        ..Config::default()
    };
    assert!(s.set_config(&invalid).is_err());
    assert_eq!(s.counts(), before);
    assert_eq!(s.scrub("alice bob").unwrap(), "alice [CLIENT_2]");
}

#[test]
fn set_config_preserves_job_ignored_recorder_cancel_flag_and_policy() {
    let updated = Config::from_toml("[[custom_rules]]\nname = \"ITEM\"\npattern = 'bob'").unwrap();
    let mut s = scrubber();
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    s.set_cancel_flag(cancel.clone());
    s.set_placeholder_policy(PlaceholderPolicy::Passthrough);
    let (_, report) = s
        .preview(&["bob"], |s| {
            s.set_config(&updated)?;
            assert_eq!(s.scrub("bob")?, "bob");
            Ok(())
        })
        .unwrap();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].original.as_str(), "bob");
    assert_eq!(report[0].placeholder, None);
    assert_eq!(report[0].count, 1);
    assert_eq!(s.placeholder_policy(), PlaceholderPolicy::Passthrough);

    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(s.check_cancelled().is_err());
}

#[test]
fn a_value_keeps_its_original_placeholder_after_a_category_change() {
    let first =
        Config::from_toml("[[custom_rules]]\nname = \"CLIENT\"\npattern = 'alice'").unwrap();
    let mut s = Scrubber::from_config(&first).unwrap();
    assert_eq!(s.scrub("alice").unwrap(), "[CLIENT_1]");
    let second =
        Config::from_toml("[[custom_rules]]\nname = \"OTHER\"\npattern = 'alice'").unwrap();
    s.set_config(&second).unwrap();
    assert_eq!(s.scrub("alice").unwrap(), "[CLIENT_1]");
    assert_eq!(s.vault().rehydrate("[CLIENT_1]").unwrap(), "alice");
}

#[test]
fn v0_6_findings_round_trip_under_both_policies() {
    let plain = "password: hunter2\nAuthorization: Basic dXNlcjpwYXNz\n\
        -----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\nAbc=\n-----END PRIVATE KEY-----\n\
        DNI 12345678Z, BSN 111222333\n/home/mrossi/a C:\\Users\\mrossi\\b\n\
        literals: [SECRET_1] [NATIONAL_ID_1] [USERNAME_1]\n";
    let json = r#"{"password":99887766,"bsn":111222333,"again":"111222333 BSN 111222333","cwd":"C:\\Users\\mrossi\\x","lit":"[SECRET_1] [NATIONAL_ID_1]"}"#;
    for policy in [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough] {
        for (format, input) in [(Format::Plain, plain), (Format::Json, json)] {
            let mut s = Scrubber::with_default_detectors().unwrap();
            s.set_placeholder_policy(policy);
            s.reserve_placeholders(input);
            let mut out = Vec::new();
            scrub_stream(&mut s, format, input.as_bytes(), &mut out).unwrap();
            let out = String::from_utf8(out).unwrap();
            for secret in [
                "hunter2",
                "dXNl",
                "MIIB",
                "Abc=",
                "12345678Z",
                "mrossi",
                "99887766",
            ] {
                assert!(!out.contains(secret), "{policy:?} {secret}: {out}");
            }
            assert_eq!(s.vault().rehydrate(&out).unwrap(), input, "{policy:?}");
        }
    }
}
