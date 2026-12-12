//! v0.7.0: choosing which categories to hide.

use veil_core::{Config, Format, PlaceholderPolicy, Scrubber, scrub_stream};

fn run(categories: &str, format: Format, input: &str) -> String {
    let config = Config::from_toml(&format!("[categories]\n{categories}")).unwrap();
    let mut outputs = [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough].map(|policy| {
        let mut s = Scrubber::from_config(&config).unwrap();
        s.set_placeholder_policy(policy);
        s.reserve_placeholders(input);
        let mut out = Vec::new();
        scrub_stream(&mut s, format, input.as_bytes(), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input, "{policy:?}");
        out
    });
    std::mem::take(&mut outputs[0])
}

/// `%V%`: no literal credentials in the source, for secret scanners.
fn with_value(text: &str) -> String {
    text.replace("%V%", "hunter2x9")
}

#[test]
fn detectors_respect_the_choice() {
    let input = "a@x.io 10.1.2.3 DE89370400440532013000";
    assert_eq!(
        run("only = [\"IP\"]", Format::Plain, input),
        "a@x.io [IP_1] DE89370400440532013000"
    );
    assert_eq!(
        run("skip = [\"IP\"]", Format::Plain, input),
        "[EMAIL_1] 10.1.2.3 [IBAN_1]"
    );
}

#[test]
fn a_category_that_is_off_never_lends_its_label() {
    // `u:pass@host.com` is both URL credentials and something like an e-mail.
    let input = format!("postgres://{}@host.com/db", with_value("admin:%V%"));
    for choice in ["skip = [\"EMAIL\"]", "only = [\"secrets\"]"] {
        let out = run(choice, Format::Plain, &input);
        assert_eq!(
            out, "postgres://[URL_CREDENTIALS_1]@host.com/db",
            "{choice}"
        );
    }
}

#[test]
fn field_names_and_json_numbers_respect_the_choice() {
    let input = with_value(r#"{"password": "%V%", "pwd": 98765, "bsn": 111222333}"#);
    let skip = run("skip = [\"SECRET\"]", Format::Json, &input);
    assert_eq!(skip, input.replace("111222333", "\"[NATIONAL_ID_1]\""));
    let only = run("only = [\"SECRET\"]", Format::Json, &input);
    assert_eq!(
        only,
        r#"{"password": "[SECRET_1]", "pwd": "[SECRET_2]", "bsn": 111222333}"#
    );
    let csv = with_value("name,password\nbob,%V%\n");
    assert_eq!(run("skip = [\"SECRET\"]", Format::Csv, &csv), csv);
}

#[test]
fn private_keys_respect_the_choice() {
    let input = format!(
        "{0}BEGIN PRIVATE KEY{0}\nAbCd\n{0}END PRIVATE KEY{0}\n",
        "-".repeat(5)
    );
    assert_eq!(run("skip = [\"SECRET\"]", Format::Plain, &input), input);
    assert!(run("only = [\"secrets\"]", Format::Plain, &input).contains("[SECRET_1]"));
}

#[test]
fn literal_placeholders_round_trip_even_when_their_category_is_off() {
    let input = "[EMAIL_1] a@x.io 10.1.2.3 [IP_1]";
    let out = run("only = [\"IP\"]", Format::Plain, input);
    assert!(out.contains("a@x.io") && !out.contains("10.1.2.3"), "{out}");
}

#[test]
fn changing_the_choice_keeps_the_vault() {
    let mut s = Scrubber::with_default_detectors().unwrap();
    assert_eq!(s.scrub("a@x.io").unwrap(), "[EMAIL_1]");
    let config = Config::from_toml("[categories]\nskip = [\"EMAIL\"]").unwrap();
    s.set_config(&config).unwrap();
    assert_eq!(s.scrub("b@x.io").unwrap(), "b@x.io");
    assert_eq!(s.vault().rehydrate("[EMAIL_1]").unwrap(), "a@x.io");
    let mut bad = config.clone();
    bad.categories.skip = Some(vec!["NOPE".into()]);
    assert!(s.set_config(&bad).is_err());
    assert_eq!(s.scrub("c@x.io").unwrap(), "c@x.io"); // still the old choice
}
