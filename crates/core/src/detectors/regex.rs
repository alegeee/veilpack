//! Pattern-based detector: emails, IP addresses, URL credentials,
//! well-known API key formats and `.env`-style secret assignments.
//! Built on the shared two-stage engine in `rules.rs`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use super::rules::{RuleSet, RuleSpec, char_after, char_before};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

const RULES: &[RuleSpec] = &[
    // scheme://user:pass@host -> only `user:pass` is redacted, so the LLM
    // still sees scheme, host, port and path. The password may contain `@`:
    // the greedy match stops at the LAST `@` before `/ ? #`.
    RuleSpec {
        category: Category::UrlCredentials,
        pattern: r"(?i)\b[a-z][a-z0-9+.\-]*://([^\s:/?#]+:[^\s/?#]+)@",
        capture_group: Some(1),
        validate: None,
    },
    // High-confidence API key / token prefixes.
    RuleSpec {
        category: Category::ApiKey,
        pattern: concat!(
            r"\b(?:",
            r"(?:AKIA|ASIA)[0-9A-Z]{16}",     // AWS access key id
            r"|gh[pousr]_[A-Za-z0-9]{36,}",   // GitHub classic tokens
            r"|github_pat_[A-Za-z0-9_]{22,}", // GitHub fine-grained
            r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", // Stripe
            r"|sk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}", // Anthropic / OpenAI
            r"|gl(?:pat|dt|rt|ptt|cbt|ft|soat)-[A-Za-z0-9_\-]{20,}(?:\.[A-Za-z0-9_\-]+)*", // GitLab
            r"|npm_[A-Za-z0-9]{36,}",         // npm
            r"|pypi-[A-Za-z0-9_\-]{50,}",     // PyPI
            r"|hf_[A-Za-z0-9]{34,}",          // Hugging Face
            r"|SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43,}", // SendGrid
            r"|AIza[A-Za-z0-9_\-]{35,}",      // Google API key
            r"|ya29\.[A-Za-z0-9_\-]{20,}",    // Google OAuth
            r"|GOCSPX-[A-Za-z0-9_\-]{28,}",   // Google OAuth client secret
            r"|do[opr]_v1_[a-f0-9]{64}",      // DigitalOcean
            r"|xox[abprs]-[A-Za-z0-9\-]{10,}", // Slack
            r"|eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", // JWT (3 segments)
            r")"
        ),
        capture_group: None,
        validate: None,
    },
    // Hide only the credential path of a Slack webhook; the service URL is useful context.
    RuleSpec {
        category: Category::ApiKey,
        pattern: r"hooks\.slack\.com/services/(T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})",
        capture_group: Some(1),
        validate: None,
    },
    // `.env` / config / JSON assignments: DB_PASSWORD=..., "api_key": "...".
    // Only the value (group 1) is redacted; the key name stays readable.
    RuleSpec {
        category: Category::Secret,
        pattern: r#"(?i)\b[a-z0-9_\-]*(?:secret|token|passw(?:or)?d|pwd|api_?key|access_?key|private_?key)[a-z0-9_\-]*["']?\s*[:=]\s*["']?([^\s"',;]{8,})"#,
        capture_group: Some(1),
        validate: Some(real_secret_value),
    },
    // Practical email: Unicode letters allowed (`caffè@esempio.it`); the TLD
    // must be letters, so trailing `.` or `,` are never swallowed.
    RuleSpec {
        category: Category::Email,
        pattern: r"[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)*\.\p{L}{2,}",
        capture_group: None,
        validate: Some(email_outside_url_authority),
    },
    // ASCII digits only: in the `regex` crate `\d` also matches e.g. Arabic digits.
    RuleSpec {
        category: Category::IpAddress,
        pattern: r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        capture_group: None,
        validate: Some(valid_ipv4),
    },
    // Loose candidate (2..7 colons, optional embedded IPv4); `Ipv6Addr::parse`
    // decides. Times like `12:34:56` are candidates but fail parsing.
    RuleSpec {
        category: Category::IpAddress,
        pattern: r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\.[0-9]{1,3}){0,3}",
        capture_group: None,
        validate: Some(valid_ipv6),
    },
];

/// Detector built from `RULES`. Compile once, reuse for every input.
pub struct RegexDetector {
    rules: RuleSet,
}

impl RegexDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for RegexDetector {
    fn name(&self) -> &'static str {
        "regex"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        self.rules.detect(input)
    }
}

// ---------- validators ----------

/// Drops values that are clearly not secrets:
/// - only digits (`MAX_TOKENS=40960000`);
/// - references to environment variables (`${DB_PASSWORD}`, `$API_KEY`),
///   common in Docker/CI files. A bare `$NAME` only counts as a reference when
///   NAME is UPPER_SNAKE_CASE, so a real password like `$ecretP4ss` is kept.
fn real_secret_value(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(span.clone())?;
    let all_digits = value.bytes().all(|b| b.is_ascii_digit());
    (!(all_digits || is_env_reference(value))).then_some(span)
}

/// `${ANYTHING}` or `$UPPER_SNAKE_CASE`: a pointer to an environment
/// variable, not a secret. `$ecretP4ss` (not upper snake case) is NOT a reference.
pub(crate) fn is_env_reference(value: &str) -> bool {
    value.starts_with("${")
        || value.strip_prefix('$').is_some_and(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// Drops emails that sit inside a URL authority (`scheme://HERE/...`):
/// in `postgres://admin:pw@db.example.com` the "email" `pw@db.example.com`
/// is really password + host, and the URL-credentials rule owns it.
/// Emails in a URL path/query (`?to=bob@x.com`) are still reported.
fn email_outside_url_authority(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let before = input.get(..span.start)?;
    // Text from the start of the current token up to the email. Tokens end at
    // whitespace AND at quotes/brackets/commas: `("https://a.com","bob@x.com")`
    // contains two separate tokens even without spaces.
    let is_separator = |c: char| c.is_whitespace() || "\"'`()[]{}<>,;".contains(c);
    let token_prefix = before.rsplit(is_separator).next().unwrap_or("");
    let in_authority = token_prefix
        .rfind("://")
        .is_some_and(|i| !token_prefix[i + 3..].contains(['/', '?', '#']));
    (!in_authority).then_some(span)
}

fn valid_ipv4(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let ip: Ipv4Addr = input.get(span.clone())?.parse().ok()?;
    // Loopback / 0.0.0.0 are noise in logs and identify nobody.
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    // Version strings: `v1.2.3.4` (already excluded by `\b`, kept explicit),
    // and 5+ dotted numbers such as `1.2.3.4.5`.
    let before = char_before(input, span.start);
    if matches!(before, Some('.' | 'v' | 'V')) {
        return None;
    }
    let mut after = input.get(span.end..)?.chars();
    if after.next() == Some('.') && after.next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(span)
}

fn valid_ipv6(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let raw = input.get(span.clone())?;
    // Trim one stray colon that belongs to the surrounding text
    // (`addr:fe80::1`, `fe80::1: error`), but never a `::`.
    let lead = usize::from(raw.starts_with(':') && !raw.starts_with("::"));
    let trail = usize::from(raw.ends_with(':') && !raw.ends_with("::"));
    let span = span.start + lead..span.end - trail;
    let text = input.get(span.clone())?;

    let ip: Ipv6Addr = text.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    // `dead::beef` parses, but real addresses virtually always contain a digit.
    if !text.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    // Glued to a word (`std::vector` -> `d::`, `foo::bar1`): code, not an IP.
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    if char_before(input, span.start).is_some_and(is_word)
        || char_after(input, span.end).is_some_and(is_word)
    {
        return None;
    }
    Some(span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Vault, resolve_overlaps};

    fn detector() -> RegexDetector {
        RegexDetector::new().expect("built-in patterns must compile")
    }

    /// (category, matched text) pairs, sorted by position, overlaps kept.
    fn found(input: &str) -> Vec<(Category, &str)> {
        let mut f = detector().detect(input);
        f.sort_by_key(|f| (f.span.start, f.span.end));
        f.iter()
            .map(|f| (f.category, &input[f.span.clone()]))
            .collect()
    }

    // Fake tokens are assembled at runtime so secret scanners
    // (e.g. GitHub push protection) don't flag the test file.
    fn fake(prefix: &str, body_len: usize) -> String {
        format!(
            "{prefix}{}",
            "a1B2".repeat(body_len / 4 + 1)[..body_len].to_owned()
        )
    }

    #[test]
    fn all_builtin_patterns_compile() {
        assert_eq!(detector().rules.len(), RULES.len());
    }

    #[test]
    fn clean_text_finds_nothing() {
        assert!(found("GET /health 200 in 12ms at 12:34:56, build v1.2.3").is_empty());
    }

    // 1
    #[test]
    fn url_credentials_redact_only_userinfo_and_ip_is_separate() {
        let login = fake("admin:", 8);
        let input = format!("postgres://{login}@10.0.0.5:5432/prod");
        assert_eq!(
            found(&input),
            vec![
                (Category::UrlCredentials, login.as_str()),
                (Category::IpAddress, "10.0.0.5")
            ]
        );
    }

    #[test]
    fn url_password_with_hostname_is_not_an_email() {
        let input = "redis://app:pw0rd@cache.example.com:6379";
        assert_eq!(found(input), vec![(Category::UrlCredentials, "app:pw0rd")]);
    }

    // 2
    #[test]
    fn email_as_url_username_is_handled_by_url_rule() {
        let input = "https://mario@x.it:pass123@api.example.com/v1";
        assert_eq!(
            found(input),
            vec![(Category::UrlCredentials, "mario@x.it:pass123")]
        );

        let mut vault = Vault::new();
        let scrubbed = vault.scrub(input, &detector().detect(input)).unwrap();
        assert_eq!(scrubbed, "https://[URL_CREDENTIALS_1]@api.example.com/v1");
        assert_eq!(vault.rehydrate(&scrubbed).unwrap(), input);
    }

    #[test]
    fn url_without_path_does_not_hide_a_later_email() {
        let input = "Visit https://example.com or email bob@x.com";
        assert_eq!(found(input), vec![(Category::Email, "bob@x.com")]);
        let input = r#"links=("https://a.com","bob@x.com")"#;
        assert_eq!(found(input), vec![(Category::Email, "bob@x.com")]);
    }

    #[test]
    fn url_credentials_never_span_two_urls() {
        let input = "https://a.com and https://u:p@b.com";
        assert_eq!(found(input), vec![(Category::UrlCredentials, "u:p")]);
    }

    #[test]
    fn email_in_url_query_is_still_found() {
        let input = "https://x.io/invite?to=bob@corp.com";
        assert_eq!(found(input), vec![(Category::Email, "bob@corp.com")]);
    }

    // 3
    #[test]
    fn version_string_is_not_an_ip() {
        let input = "Release v1.2.3.4 deployed on 192.168.1.42";
        assert_eq!(found(input), vec![(Category::IpAddress, "192.168.1.42")]);
        assert!(found("lib 1.2.3.4.5 loaded").is_empty());
    }

    // 4
    #[test]
    fn out_of_range_ipv4_is_rejected() {
        assert!(found("peer 999.1.2.3 refused").is_empty());
        assert!(found("peer 01.02.03.04 refused").is_empty()); // leading zeros
    }

    #[test]
    fn loopback_and_unspecified_are_ignored() {
        assert!(found("bind 0.0.0.0 and 127.0.0.1 and ::1").is_empty());
    }

    // 5
    #[test]
    fn compressed_ipv6_found_and_times_ignored() {
        let input = "at 12:34:56 from ::ffff:192.0.2.128 and 2001:db8::8a2e:370:7334";
        let ipv6: Vec<_> = found(input)
            .into_iter()
            .filter(|(_, t)| t.contains(':'))
            .collect();
        assert_eq!(
            ipv6,
            vec![
                (Category::IpAddress, "::ffff:192.0.2.128"),
                (Category::IpAddress, "2001:db8::8a2e:370:7334"),
            ]
        );
        // The embedded IPv4 is also reported, but the longer IPv6 span wins.
        let resolved = resolve_overlaps(&detector().detect(input));
        assert_eq!(resolved.len(), 2);
    }

    #[test]
    fn ipv6_stray_colons_are_trimmed_and_code_paths_ignored() {
        assert_eq!(
            found("addr:fe80::1"),
            vec![(Category::IpAddress, "fe80::1")]
        );
        assert_eq!(
            found("fe80::1: timeout"),
            vec![(Category::IpAddress, "fe80::1")]
        );
        assert!(found("use std::vector; Foo::bar; dead::beef").is_empty());
    }

    // 6
    #[test]
    fn email_punctuation_and_unicode() {
        let input = "Scrivimi a caffè@esempio.it, oppure admin@test.io.";
        assert_eq!(
            found(input),
            vec![
                (Category::Email, "caffè@esempio.it"),
                (Category::Email, "admin@test.io")
            ]
        );
    }

    #[test]
    fn api_keys_by_prefix() {
        let aws = "AKIAIOSFODNN7EXAMPLE"; // AWS's official documentation example
        let gh = fake("ghp_", 36);
        let stripe = fake(&format!("sk_{}_", "live"), 24);
        let anthropic = fake("sk-ant-", 40);
        let slack = fake("xoxb-", 20);
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl";
        for key in [aws, &gh, &stripe, &anthropic, &slack, jwt] {
            let input = format!("auth {key} ok");
            assert_eq!(found(&input), vec![(Category::ApiKey, key)], "missed {key}");
        }
    }

    #[test]
    fn api_key_needs_word_boundary_and_jwt_needs_three_segments() {
        assert!(found(&format!("x{}", fake("ghp_", 36))).is_empty());
        assert!(found("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ").is_empty());
    }

    #[test]
    fn added_api_token_formats_match_whole_values_and_reject_short_or_near_prefixes() {
        let tokens = vec![
            fake("glpat-", 26),
            fake("gldt-", 26),
            fake("npm_", 40),
            fake("pypi-", 55),
            fake("hf_", 38),
            format!("SG.{}.{}", "a1B2c3D4e5F6g7H8i9J0k1", "a1B2".repeat(11)),
            fake("AIza", 39),
            fake("ya29.", 25),
            fake("GOCSPX-", 35),
            format!("do{}", "o_v1_".to_owned() + &"a".repeat(64)),
            fake("sk-svcacct-", 35),
            fake("sk-admin-", 35),
            format!("hooks.slack.com/services/TABC/BDEF/{}", "a".repeat(20)),
        ];
        for token in &tokens {
            for input in [
                format!("sentence {token} here."),
                format!("x={token}"),
                format!("'{token}'"),
            ] {
                let expected = if token.starts_with("hooks.slack.com/services/") {
                    token.split_once("services/").unwrap().1
                } else {
                    token.as_str()
                };
                assert!(
                    found(&input)
                        .iter()
                        .any(|(c, value)| *c == Category::ApiKey && *value == expected),
                    "{input}"
                );
            }
        }
        let short = [
            fake("ghp_", 35),
            fake("glpat-", 19),
            fake("npm_", 35),
            fake("pypi-", 49),
            fake("hf_", 33),
            format!(
                "SG.{}.{}",
                "a1B2c3D4e5F6g7H8i9J0",
                "a1B2".repeat(10) + "a1B"
            ),
            fake("AIza", 34),
            fake("ya29.", 19),
            fake("GOCSPX-", 27),
            format!("doo_v1_{}", "a".repeat(63)),
            fake("sk-svcacct-", 19),
            fake("sk-admin-", 19),
            format!("hooks.slack.com/services/TABC/BDEF/{}", "a".repeat(19)),
        ];
        for token in short {
            assert!(found(&token).is_empty(), "{token}");
        }
        assert!(found("npm_package_name hf_hub_download pypi-server").is_empty());
        let github = fake("ghp_", 40);
        assert_eq!(found(&github), vec![(Category::ApiKey, github.as_str())]);
    }

    #[test]
    fn env_assignments_redact_value_only() {
        assert_eq!(
            found("DB_PASSWORD=hunter2hunter2"),
            vec![(Category::Secret, "hunter2hunter2")]
        );
        assert_eq!(
            found(r#"{"api_key": "abcd1234efgh"}"#),
            vec![(Category::Secret, "abcd1234efgh")]
        );
        assert!(found("MAX_TOKENS=40960000").is_empty()); // all digits
        assert!(found("PASSWORD=short").is_empty()); // < 8 chars
    }

    #[test]
    fn env_variable_references_are_not_secrets() {
        assert!(found("DB_PASSWORD=${DB_PASSWORD}").is_empty());
        assert!(found(r#""api_key": "$API_KEY_PROD""#).is_empty());
        // Looks like a reference but isn't UPPER_SNAKE_CASE: a real password.
        assert_eq!(
            found("PASSWORD=$ecretP4ss"),
            vec![(Category::Secret, "$ecretP4ss")]
        );
    }

    // 7
    #[test]
    fn end_to_end_log_scrub_and_rehydrate() {
        let stripe = fake(&format!("sk_{}_", "live"), 24);
        let login = fake("svc:$$!", 8);
        let input = format!(
            "2026-11-28T10:20:30Z INFO login user=mario.rossi@azienda.it ip=93.184.216.34\n\
             2026-11-28T10:20:31Z WARN db=postgres://{login}@10.1.2.3:5432/main\n\
             2026-11-28T10:20:32Z DEBUG charge key={stripe} peer=2001:db8::42 città=Città\n\
             2026-11-28T10:20:33Z INFO retry user=mario.rossi@azienda.it\n"
        );
        let det = detector();
        let mut vault = Vault::new();
        let scrubbed = vault.scrub(&input, &det.detect(&input)).unwrap();

        for secret in [
            "mario.rossi@azienda.it",
            "93.184.216.34",
            &login["svc:".len()..],
            "10.1.2.3",
            &stripe,
            "2001:db8::42",
        ] {
            assert!(!scrubbed.contains(secret), "leaked {secret}:\n{scrubbed}");
        }
        assert!(scrubbed.contains("postgres://[URL_CREDENTIALS_1]@[IP_2]:5432/main"));
        assert_eq!(scrubbed.matches("[EMAIL_1]").count(), 2); // same value, same placeholder
        assert_eq!(vault.rehydrate(&scrubbed).unwrap(), input);
    }
}
