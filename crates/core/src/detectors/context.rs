//! Secrets recognised from what surrounds them: password assignments,
//! `Authorization` and `Cookie` headers, command-line credentials.
//!
//! The values themselves look like nothing (`hunter2`), so each rule needs a
//! strong context and hides only the value: key, scheme, flag and host stay
//! readable. `[ \t]*` instead of `\s*` everywhere: a match must never take
//! its value from the next line of a multi-line JSON string or CSV cell.

use std::ops::Range;

use aho_corasick::AhoCorasick;

use super::regex::is_env_reference;
use super::rules::{RuleSet, RuleSpec, char_after, char_before};
use crate::detector::{Category, Detector, Finding};
use crate::error::Result;

/// Words for "password". A bare `pass` needs a known prefix: `render_pass`,
/// `sizing_pass` are everyday names in code. Other languages, with and without
/// accents: Spanish, German, French, Portuguese, Dutch, Polish, Swedish,
/// Norwegian, Danish, Finnish, Italian. `clave` and `parola` alone are left
/// out: they mean too many things.
macro_rules! password_word {
    () => {
        r"(?:password|passwd|passphrase|pwd|(?:db|user|admin|root|smtp|mail|ftp|ssh|mysql|pg|postgres|redis|mongo)_?pass|contrase[ñn]a|passwort|kennwort|mot[ _-]?de[ _-]?passe|mdp|senha|palavra[ _-]?passe|wachtwoord|has[łl]o|l[öo]senord|passord|adgangskode|salasana|parola[ _-]d['’]?ordine)"
    };
}

/// A key that ENDS in a password word (`db_password`, not `password_length`),
/// with its closing quote and the `:` or `=` after it.
macro_rules! password_key {
    () => {
        concat!(
            r"(?i)\b[a-z0-9_\-]*",
            password_word!(),
            r#"["']?[ \t]*[:=][ \t]*"#
        )
    };
}

/// Long flags followed by a space. `--password=x` is an assignment.
macro_rules! secret_flag {
    () => {
        r"(?i)(?:^|\s)--(?:password|passwd|pass|token|secret|api-key)[ \t]+"
    };
}

const fn secret(pattern: &'static str, validate: super::rules::Validator) -> RuleSpec {
    RuleSpec {
        category: Category::Secret,
        pattern,
        capture_group: Some(1),
        validate: Some(validate),
    }
}

const RULES: &[RuleSpec] = &[
    // ----- passwords -----
    secret(
        concat!(password_key!(), r#""((?:[^"\\\r\n]|\\[^\r\n]){4,})""#),
        real_password,
    ),
    secret(
        concat!(password_key!(), r"'((?:[^'\\\r\n]|\\[^\r\n]){4,})'"),
        real_password,
    ),
    secret(
        concat!(password_key!(), r#"([^\s"',;]{4,})"#),
        real_password,
    ),
    // JSON logged inside a string: `{\"password\":\"hunter2\"}`.
    secret(
        concat!(
            r"(?i)[a-z0-9_\-]*",
            password_word!(),
            r#"\\"[ \t]*:[ \t]*\\"([^"\\\r\n]{4,})"#
        ),
        real_password,
    ),
    // ----- HTTP headers -----
    secret(
        r#"(?i)\bauthorization["']?[ \t]*[:=][ \t]*["']?(?:basic|bearer|token|apikey|negotiate)[ \t]+([^\s"',;]{4,})"#,
        not_a_template,
    ),
    secret(
        r"(?i)\bbearer[ \t]+([a-z0-9._~+/=\-]{16,})",
        has_digit, // `bearer of-internationalisation` is prose
    ),
    secret(
        r#"(?i)\bcookie["']?[ \t]*:[ \t]*["']?([^\s"'][^\r\n]*)"#,
        cookie_value,
    ),
    secret(
        r#"(?i)\bset-cookie["']?[ \t]*:[ \t]*["']?[^=;\s"']+=([^;\s"']{4,})"#,
        not_a_template,
    ),
    // ----- command lines -----
    RuleSpec {
        category: Category::UrlCredentials,
        pattern: r#"\bcurl\b[^\r\n|;]*?[ \t](?:-u|--user)[ \t=]*["']?([^\s"':]+:[^\s"']+)"#,
        capture_group: Some(1),
        validate: Some(not_a_template),
    },
    // Case-sensitive: `-P` is the port.
    secret(
        r#"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\r\n|;&]*?[ \t]-p["']?([^\s"']{4,})"#,
        real_password,
    ),
    secret(
        r#"\bsshpass[ \t]+-p[ \t]*["']?([^\s"']{4,})"#,
        real_password,
    ),
    secret(
        concat!(secret_flag!(), r#""((?:[^"\\\r\n]|\\[^\r\n]){4,})""#),
        real_password,
    ),
    secret(
        concat!(secret_flag!(), r"'((?:[^'\\\r\n]|\\[^\r\n]){4,})'"),
        real_password,
    ),
    secret(
        concat!(secret_flag!(), r#"([^\s"'\-][^\s"']{3,})"#),
        real_password,
    ),
];

/// Every rule needs one of these words. Looking for them first keeps lines
/// without any (almost all of them) away from a large `RegexSet`.
const KEYWORDS: &[&str] = &[
    "pass", // password, passphrase, db_pass, --pass, Passwort, mot de passe
    "pwd",
    // Case is ignored for ASCII only: an accented capital has its own entry.
    "contrase",
    "kennwort",
    "mdp",
    "senha",
    "wachtwoord",
    "haslo",
    "hasło",
    "HASŁO",
    "senord", // lösenord
    "adgangskode",
    "salasana",
    "ordine", // parola d'ordine
    "authorization",
    "bearer",
    "cookie",
    "curl",
    "mysql",
    "mariadb",
    "--token",
    "--secret",
    "--api-key",
];

/// Detector built from `RULES`. Compile once, reuse for every input.
pub struct ContextDetector {
    keywords: AhoCorasick,
    rules: RuleSet,
}

impl ContextDetector {
    pub fn new() -> Result<Self> {
        Ok(Self {
            keywords: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(KEYWORDS)?,
            rules: RuleSet::new(RULES)?,
        })
    }
}

impl Detector for ContextDetector {
    fn name(&self) -> &'static str {
        "context"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        if !self.keywords.is_match(input) {
            return Vec::new();
        }
        self.rules.detect(input)
    }
}

// ---------- validators ----------

/// Below this length a value is also checked against code and prose. Longer
/// ones are always hidden, as the generic assignment rule does.
const SHORT: usize = 8;

/// Types, empty values and words that follow `password:` in code and in error
/// messages. Only short ones matter (see `SHORT`).
const NOT_PASSWORDS: &[&str] = &[
    // types and empty values
    "string", "str", "text", "char", "varchar", "bool", "boolean", "int", "null", "none", "nil",
    "true", "false", "empty", "usize", "impl", "unsafe", "extern", "self", "void", "object",
    "bytes", "option", //
    // states
    "reset", "failed", "wrong", "invalid", "expired", "changed", "missing", "hidden",
    "optional", //
    // the same states in other languages
    "falsch", "fehlt", "leer", "faux", "vide", "oublié", "perdu", "errada", "vazia", "vacía",
    "vacia", "fout", "leeg", "brak", "feil", "forkert", "errata", "scaduta", "vuota", //
    // the start of a sentence
    "must", "this", "that", "should", "cannot", "does", "your", "with", "from", "have", "been",
];

/// `${X}`, `$X`, `<password>`, `{{ password }}`: a reference, not a value.
fn is_template(value: &str) -> bool {
    is_env_reference(value) || value.starts_with('<') || value.starts_with("{{")
}

fn not_a_template(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    (!is_template(input.get(span.clone())?)).then_some(span)
}

fn has_digit(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    input
        .get(span.clone())?
        .bytes()
        .any(|b| b.is_ascii_digit())
        .then_some(span)
}

fn real_password(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let value = input.get(span.clone())?;
    let masked = value
        .bytes()
        .all(|b| matches!(b, b'*' | b'x' | b'X' | b'.'));
    // Comparisons, match arms and type annotations.
    if is_template(value) || masked || value.starts_with(['=', '>', '&']) {
        return None;
    }
    // `fn f(password: bool)` and `{password: string}` keep their bracket.
    let word = value.trim_end_matches([')', '}', '?']);
    let code_or_prose = value.len() < SHORT
        && (value.contains(['(', '<']) || value.contains("::")
            // `PWD=/tmp`, `pwd: *mut passwd`, `pw: [u16; 9]`, `p: __u32`
            || value.starts_with(['/', '*', '[']) || value.starts_with("__")
            || NOT_PASSWORDS.iter().any(|w| word.eq_ignore_ascii_case(w)));
    (!code_or_prose).then_some(span)
}

/// The whole `Cookie:` header: to the end of the line, or to the quote that
/// closes it (`-H 'Cookie: a=b' https://...`, `"cookie": "a=b"`). Cookie
/// values may contain quotes, so only the quote that was opened counts.
fn cookie_value(input: &str, span: Range<usize>) -> Option<Range<usize>> {
    let before = input.get(..span.start)?;
    let opened = char_before(input, span.start).filter(|c| matches!(c, '"' | '\''));
    let key_end = before.trim_end_matches([' ', '\t', ':', '"', '\'']).len();
    let key_start = key_end.checked_sub("cookie".len())?;
    // `Set-Cookie` has its own rule, which keeps the attributes readable.
    if before
        .get(..key_start)?
        .to_ascii_lowercase()
        .ends_with("set-")
    {
        return None;
    }
    let quote = opened.or_else(|| {
        // A quote before the key closes after the value, unless it was
        // already closed right after the key (`"cookie": a=b`).
        char_before(input, key_start)
            .filter(|c| matches!(c, '"' | '\''))
            .filter(|_| char_after(input, key_end) == Some(':'))
    });
    let value = input.get(span.clone())?;
    let value = quote
        .and_then(|q| value.find(q))
        .map_or(value, |end| &value[..end])
        .trim_end();
    // `Cookie: enabled` is not a header.
    (value.contains('=') && !is_template(value)).then(|| span.start..span.start + value.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::Scrubber;

    fn found(input: &str) -> Vec<&str> {
        let mut f = ContextDetector::new().unwrap().detect(input);
        f.sort_by_key(|f| (f.span.start, f.span.end));
        f.dedup();
        f.iter().map(|f| &input[f.span.clone()]).collect()
    }

    // `%VALUE%` keeps realistic credentials out of the source, where secret
    // scanners would report them.
    #[test]
    fn password_assignments() {
        for (input, value) in [
            ("password: %VALUE%", "hunter2"),
            ("password=%VALUE%", "12345678"),
            ("DB_PASSWORD=%VALUE%", "1234"),
            (r#"password="%VALUE%""#, "my secret phrase"),
            ("passphrase: '%VALUE%'", "it is me"),
            (r#""password": "%VALUE%""#, r#"a\"b c"#),
            (r#"{"user":"bob","passwd":"%VALUE%"}"#, "qwerty"),
            (r#"msg="{\"password\":\"%VALUE%\"}""#, "hunter2"),
            ("db_pass=%VALUE%;", "abcd"),
            ("login: bob password: %VALUE% ip: x", "qwerty"),
            ("--password=%VALUE%", "hunter2"),
            ("password: %VALUE%", "required"), // 8 characters: as in v0.5
        ] {
            let input = input.replace("%VALUE%", value);
            assert_eq!(found(&input), [value], "{input}");
        }
    }

    #[test]
    fn password_labels_in_other_languages() {
        for label in [
            "contraseña",
            "Contrasena",
            "CONTRASEÑA",
            "Passwort",
            "kennwort",
            "mot de passe",
            "mot_de_passe",
            "mdp",
            "MDP",
            "senha",
            "palavra-passe",
            "wachtwoord",
            "hasło",
            "HASŁO",
            "haslo",
            "lösenord",
            "LÖSENORD",
            "passord",
            "adgangskode",
            "salasana",
            "parola d'ordine",
            "db_passwort",
        ] {
            for value in ["abc9", "geheim77", "qwertyuiopas"] {
                for input in [
                    format!("{label}: {value}"),
                    format!("{label}={value} x"),
                    format!("\"{label}\": \"{value}\""),
                    format!("{{\\\"{label}\\\":\\\"{value}\\\"}}"),
                ] {
                    assert_eq!(found(&input), [value], "{input}");
                }
            }
        }
        assert_eq!(found("Mot de passe : abc9"), ["abc9"]); // French spacing
        for input in [
            "Passwort: falsch",
            "mot de passe: oublié",
            "Passwort vergessen",
            "contraseña:",
            "senha = ask()",
            "clave: valor",
            "parola: ciao",
            "coordine: abcd",
        ] {
            assert!(found(input).is_empty(), "{input}: {:?}", found(input));
        }
    }

    #[test]
    fn password_lookalikes_stay_readable() {
        for input in [
            "password: String",
            "password: &str",
            "password: null",
            "password: ****",
            "password: xxxxxxxxxx",
            "password=${DB}",
            "password=$DB_PASSWORD",
            "password=<your password>",
            "password={{ vault_password }}",
            "password == input",
            "password = ask()",
            "password: must be longer",
            "pwd=/tmp",
            "pwd: *mut passwd,",
            "pub Password: [u16; 256],",
            "fn f(password: bool) {}",
            "password: Vec<u8>,",
            "password: usize",
            "render_pass: true_value",
            "let sizing_pass = active;",
            "Failed password for root",
            "password_min_length: 8",
            "password:",
        ] {
            assert!(found(input).is_empty(), "{input}: {:?}", found(input));
        }
    }

    #[test]
    fn every_rule_has_a_keyword() {
        // A rule whose context is not in `KEYWORDS` would never run.
        for input in [
            "PASSWORD: %VALUE%",
            "Pwd=%VALUE%",
            "AUTHORIZATION: basic %VALUE%",
            "BEARER %VALUE%",
            "COOKIE: a=%VALUE%",
            "curl -u a:%VALUE%",
            "mariadb -p%VALUE%",
            "x --token %VALUE%",
            "x --secret %VALUE%",
            "x --api-key %VALUE%",
        ] {
            let input = input.replace("%VALUE%", "abcdef0123456789");
            assert_eq!(found(&input).len(), 1, "{input}");
        }
    }

    #[test]
    fn a_value_is_never_taken_from_the_next_line() {
        assert!(found("password:\nnextline").is_empty());
        assert!(found("Authorization: Bearer\nabcdef0123456789").is_empty());
        assert_eq!(found("password: hunter2\nnextline"), ["hunter2"]);
        assert_eq!(found("Cookie: a=b\nnextline=1"), ["a=b"]);
    }

    #[test]
    fn http_headers() {
        for (input, value) in [
            ("Authorization: Basic %VALUE%", "dXNlcjpwdw=="),
            ("authorization: bearer %VALUE%", "abc123"),
            ("Proxy-Authorization: Basic %VALUE%", "abcd"),
            ("-H 'Authorization: token %VALUE%' https://h", "abcd1"),
            ("sent Bearer %VALUE% ok", "abc123def456ghi789"),
            ("Cookie: %VALUE%", "sid=k3j9; theme=dark"),
            ("cookie: %VALUE%  ", "a=\"x\"; sid=k3j9"),
            ("curl -H 'Cookie: %VALUE%' https://h/x?a=b", "sid=k3j9"),
            (r#""cookie": "%VALUE%", "status": 200"#, "sid=k3j9"),
            ("Set-Cookie: sid=%VALUE%; Path=/; HttpOnly", "k3j9x2"),
        ] {
            let input = input.replace("%VALUE%", value);
            assert_eq!(found(&input), [value], "{input}");
        }
        for input in [
            "Cookie: enabled",
            "the bearer of this letter",
            "bearer internationalisation",
            "Authorization: Bearer $TOKEN",
            "Authorization: Bearer <token>",
            "authorization: required",
        ] {
            assert!(found(input).is_empty(), "{input}: {:?}", found(input));
        }
    }

    #[test]
    fn command_lines() {
        for (input, value) in [
            ("curl -u %VALUE% https://h", "admin:hunter2"),
            ("curl -s 'https://h?a=1&b=2' --user '%VALUE% c'", "a:b"),
            ("mysqldump -u root -p%VALUE% db", "hunter2xyz"),
            ("mysql -P 3306 -p'%VALUE%' db", "hunter2"),
            ("sshpass -p %VALUE% ssh h", "hunter2"),
            ("tool --password %VALUE% --port 1", "hunter2"),
            ("tool --api-key '%VALUE%' x", "ab cd"),
        ] {
            let input = input.replace("%VALUE%", value);
            assert_eq!(found(&input), [value], "{input}");
        }
        for input in [
            "curl -u",
            "curl https://h -o a:b",
            "mysql -p db",
            "mysql -P 33060 db",
            "tool --password --port 1",
            "tool --token <TOKEN>",
            "tool --password string",
        ] {
            assert!(found(input).is_empty(), "{input}: {:?}", found(input));
        }
    }

    #[test]
    fn context_stays_readable_and_round_trips() {
        let (login, basic, phrase) = ("admin:hunter2", "YWJjZA==", "my secret phrase");
        let input = format!(
            "curl -u {login} -H 'Authorization: Basic {basic}' https://api.example.org\n\
             Set-Cookie: sid=k3j9x2; Path=/\npassword=\"{phrase}\"\n"
        );
        let mut s = Scrubber::with_default_detectors().unwrap();
        let out = s.scrub(&input).unwrap();
        assert_eq!(
            out,
            "curl -u [URL_CREDENTIALS_1] -H 'Authorization: Basic [SECRET_1]' https://api.example.org\n\
             Set-Cookie: sid=[SECRET_2]; Path=/\npassword=\"[SECRET_3]\"\n"
        );
        assert_eq!(s.vault().rehydrate(&out).unwrap(), input);
    }
}
