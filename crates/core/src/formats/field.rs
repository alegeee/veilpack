//! Field-name context for structured formats (JSON keys, CSV headers).
//!
//! A bare value like `"mySecretPassword99"` looks harmless on its own; the
//! field name (`db_password`) is what tells us it's a secret. Formats pass the
//! name here and get extra findings on top of the normal detectors.

use crate::detector::{Category, Finding};
use crate::detectors::eu_gdpr::valid_partita_iva;
use crate::detectors::national_id::valid_labelled;
use crate::detectors::pii::valid_phone_field;
use crate::detectors::regex::is_env_reference;
use crate::pipeline::Scrubber;

/// Normalized field names (lowercase ASCII letters/digits only) that mark
/// the whole value as a secret, matched as a SUFFIX: `db_password`,
/// `clientSecret`, `X-Api-Key` all qualify.
/// Deliberately no bare `key`/`token`: that would flag `primary_key`, `max_tokens`...
const SECRET_SUFFIXES: &[&str] = &[
    "secret",
    "apikey",
    "secretkey",
    "secretaccesskey",
    "privatekey",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "bearertoken",
    "sessiontoken",
    "idtoken",
];
/// Field names for a password, as a suffix. `normalize` drops letters that are
/// not ASCII, so `contraseña` also appears as `contrasea`.
const PASSWORD_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "contrasena",
    "contrasea",
    "passwort",
    "kennwort",
    "motdepasse",
    "senha",
    "palavrapasse",
    "wachtwoord",
    "haslo",
    "losenord",
    "lsenord",
    "passord",
    "adgangskode",
    "salasana",
    "paroladordine",
];
/// Names that only count as secret when they are the WHOLE field name.
const SECRET_EXACT: &[&str] = &[
    "pwd",
    "mdp",
    "haso", // `hasło`
    "pass",
    "token",
    "auth",
    "authorization",
    "cookie",
    "setcookie",
    "cvv",
    "cvv2",
    "cvc",
    "otp",
    "pincode",
];
/// Partita IVA field names (suffix). The value must also pass the checksum,
/// so `vat_rate: "22"` is never flagged.
const PIVA_SUFFIXES: &[&str] = &["partitaiva", "piva", "vat", "vatnumber", "vatno", "vatid"];
/// Whole names only (`idnr` is short). The value must pass its check digit.
const NATIONAL_ID_FIELDS: &[&str] = &[
    "bsn",
    "burgerservicenummer",
    "steuerid",
    "steueridnr",
    "steueridentifikationsnummer",
    "idnr",
];

/// Phone fields, as a suffix: `home_phone`, `phoneNumber`. The value must look
/// like a phone number as a whole, so `microphone: "usb"` is never flagged.
const PHONE_SUFFIXES: &[&str] = &[
    "phone",
    "phonenumber",
    "phoneno",
    "mobilenumber",
    "mobilephone",
    "telefono",
    "telefone",
    "telefon",
    "telefoon",
    "telefonnummer",
    "telefoonnummer",
    "cellulare",
    "telemovel",
];
/// Whole names only: `hotel` ends with `tel`.
const PHONE_EXACT: &[&str] = &[
    "tel", "mobile", "cell", "fax", "handy", "movil", "celular", "msisdn", "gsm",
];

/// Lowercase ASCII letters and digits only: `DB-Password` -> `dbpassword`.
fn normalize(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Whether a JSON NUMBER in this field is a secret, and from how many digits.
/// Far stricter than `field_hint`: `"tokens": 512`, `"pass": 12` and
/// `"secrets": 3` are counters, and nobody wants them hidden.
pub(crate) fn secret_number_min_digits(name: &str) -> Option<usize> {
    let name = normalize(name);
    if PASSWORD_SUFFIXES
        .iter()
        .chain(&["pwd"])
        .any(|suffix| name.ends_with(suffix))
        || name == "mdp"
    {
        Some(4)
    } else if ["cvv", "cvv2", "cvc", "otp", "pincode"].contains(&name.as_str()) {
        Some(3)
    } else {
        None
    }
}

/// What a field name tells us about its value.
pub(crate) fn field_hint(name: &str) -> Option<Category> {
    let normalized = normalize(name);
    // Plurals: `api_keys`, `passwords`.
    let singular = normalized.strip_suffix('s').unwrap_or(&normalized);
    let any = |check: &dyn Fn(&str) -> bool| check(&normalized) || check(singular);

    let secret = |n: &str| {
        SECRET_EXACT.contains(&n)
            || SECRET_SUFFIXES
                .iter()
                .chain(PASSWORD_SUFFIXES)
                .any(|s| n.ends_with(s))
    };
    if any(&secret) {
        Some(Category::Secret)
    } else if NATIONAL_ID_FIELDS.contains(&normalized.as_str()) {
        Some(Category::NationalId)
    } else if any(&|n| PIVA_SUFFIXES.iter().any(|s| n.ends_with(s))) {
        Some(Category::PartitaIva)
    } else if any(&|n| PHONE_EXACT.contains(&n) || PHONE_SUFFIXES.iter().any(|s| n.ends_with(s))) {
        Some(Category::Phone)
    } else {
        None
    }
}

/// Extra findings implied by the field name, to merge with detector output.
pub(crate) fn hint_findings(value: &str, hint: Option<Category>) -> Vec<Finding> {
    let trimmed = value.trim();
    // Byte offset of `trimmed` inside `value` (both are slices of the same buffer).
    let start = value.len() - value.trim_start().len();
    let span = start..start + trimmed.len();
    match hint {
        Some(Category::Secret) if !trimmed.is_empty() && !is_env_reference(trimmed) => {
            vec![Finding::new(span, Category::Secret)]
        }
        Some(Category::PartitaIva) => {
            // Optional `IT` prefix stays visible; only the 11 digits are redacted.
            let digits_start = span.start + if trimmed.starts_with("IT") { 2 } else { 0 };
            valid_partita_iva(value, digits_start..span.end)
                .map(|s| vec![Finding::new(s, Category::PartitaIva)])
                .unwrap_or_default()
        }
        Some(Category::NationalId) => valid_labelled(value, span)
            .map(|s| vec![Finding::new(s, Category::NationalId)])
            .unwrap_or_default(),
        Some(Category::Phone) => valid_phone_field(value, span)
            .map(|s| vec![Finding::new(s, Category::Phone)])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// What a string is in a structured document; decides which findings apply.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    /// JSON key or CSV header cell: strong detectors only (email, IP, IBAN...),
    /// never generic `Secret` heuristics, so ordinary names stay readable.
    Key,
    /// A value, with the hint from its field name (if any).
    Value(Option<Category>),
}

/// Detector findings for `text`, adjusted for its role, plus literal
/// placeholder tokens (those apply to keys and values alike).
pub(crate) fn findings_for(scrubber: &mut Scrubber, text: &str, role: Role) -> Vec<Finding> {
    let mut findings = scrubber.detect(text);
    match role {
        Role::Key => findings.retain(|f| f.category != Category::Secret),
        Role::Value(hint) => {
            findings.extend(hint_findings(text, hint.filter(|c| scrubber.wants(*c))));
        }
    }
    findings.extend(scrubber.literal_findings(text));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_field_names() {
        for name in [
            "password",
            "db_password",
            "DB-PASSWORD",
            "clientSecret",
            "x-api-key",
            "api_keys",
            "aws_secret_access_key",
            "privateKey",
            "refresh_token",
            "pwd",
            "token",
            "Authorization",
            "contraseña",
            "Contrasena",
            "Passwort",
            "mot_de_passe",
            "mdp",
            "senha",
            "hasło",
            "lösenord",
        ] {
            assert_eq!(field_hint(name), Some(Category::Secret), "{name}");
        }
    }

    #[test]
    fn innocent_field_names() {
        for name in [
            "primary_key",
            "foreign_key",
            "keyboard",
            "max_tokens",
            "token_count",
            "secret_version",
            "aws_access_key_id",
            "user",
            "passenger",
            "vat_rate",
            "email",
        ] {
            assert_eq!(field_hint(name), None, "{name}");
        }
    }

    #[test]
    fn phone_field_names() {
        for name in [
            "phone",
            "home_phone",
            "phoneNumber",
            "phones",
            "Mobile",
            "tel",
            "Telefon",
        ] {
            assert_eq!(field_hint(name), Some(Category::Phone), "{name}");
        }
        for name in ["hotel", "mobile_count", "telephony", "cells_per_row"] {
            assert_eq!(field_hint(name), None, "{name}");
        }
        assert_eq!(hint_findings("4155552671", Some(Category::Phone)).len(), 1);
        assert!(hint_findings("usb", Some(Category::Phone)).is_empty());
    }

    #[test]
    fn partita_iva_field_names() {
        for name in [
            "partita_iva",
            "P.IVA",
            "customer_vat",
            "vatNumber",
            "vat_id",
        ] {
            assert_eq!(field_hint(name), Some(Category::PartitaIva), "{name}");
        }
    }

    #[test]
    fn secret_hint_skips_empty_and_env_references() {
        let s = Some(Category::Secret);
        assert_eq!(
            hint_findings(" hunter2 ", s),
            vec![Finding::new(1..8, Category::Secret)]
        );
        assert!(hint_findings("   ", s).is_empty());
        assert!(hint_findings("${DB_PASSWORD}", s).is_empty());
        assert!(hint_findings("$DB_PASSWORD", s).is_empty());
    }

    #[test]
    fn piva_hint_requires_valid_checksum() {
        let p = Some(Category::PartitaIva);
        assert_eq!(
            hint_findings("01234567897", p),
            vec![Finding::new(0..11, Category::PartitaIva)]
        );
        assert_eq!(
            hint_findings("IT01234567897", p),
            vec![Finding::new(2..13, Category::PartitaIva)]
        );
        assert!(hint_findings("01234567890", p).is_empty());
        assert!(hint_findings("22", p).is_empty());
    }

    #[test]
    fn national_id_fields_need_valid_labeled_values() {
        for field in [
            "bsn",
            "burgerservicenummer",
            "steuerId",
            "steueridnr",
            "steueridentifikationsnummer",
            "idnr",
        ] {
            assert_eq!(field_hint(field), Some(Category::NationalId), "{field}");
        }
        assert_eq!(
            hint_findings("111222333", field_hint("bsn")),
            vec![Finding::new(0..9, Category::NationalId)]
        );
        assert_eq!(
            hint_findings("86095742719", field_hint("steuerId")),
            vec![Finding::new(0..11, Category::NationalId)]
        );
        assert!(hint_findings("123456789", field_hint("bsn")).is_empty());
        assert!(hint_findings("86095742718", field_hint("steuerId")).is_empty());
    }
}
