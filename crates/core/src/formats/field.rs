//! Field-name context for structured formats (JSON keys, CSV headers).
//!
//! A bare value like `"mySecretPassword99"` looks harmless on its own; the
//! field name (`db_password`) is what tells us it's a secret. Formats pass the
//! name here and get extra findings on top of the normal detectors.

use std::ops::Range;

use crate::detector::{Category, Finding};
use crate::detectors::eu_gdpr::valid_partita_iva;
use crate::detectors::national_id::{
    valid_aadhaar, valid_abn, valid_at_svnr, valid_be_niss, valid_bsn, valid_ch_ahv, valid_ch_uid,
    valid_cnpj, valid_cpf, valid_de, valid_dk_cpr, valid_fi_hetu, valid_gb_vat, valid_ie_pps,
    valid_nhs, valid_nino, valid_no_fnr, valid_pesel, valid_pt_nif, valid_se_personnummer,
    valid_sin, valid_ssn, valid_tfn,
};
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

/// Check applied to a value of a given field name.
pub(crate) type Check = fn(&str, Range<usize>) -> Option<Range<usize>>;

/// Whole field names matched on their normalized form, with the country
/// check that must validate the value. A shared name (`nif` in Spain and
/// Portugal) is never tried with another country's check.
const ID_FIELDS: &[(&str, Category, Check)] = &[
    // Netherlands and Germany.
    ("bsn", Category::NationalId, valid_bsn),
    ("burgerservicenummer", Category::NationalId, valid_bsn),
    ("sofinummer", Category::NationalId, valid_bsn),
    ("steuerid", Category::NationalId, valid_de),
    ("steueridnr", Category::NationalId, valid_de),
    (
        "steueridentifikationsnummer",
        Category::NationalId,
        valid_de,
    ),
    ("idnr", Category::NationalId, valid_de),
    // The United States, Canada and the United Kingdom.
    ("ssn", Category::NationalId, valid_ssn),
    ("socialsecurity", Category::NationalId, valid_ssn),
    ("socialsecuritynumber", Category::NationalId, valid_ssn),
    ("sin", Category::NationalId, valid_sin),
    ("nas", Category::NationalId, valid_sin),
    ("socialinsurance", Category::NationalId, valid_sin),
    ("socialinsurancenumber", Category::NationalId, valid_sin),
    ("nino", Category::NationalId, valid_nino),
    ("nationalinsurancenumber", Category::NationalId, valid_nino),
    ("nhs", Category::NationalId, valid_nhs),
    ("nhsnumber", Category::NationalId, valid_nhs),
    ("gbvat", Category::TaxId, valid_gb_vat),
    ("ukvat", Category::TaxId, valid_gb_vat),
    // Ireland, Portugal, Belgium, Austria, Switzerland.
    ("pps", Category::NationalId, valid_ie_pps),
    ("ppsn", Category::NationalId, valid_ie_pps),
    ("nif", Category::NationalId, valid_pt_nif),
    ("contribuinte", Category::NationalId, valid_pt_nif),
    ("niss", Category::NationalId, valid_be_niss),
    ("insz", Category::NationalId, valid_be_niss),
    ("rijksregisternummer", Category::NationalId, valid_be_niss),
    ("registrenational", Category::NationalId, valid_be_niss),
    ("svnr", Category::NationalId, valid_at_svnr),
    (
        "sozialversicherungsnummer",
        Category::NationalId,
        valid_at_svnr,
    ),
    ("ahv", Category::NationalId, valid_ch_ahv),
    ("avs", Category::NationalId, valid_ch_ahv),
    ("che", Category::TaxId, valid_ch_uid),
    // Poland, Sweden, Denmark, Finland, Norway.
    ("pesel", Category::NationalId, valid_pesel),
    ("personnummer", Category::NationalId, valid_se_personnummer),
    ("pnr", Category::NationalId, valid_se_personnummer),
    ("cpr", Category::NationalId, valid_dk_cpr),
    ("hetu", Category::NationalId, valid_fi_hetu),
    ("fodselsnummer", Category::NationalId, valid_no_fnr),
    ("fdselsnummer", Category::NationalId, valid_no_fnr),
    ("fnr", Category::NationalId, valid_no_fnr),
    // Brazil, India and Australia.
    ("cpf", Category::NationalId, valid_cpf),
    ("cnpj", Category::TaxId, valid_cnpj),
    ("aadhaar", Category::NationalId, valid_aadhaar),
    ("uidai", Category::NationalId, valid_aadhaar),
    ("tfn", Category::NationalId, valid_tfn),
    ("taxfilenumber", Category::NationalId, valid_tfn),
    ("abn", Category::TaxId, valid_abn),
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

/// A field name that says what its value is, and the check that must pass.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FieldHint {
    pub(crate) category: Category,
    pub(crate) check: Option<Check>,
}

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
pub(crate) fn field_hint(name: &str) -> Option<FieldHint> {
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
    let hint = |category, check| Some(FieldHint { category, check });
    if any(&secret) {
        hint(Category::Secret, None)
    } else if let Some(&(_, category, check)) = ID_FIELDS.iter().find(|f| f.0 == normalized) {
        hint(category, Some(check))
    } else if any(&|n| PIVA_SUFFIXES.iter().any(|s| n.ends_with(s))) {
        hint(Category::PartitaIva, Some(valid_partita_iva))
    } else if any(&|n| PHONE_EXACT.contains(&n) || PHONE_SUFFIXES.iter().any(|s| n.ends_with(s))) {
        hint(Category::Phone, Some(valid_phone_field))
    } else {
        None
    }
}

/// Extra findings implied by the field name, to merge with detector output.
pub(crate) fn hint_findings(value: &str, hint: Option<FieldHint>) -> Vec<Finding> {
    let trimmed = value.trim();
    // Byte offset of `trimmed` inside `value` (both are slices of the same buffer).
    let start = value.len() - value.trim_start().len();
    let span = start..start + trimmed.len();
    let Some(hint) = hint else {
        return Vec::new();
    };
    match hint.category {
        Category::Secret if !trimmed.is_empty() && !is_env_reference(trimmed) => {
            vec![Finding::new(span, Category::Secret)]
        }
        Category::PartitaIva => {
            // Optional `IT` prefix stays visible; only the 11 digits are redacted.
            let digits_start = span.start + if trimmed.starts_with("IT") { 2 } else { 0 };
            valid_partita_iva(value, digits_start..span.end)
                .map(|s| vec![Finding::new(s, Category::PartitaIva)])
                .unwrap_or_default()
        }
        _ => hint
            .check
            .and_then(|check| check(value, span))
            .map(|s| vec![Finding::new(s, hint.category)])
            .unwrap_or_default(),
    }
}

/// What a string is in a structured document; decides which findings apply.
#[derive(Clone, Copy)]
pub(crate) enum Role {
    /// JSON key or CSV header cell: strong detectors only (email, IP, IBAN...),
    /// never generic `Secret` heuristics, so ordinary names stay readable.
    Key,
    /// A value, with the hint from its field name (if any).
    Value(Option<FieldHint>),
}

/// Detector findings for `text`, adjusted for its role, plus literal
/// placeholder tokens (those apply to keys and values alike).
pub(crate) fn findings_for(scrubber: &mut Scrubber, text: &str, role: Role) -> Vec<Finding> {
    let mut findings = scrubber.detect(text);
    match role {
        Role::Key => findings.retain(|f| f.category != Category::Secret),
        Role::Value(hint) => {
            findings.extend(hint_findings(
                text,
                hint.filter(|h| scrubber.wants(h.category)),
            ));
        }
    }
    findings.extend(scrubber.literal_findings(text));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn category(name: &str) -> Option<Category> {
        field_hint(name).map(|hint| hint.category)
    }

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
            assert_eq!(category(name), Some(Category::Secret), "{name}");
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
            assert!(field_hint(name).is_none(), "{name}");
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
            assert_eq!(category(name), Some(Category::Phone), "{name}");
        }
        for name in ["hotel", "mobile_count", "telephony", "cells_per_row"] {
            assert_eq!(category(name), None, "{name}");
        }
        assert_eq!(hint_findings("4155552671", field_hint("phone")).len(), 1);
        assert!(hint_findings("usb", field_hint("phone")).is_empty());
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
            assert_eq!(category(name), Some(Category::PartitaIva), "{name}");
        }
    }

    #[test]
    fn secret_hint_skips_empty_and_env_references() {
        let s = field_hint("password");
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
        let p = field_hint("partita_iva");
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
            assert_eq!(category(field), Some(Category::NationalId), "{field}");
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

    #[test]
    fn each_field_name_selects_its_own_country_check() {
        for (field, value, expected) in [
            ("ssn", "536-90-4399", Category::NationalId),
            ("social_security", "536904399", Category::NationalId),
            ("sin", "130692544", Category::NationalId),
            ("nas", "130 692 544", Category::NationalId),
            ("social insurance", "130692544", Category::NationalId),
            ("nino", "AB123456C", Category::NationalId),
            ("nhs", "943 476 5919", Category::NationalId),
            ("gb_vat", "GB980780684", Category::TaxId),
            ("pps", "1234567T", Category::NationalId),
            ("ppsn", "1234567FA", Category::NationalId),
            ("nif", "123456789", Category::NationalId),
            ("contribuinte", "123456789", Category::NationalId),
            ("niss", "85073003328", Category::NationalId),
            (
                "rijksregisternummer",
                "85.07.30-033.28",
                Category::NationalId,
            ),
            ("svnr", "1237010180", Category::NationalId),
            (
                "sozialversicherungsnummer",
                "1237010180",
                Category::NationalId,
            ),
            ("ahv", "756.9217.0769.85", Category::NationalId),
            ("avs", "7569217076985", Category::NationalId),
            ("che", "CHE-116.281.710", Category::TaxId),
            ("pesel", "44051401359", Category::NationalId),
            ("personnummer", "811218-9876", Category::NationalId),
            ("pnr", "8112189876", Category::NationalId),
            ("cpr", "010170-1234", Category::NationalId),
            ("hetu", "131052-308T", Category::NationalId),
            ("fodselsnummer", "01010750160", Category::NationalId),
            ("fnr", "01010750160", Category::NationalId),
            ("cpf", "52998224725", Category::NationalId),
            ("cnpj", "11222333000181", Category::TaxId),
            ("aadhaar", "2341 2341 2346", Category::NationalId),
            ("uidai", "234123412346", Category::NationalId),
            ("tfn", "123 456 782", Category::NationalId),
            ("tax file number", "123456782", Category::NationalId),
            ("abn", "51824753556", Category::TaxId),
        ] {
            assert_eq!(
                hint_findings(value, field_hint(field)),
                vec![Finding::new(0..value.len(), expected)],
                "{field} = {value}"
            );
        }
    }

    #[test]
    fn a_field_name_never_tries_another_countrys_check() {
        // The same shape passes one check and fails another: `sin` is Luhn,
        // not BSN; `fnr` is Norwegian, not Dutch; `nif` is Portuguese, not a
        // free-for-all. A valid number for the wrong country is left alone.
        assert!(hint_findings("111222333", field_hint("sin")).is_empty());
        assert!(hint_findings("111222333", field_hint("fnr")).is_empty());
        assert!(hint_findings("111222333", field_hint("nif")).is_empty());
        assert!(hint_findings("536904399", field_hint("sin")).is_empty());
        assert!(hint_findings("130692545", field_hint("sin")).is_empty());
        assert!(hint_findings("11222333000182", field_hint("cnpj")).is_empty());
        assert!(hint_findings("52998224724", field_hint("cpf")).is_empty());
        assert!(hint_findings("51824753557", field_hint("abn")).is_empty());
        // A bare Spanish DNI is found by its own detector, not by the `nif` check.
        assert!(hint_findings("12345678Z", field_hint("nif")).is_empty());
    }
}
