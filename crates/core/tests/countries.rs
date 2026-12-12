//! One number per country, through every format and both placeholder policies:
//! nothing stays in clear and rehydrating gives the input back.

use veil_core::{Format, PlaceholderPolicy, Scrubber, scrub_stream};

/// (field name, value). In plain text the field name is the label.
const NUMBERS: &[(&str, &str)] = &[
    ("ssn", "536904399"),
    ("SIN", "130 692 544"),
    ("nino", "AB 12 34 56 C"),
    ("nhs_number", "943 476 5919"),
    ("vat", "GB 980 7806 84"),
    ("pps", "1234567FA"),
    ("nif", "123456789"),
    ("niss", "85.07.30-033.28"),
    ("svnr", "1237010180"),
    ("ahv", "756.9217.0769.85"),
    ("uid", "CHE-116.281.710"),
    ("pesel", "44051401359"),
    ("personnummer", "811218-9876"),
    ("CPR", "010170-1234"),
    ("hetu", "131052-308T"),
    ("fnr", "01010750160"),
    ("cpf", "529.982.247-25"),
    ("cnpj", "12.ABC.345/01DE-35"),
    ("aadhaar", "2341 2341 2346"),
    ("tfn", "123 456 782"),
    ("ABN", "51 824 753 556"),
    ("vat_id", "EL094259216"),
    ("vat_id", "LT100001919017"),
    ("vat_id", "CY10259033P"),
    ("iban", "BR1800360305000010009795493C1"),
    ("phone", "(415) 555-2671"),
    ("telefon", "030 901820"),
];

#[test]
fn every_country_round_trips_in_every_format() {
    let join = |row: &dyn Fn(&(&str, &str)) -> String, separator: &str| {
        NUMBERS.iter().map(row).collect::<Vec<_>>().join(separator)
    };
    // A literal placeholder in the input must survive as well.
    let note = "[NATIONAL_ID_1] [TAX_ID_1]";
    let inputs = [
        (
            Format::Plain,
            join(&|(n, v)| format!("2026-12-12 {note} {n}: {v} ok\n"), ""),
        ),
        (
            Format::Json,
            format!(
                "[{}]",
                join(&|(n, v)| format!(r#"{{"note":"{note}","{n}":"{v}"}}"#), ",")
            ),
        ),
        (
            Format::Csv,
            format!(
                "note,{}\n{note},{}\n",
                join(&|(n, _)| n.to_string(), ","),
                join(&|(_, v)| v.to_string(), ",")
            ),
        ),
    ];
    for policy in [PlaceholderPolicy::Escape, PlaceholderPolicy::Passthrough] {
        for (format, input) in &inputs {
            let mut scrubber = Scrubber::with_default_detectors().unwrap();
            scrubber.set_placeholder_policy(policy);
            scrubber.reserve_placeholders(input);
            let mut output = Vec::new();
            scrub_stream(&mut scrubber, *format, input.as_bytes(), &mut output).unwrap();
            let output = String::from_utf8(output).unwrap();
            for (name, value) in NUMBERS {
                assert!(!output.contains(value), "{format:?} {name}: {output}");
            }
            assert_eq!(&scrubber.vault().rehydrate(&output).unwrap(), input);
        }
    }
}
