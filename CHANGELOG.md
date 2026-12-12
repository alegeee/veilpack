# Changelog

## 0.5.1

- Added `Scrubber::reserve_placeholders`. Under
  `PlaceholderPolicy::Passthrough`, a new value followed later in the input by
  a literal, unassigned `[EMAIL_1]` could get that same placeholder, and
  rehydrating replaced both. Callers holding the whole input can now reserve
  its tokens first. This happened across lines, JSON strings and CSV cells,
  and since 0.5.0 also within one plain-text line over 1 MiB. The default
  `Escape` policy, used by the CLI, was not affected.

## 0.5.0

- `EU_VAT` now also covers PL, DK, FI, SE, LU, IE (2013+ shape) and ES
  (DNI, NIE, CIF), each with its check-digit validator.
- `veil scrub --check --report json` prints one JSON document on stdout:
  paths, line numbers and labels, never a value.
- `veil scrub --check` does not count findings on a line containing
  `veil:ignore`. A normal scrub still hides them.
- Plain text scans lines longer than 1 MiB in windows, so memory stays
  bounded on huge one-line files. No cut falls inside a value; one value
  longer than 64 MiB is an error.

## 0.4.0

- Partially overlapping findings are merged into one placeholder covering
  all of them. Before, the longer one won and the rest of the shorter one
  stayed in clear (a rule starting inside a dictionary term).
- Added `CARD` (Luhn + network), `PHONE` (international, Italian mobile,
  labelled) and `EU_VAT` (DE, FR, NL, BE, AT, PT, check digits) detectors,
  in the new `PiiDetector` and in `EuGdprDetector`.
- Added `veil scrub --check`: no output, counts on stderr, exit code
  0 clean / 1 found / 2 error.
- **Breaking:** `resolve_overlaps` merges partial overlaps instead of
  dropping the shorter finding.
- **Breaking:** `CARD`, `PHONE` and `EU_VAT` are built-in labels: a config
  with a custom rule of that name is now rejected.

## 0.3.0

- Added opt-in placeholder passthrough. `Replacement` now has a
  `passthrough` flag; assigned tokens keep their text and still rehydrate to
  the value in the vault.
- Added atomic `Scrubber::set_config`, retaining the vault and numbering while
  updating custom rules and the allowlist.
- Added `veil_core::literal::pattern` for Unicode-aware literal regex terms.
- Added `veil_core::literal::patterns` for compact, ordered literal-term lists;
  custom rule regexes are compiled exactly as written.
- Streams keep vault entries created before a write or input error, so
  placeholders already present in partial output are never reused.
- The CLI keeps the default `Escape` policy.
