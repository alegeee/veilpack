# Changelog

## 0.8.0

- `veil guard claude` starts Claude Code so that the model sees placeholders
  instead of secrets and personal data, in files, command output and edits.
  Messages that contain a sensitive value are stopped. No settings file
  changes. `veil guard --check claude` tests the protection.
  Needs Claude Code 2.1.295 or later, on macOS or Linux.
- `veil mcp`: an MCP server on stdin/stdout with `read_file`, `edit_file` and
  `status`, for other agents. The map stays in its memory.
- `scripts/gen_bench_log.py` writes to stdout instead of a file argument.

## 0.7.0

Breaking:

- `TAX_ID` is now a built-in label: a `custom_rules` entry with this name is
  rejected.
- Rust API: `Config` has a new public field, `categories`. Code that builds a
  `Config` field by field needs `..Config::default()`.

Added:

- Choose what to hide: `--only` and `--skip`, or `only` and
  `skip` under `[categories]` in the config. The group `secrets` stands for
  `API_KEY`, `SECRET` and `URL_CREDENTIALS`.
- `NATIONAL_ID`: United States, Canada, United Kingdom, Ireland, Portugal,
  Belgium, Austria, Switzerland, Poland, Sweden, Denmark, Finland, Norway,
  Brazil, India and Australia.
- `TAX_ID`: business numbers of the United Kingdom, Switzerland, Brazil and
  Australia.
- `EU_VAT` covers every EU country (Italy stays `PARTITA_IVA`).
- `IBAN` covers every country in the IBAN registry, not only Europe.
- `PHONE`: numbers of any country with `+` or `00`, North American and French
  numbers without it, and phone labels in nine languages.
- `SECRET`: password labels in twelve languages (`Passwort:`, `mot de passe:`,
  `contraseña:`, …).

Everything 0.6.0 hid is still hidden. `--check` can report more than before.
Scrubbing takes about 20-35% longer, and each run starts about 15 ms later.

## 0.6.0

Breaking:

- `NATIONAL_ID` and `USERNAME` are now built-in labels: a `custom_rules`
  entry with one of these names is rejected.
- A JSON number in a sensitive field becomes a string in the scrubbed output
  (`"password": 12345678` → `"password": "[SECRET_1]"`). Rehydrating gives the
  number back. Before, it was left in clear.

Added:

- `SECRET` from context: short and quoted passwords (`password: hunter2`),
  `Authorization` and `Cookie` headers, `curl -u`, `mysql -p`, `sshpass -p`
  and flags like `--password`.
- Private key blocks are hidden in full, line by line. Before, the short last
  line could stay in clear.
- More `API_KEY` formats: GitLab, npm, PyPI, Hugging Face, SendGrid, Google,
  DigitalOcean, Slack webhooks, OpenAI service account and admin keys.
- `NATIONAL_ID`: DNI, NIE (Spain), NIR (France), BSN (Netherlands), Steuer-ID
  (Germany), check digits validated. BSN and Steuer-ID need a label.
- `USERNAME`: the account name in macOS, Linux and Windows home paths.

Everything 0.5.1 hid is still hidden. `--check` can report more than before.
Scrubbing takes about 10-25% longer.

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
