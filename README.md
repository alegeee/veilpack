# <img src="docs/logo.svg" width="52" align="middle" alt=""> VeilPack

**Offline, reversible sanitizer for logs, JSON and CSV.** Hide secrets and
personal data before you paste them into an LLM, then put the original values
back into the answer.

```console
$ veil scrub app.log
2026-11-28 ERROR login failed for [EMAIL_1] from [IP_1]
DATABASE_URL=postgres://[URL_CREDENTIALS_1]@db.internal:5432/prod
iban=[IBAN_1]
```

- **Offline.** No network code at all. Nothing leaves your machine.
- **Reversible.** The same value always gets the same placeholder, so the AI
  can reason about it, and `veil session` restores the originals in its answer.
- **Format-aware.** JSON keys and escapes stay intact, numbers too unless the
  field is sensitive (`"password": 12345678`); CSV columns keep
  their quoting, delimiter and BOM. Field names help: a `password` or
  `vat_number` column is scrubbed even when the value looks harmless.
- **International.** Identity, tax and phone numbers of many countries, with
  their check digits, and password labels in a dozen languages. See
  [Countries](#countries).
- **RAM only.** The placeholder map is never written to disk, and is zeroed
  from memory when the session ends (also on Ctrl+C).

## What it detects

| Category | Examples |
|---|---|
| `EMAIL`, `IP` | `anna@example.com`, IPv4, IPv6 (loopback ignored) |
| `URL_CREDENTIALS` | the `user:password` part of `postgres://user:password@host` |
| `API_KEY` | AWS, GitHub, GitLab, Stripe, Anthropic/OpenAI, Google, Slack (tokens and webhooks), npm, PyPI, Hugging Face, SendGrid, DigitalOcean, JWTs |
| `SECRET` | `.env`-style assignments, `password: …` in [many languages](#countries), `Authorization` and `Cookie` headers, `curl -u`, `mysql -p`, whole private keys, high-entropy tokens, values of `password`/`token`/… fields |
| `IBAN` | `DE89 3704 0044 0532 0130 00`: checksum-validated (mod-97), country-specific length |
| `CARD` | `4111 1111 1111 1111`: Luhn-validated, known network prefix and length |
| `PHONE` | `+44 20 7946 0958`, `(415) 555-2671`; other shapes after a label (`tel: 030 901820`) or in a phone field |
| `NATIONAL_ID` | identity numbers of people: `SSN: 536-90-4399` |
| `EU_VAT` | VAT numbers of EU countries: `DE136695976` |
| `TAX_ID` | business numbers outside the EU: `GB 980 7806 84` |
| `CODICE_FISCALE`, `PARTITA_IVA` | the Italian tax code and VAT number |
| `USERNAME` | the account in `/Users/anna`, `/home/anna`, `C:\Users\anna`; not generic ones (`runner`, `ubuntu`, `Public`, …) |

Checksums keep false positives down: a random number after `VAT:` is not
hidden, and an IBAN with a wrong check digit is left alone.

When two findings overlap, they become one placeholder covering both, so no
part of either is left in clear.

### Countries

Numbers marked * are found only after a label (`PESEL: …`) or in a field of
that name, because too many ordinary numbers would pass their check. The others
are found anywhere. Every number must pass its country's check, where one exists.

| Country | People | Businesses |
|---|---|---|
| Australia | TFN* | ABN* |
| Austria | SVNR* | VAT |
| Belgium | national number (`85.07.30-033.28`; plain digits*) | VAT |
| Brazil | CPF (`529.982.247-25`; plain digits*) | CNPJ, letters included (plain*) |
| Canada | SIN* | |
| Denmark | CPR* | VAT |
| Finland | HETU | VAT |
| France | NIR | VAT |
| Germany | Steuer-ID* | VAT |
| India | Aadhaar* | |
| Ireland | PPS* | VAT |
| Italy | codice fiscale | partita IVA (with `IT` or a label) |
| Netherlands | BSN* | VAT |
| Norway | fødselsnummer* | |
| Poland | PESEL* | VAT |
| Portugal | NIF* | VAT |
| Spain | DNI, NIE | VAT |
| Sweden | personnummer* | VAT |
| Switzerland | AHV/AVS | UID (`CHE-116.281.710`) |
| United Kingdom | National Insurance number, NHS number* | VAT (with `GB` or `XI`) |
| United States | SSN (`536-90-4399`; plain digits*) | |
| Other EU countries | | VAT |

- **VAT** numbers need their country prefix (`DE136695976`), except Italian
  ones after a label.
- **Phones:** numbers with `+` or `00` are found for every country. Without it,
  a label in English, French, German, Spanish, Portuguese, Dutch, Polish,
  Finnish or Italian, or a phone field, is needed. Three shapes stand on their
  own: North American (`415-555-2671`), French (`06 12 34 56 78`) and Italian
  mobiles (`347 123 4567`).
- **Passwords** are recognised after the word for "password" in English, Danish,
  Dutch, Finnish, French, German, Italian, Norwegian, Polish, Portuguese,
  Spanish and Swedish.
- **IBANs** of every country in the IBAN registry.

## Install

### Prebuilt binaries

Download the archive for your platform from the
[latest release](https://github.com/alegeee/veilpack/releases/latest):

| Platform | Archive |
|---|---|
| Linux x86_64 (static, any distro) | `veil-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 (static, any distro) | `veil-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `veil-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `veil-<version>-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `veil-<version>-x86_64-pc-windows-msvc.zip` |

The Linux builds are statically linked against musl: no glibc version
requirement, so they also run on older distros and in Alpine containers.

```console
$ V=v0.8.0 T=x86_64-unknown-linux-musl
$ curl -LO https://github.com/alegeee/veilpack/releases/download/$V/veil-$V-$T.tar.gz
$ curl -LO https://github.com/alegeee/veilpack/releases/download/$V/SHA256SUMS.txt
$ sha256sum --check --ignore-missing SHA256SUMS.txt
$ tar xzf veil-$V-$T.tar.gz && sudo mv veil-$V-$T/veil /usr/local/bin/
```

On macOS use `shasum -a 256 --check --ignore-missing SHA256SUMS.txt`. The
binaries are not notarized: if the archive was downloaded with a browser, run
`xattr -d com.apple.quarantine veil` once before the first launch.

### From source

Requires Rust 1.88+.

```console
$ cargo install --git https://github.com/alegeee/veilpack --tag v0.8.0 veil-cli
```

or from a clone: `cargo install --path crates/cli`.

## Usage

### One-shot scrub (stateless)

```console
$ veil scrub app.log -o app.clean.log        # file
$ veil scrub export.json                     # format from the extension
$ kubectl logs api | veil scrub              # stdin
$ veil scrub ./logs -o ./logs-clean          # folder: respects .gitignore, skips binaries
```

```console
$ echo '{"user":{"email":"anna@example.org","password":"Tr0ub4dor&3"},"phone":"(415) 555-2671","port":5432}' | veil scrub -f json
{"user":{"email":"[EMAIL_1]","password":"[SECRET_1]"},"phone":"[PHONE_1]","port":5432}
```

Formats: `plain`, `json`, `ndjson`, `csv` (`.tsv` too), guessed from the file
extension or set with `-f`.

### Choosing categories

```console
$ veil scrub app.log --skip IP
$ veil scrub --check --only secrets ./src
```

`--only` and `--skip` take placeholder labels, custom rules included, and the
group `secrets` (`API_KEY`, `SECRET`, `URL_CREDENTIALS`). Everything else stays
in clear, so `veil` says on stderr what it is not looking for. On source code,
`--only secrets` keeps test e-mails and IPs out of the report.

### Check only (CI, pre-commit)

```console
$ veil scrub --check ./logs
app.log: 3 items (2 IP, 1 EMAIL)
$ echo $?
1
```

`--check` writes nothing and never prints a value: one line per input with
findings, on stderr. Add the exact, case-sensitive text `veil:ignore` to a
line to exclude that line from the check. It applies only to `--check`;
`veil scrub` and `veil session` still hide the whole line. Line numbers refer
to the scrubbed output; they match input lines unless a custom rule hides a
value containing a line break.

Use `--report json` for one compact JSON document on stdout (warnings and
errors remain on stderr):

```console
$ veil scrub --check --report json ./logs
{"version":1,"checked":3,"inputs":[{"path":"logs/app.log","findings":[{"line":2,"label":"EMAIL"}],"ignored":1}],"failures":[],"totals":{"EMAIL":1}}
```

Exit code `0` = nothing found, `1` = something found, `2` = error. New
versions detect more, so a check that passed can start to fail after an
upgrade. As a pre-commit hook, on the staged files:

```sh
git diff --cached --name-only --diff-filter=ACM -z | xargs -0 -n1 veil scrub --check
```

### Session: scrub, ask the AI, rehydrate

```console
$ veil session incident.log -o incident.clean.log
veil session: 12 value(s) hidden. The map exists only in this process's RAM.
veil> rehydrate
paste the text, then a line with only `.`:
```

Placeholders in the answer are replaced with the original values. `quit`
(or Ctrl+C) wipes the map from memory.

If the input already contains text shaped like a placeholder (say, a log
that mentions `[EMAIL_1]`), that number is never given to a real value, or
the literal text gets its own placeholder: rehydration always gives back the
exact input.

Core callers that re-scrub an AI answer using the same vault can opt into
`PlaceholderPolicy::Passthrough`. Already-assigned tokens stay unchanged,
remain available to `rehydrate`, and are reported in replacement spans with
`passthrough: true`. Findings that overlap those tokens are discarded. The
default is `Escape`, which keeps the behavior described above and used by the
CLI.

### Guard: protect Claude Code automatically

```console
$ veil guard claude
```

Claude Code starts as usual, but the model sees placeholders where your files
have secrets and personal data:

- **Files and commands.** What its tools read or print is scrubbed first, failed
  commands and subagents included.
- **Edits.** The real values are put back on disk. Writing a value to a file
  that didn't have it asks you first.
- **Your messages.** One that contains a sensitive value is stopped: a message
  can't be changed, only blocked.
- **Replies.** You see the real values on screen. The model and the saved
  conversation keep the placeholders.

The map lives in the RAM of a local process (`veil mcp`) and is wiped when the
session ends, so a resumed conversation can't restore its old placeholders. No
settings file is changed. `--config`, `--only` and `--skip` go before `claude`,
its own options after. User names in paths stay in clear, or the paths would
not work.

Test it before you rely on it. The message has a made-up address and is
stopped before it is sent:

```console
$ veil guard --check claude
veil guard: OK, the hooks stopped a message with a made-up address
```

It needs Claude Code 2.1.295 or later, on macOS or Linux. In the VS Code
extension, set `claudeCode.claudeProcessWrapper` to the path of an executable
script with these two lines:

```sh
#!/bin/sh
exec /path/to/veil guard "$@"
```

**It prevents accidents, it is not a sandbox.** It does not stop an agent that
encodes a file before printing it. These are not checked: images, PDFs,
`CLAUDE.md` files, and the errors of other MCP servers. If `veil` crashes while
a tool runs, that one result reaches the model unscrubbed.

### MCP server for other agents

`veil mcp` works with any MCP client that starts local servers. It offers
`read_file`, `edit_file` and `status`, only for the folder it starts in. Only
what goes through these tools is protected: turn off the agent's own file
tools, or it can still read the files directly.

### Summary line

```console
$ veil scrub app.log -o app.clean.log --summary
veil: masked 12 items (5 EMAIL, 4 IP, 3 API_KEY)
```

The line goes to stderr, so stdout stays clean for pipes.

## Configuration

An optional TOML file adds an allowlist and your own detection rules:

```toml
[allowlist]
values   = ["127.0.0.1"]      # exact values
prefixes = ["10.0."]          # values starting with this
domains  = ["example.com"]    # example.com, api.example.com, bob@example.com

[[custom_rules]]
name    = "TICKET"            # placeholder label: [TICKET_1]
pattern = 'JIRA-\d+'          # Rust regex syntax (linear time)

[categories]
only = ["secrets", "TICKET"]  # or: skip = ["IP"]; `--only`/`--skip` replace it
```

```console
$ veil scrub app.log --config .veil.toml
veil: using config .veil.toml (3 allowlist entries, 1 custom rules)
```

`veil` loads a config only from `--config <PATH>` or from
`~/.config/veil/config.toml` (skip it with `--no-config`), and always says so
on stderr. A `.veil.toml` in the current folder is **never** picked up on its
own: a cloned repository can't quietly allowlist your secrets. Unknown keys,
empty allowlist entries and invalid patterns are errors, not warnings.

`Scrubber::set_config(&Config)` replaces the custom detectors and allowlist
only after they validate. The vault stays intact: existing placeholders remain
rehydratable and keep their original numbering even if rules or categories
change. Newly allowlisted values are left in clear on future scrubs, while
their earlier placeholders can still be rehydrated. Custom label counters
continue when a label is reused. An invalid update leaves the scrubber and its
vault unchanged.

### Literal regex terms

`veil_core::literal::pattern(term, options)` compiles an escaped regex group
for user supplied literal terms. It normalizes terms to NFC and also matches
their NFD spelling, treats each whitespace run as `\s+`, and equates straight
and curly apostrophes. Regex metacharacters remain literal. NFKC compatibility
forms (including fullwidth letters and ligatures), reordering several
combining marks, zero-width characters and hyphen variants are not normalized.
For a list, `veil_core::literal::patterns(&[(term, options), ...])` returns an
ordered alternation compacted without changing leftmost-first precedence. Use
that result in a `CustomRule`; custom rule regexes themselves are compiled
exactly as written.

## Performance

Single-threaded, streaming line by line (plain text, NDJSON) or record by
record (CSV): memory does not grow with the file size, only with the number
of **distinct** sensitive values (the map must keep each one) and with the
longest line. A `.json` document is validated as a whole, so it is read
into memory in full.

| Input (108 MB synthetic log, 1.3M lines) | Time | Peak RSS |
|---|---|---|
| few distinct values | 2.7 s | 19 MB |
| ~265k distinct values (random IPs + emails) | 2.8 s | 66 MB |

Apple Silicon laptop, release build. Reproduce with
`python3 scripts/gen_bench_log.py [--few-distinct] > bench.log` and
`/usr/bin/time -l veil scrub bench.log -o /dev/null`.

## Limits

- Detection is pattern-based (regex, checksums, entropy): no NER, so names
  and street addresses in free text are not detected.
- A JSON number is hidden only in a password, one-time code, card code or
  identity number field, and becomes a string in the output
  (`"password": "[SECRET_1]"`). `veil session` restores the number.
  Other numbers stay as they are.
- A short password (under 8 characters) that is also a common word of code or
  logs (`password: string`, `password: expired`) is left in clear.
- Identity numbers of other countries than those [listed](#countries) are not
  detected. Danish CPR and US social security numbers have no check digit: any
  valid-looking one is hidden.
- A folder scan skips hidden files and folders, `.env` included. Name them to
  scrub or check them.
- Only UTF-8 input, except CSV cells, which fall back to Windows-1252.
- Plain text scans lines longer than 1 MiB in windows, so memory stays
  bounded (a 160 MB one-line file full of sensitive values
  peaks at about 56 MB). A cut never falls
  inside a value; one value longer than 64 MiB is an error, not cut.
- JSON and NDJSON still read each document whole. For a huge one-line JSON
  dump, use `-f plain` (the JSON-aware rules for sensitive field names then
  don't apply) or split it first, e.g. `jq -c '.[]' dump.json > dump.ndjson`.

## VeilPack Desktop (Coming Soon)

`veil-core` and the `veil` CLI are 100% open source (MIT / Apache-2.0) with no gated detectors or artificial limits.

If you prefer a native GUI workflow, **VeilPack Desktop** wraps the same Rust engine in a lightweight offline app:

- **Drag-and-drop & live preview:** Drop logs, JSON/NDJSON, or CSV files directly into the window; large files stream automatically with a sample preview and progress bar.
- **Interactive false-positive toggles:** Untick any detected value (e.g. `version=10.2.0.1`) to leave it in clear across all occurrences before copying or saving.
- **Split Scrub / Rehydrate tabs:** Keep the placeholder map strictly in RAM (`Zeroizing` buffers) and wipe it in one click.

- **Pricing:** €19 one-time early bird — no subscription, no license server, no telemetry, 100% offline.
- **Status:** Core app complete; finalizing Apple Developer ID signing and notarization for macOS first (Linux and Windows builds prioritized by waitlist demand).
- **[Join the launch waitlist →](https://tally.so/r/WJzZON)** (one email at launch, nothing else)

## License

`veil-core` and `veil-cli` are licensed under either of
[Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
