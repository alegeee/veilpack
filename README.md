# VeilPack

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
- **Format-aware.** JSON keys, numbers and escapes stay intact; CSV columns
  keep their quoting, delimiter and BOM. Field names help: a `password` or
  `vat_number` column is scrubbed even when the value looks harmless.
- **RAM only.** The placeholder map is never written to disk, and is zeroed
  from memory when the session ends (also on Ctrl+C).

## What it detects

| Category | Examples |
|---|---|
| `EMAIL`, `IP` | `mario.rossi@example.com`, IPv4, IPv6 (loopback ignored) |
| `URL_CREDENTIALS` | the `user:password` part of `postgres://user:password@host` |
| `API_KEY` | AWS, GitHub, Stripe, Anthropic/OpenAI, Slack tokens, JWTs |
| `SECRET` | `.env`-style assignments, high-entropy tokens, values of `password`/`token`/… fields |
| `IBAN` | checksum-validated (mod-97), country-specific length |
| `CODICE_FISCALE` | Italian tax code, check letter and omocodia validated |
| `PARTITA_IVA` | Italian VAT number, check digit validated, only when labelled or `IT`-prefixed |

Checksums keep false positives down: a random 11-digit number is not a
`PARTITA_IVA`, and an IBAN with a wrong check digit is left alone.

## Install

Requires Rust 1.88+.

```console
$ git clone https://github.com/alegeee/veilpack && cd veilpack
$ cargo install --path crates/cli
```

## Usage

### One-shot scrub (stateless)

```console
$ veil scrub app.log -o app.clean.log        # file
$ veil scrub export.json                     # format from the extension
$ kubectl logs api | veil scrub              # stdin
$ veil scrub ./logs -o ./logs-clean          # folder: respects .gitignore, skips binaries
```

```console
$ echo '{"user":{"email":"anna@example.org","password":"Tr0ub4dor&3"},"vat":"01234567897","port":5432}' | veil scrub -f json
{"user":{"email":"[EMAIL_1]","password":"[SECRET_1]"},"vat":"[PARTITA_IVA_1]","port":5432}
```

Formats: `plain`, `json`, `ndjson`, `csv` (`.tsv` too), guessed from the file
extension or set with `-f`.

### Session: scrub, ask the AI, rehydrate

```console
$ veil session incident.log -o incident.clean.log
veil session: 12 value(s) hidden. The map exists only in this process's RAM.
veil> rehydrate
paste the text, then a line with only `.`:
```

Placeholders in the answer are replaced with the original values. `quit`
(or Ctrl+C) wipes the map from memory.

## Performance

Single-threaded, streaming: memory does not grow with the file size, only
with the number of **distinct** sensitive values (the map must keep each one).

| Input (108 MB synthetic log, 1.3M lines) | Time | Peak RSS |
|---|---|---|
| few distinct values | 1.5 s | 11 MB |
| ~200k distinct values (random IPs) | 1.7 s | 58 MB |

Apple Silicon laptop, release build. Reproduce with
`python3 scripts/gen_bench_log.py bench.log [--few-distinct]` and
`/usr/bin/time -l veil scrub bench.log -o /dev/null`.

## Limits (v0.1)

- Detection is pattern-based (regex, checksums, entropy): no NER, so names
  and street addresses in free text are not detected.
- Numbers under sensitive JSON fields are kept as numbers (not scrubbed).
- Only UTF-8 input, except CSV cells, which fall back to Windows-1252.

## Desktop app

**VeilPack Desktop** (macOS) adds drag & drop, a live preview, one-click
toggles for false positives and a rehydrate tab. It is a separate, paid app
built on this same core.

## License

`veil-core` and `veil-cli` are licensed under either of
[Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
