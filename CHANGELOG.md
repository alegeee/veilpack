# Changelog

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
- CARD and PHONE detectors were not added; no additional built-in labels were
  reserved in this release.
