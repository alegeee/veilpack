//! Plain text / logs: streamed line by line, bounded memory.
//!
//! Reading by logical unit (a line) instead of fixed-size byte chunks means
//! a secret can never be cut in half at a chunk boundary. A line longer than
//! `WINDOW` is scanned in windows instead (see `scrub_long_line`): each cut
//! falls outside every finding, so the guarantee still holds.

use std::io::{self, BufRead, Write};
use std::ops::Range;

use zeroize::Zeroizing;

use crate::detector::{Category, Finding};
use crate::detectors::pem::{KeyBlock, PemDetector};
use crate::error::{Result, VeilError};
use crate::pipeline::Scrubber;
use crate::vault::placeholder_tokens;

/// Size limits for one line. Production values in `LIMITS`; tests use small ones.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Lines up to this size (terminator included) are scrubbed whole.
    /// Longer lines are scanned in windows of this size.
    pub window: usize,
    /// Context kept on each side of a cut. A value (plus the label before
    /// it) longer than this may be found only in part near a cut.
    pub overlap: usize,
    /// Fail-closed cap: one value longer than this is an error, never cut.
    pub max_pending: usize,
}

const LIMITS: Limits = Limits {
    window: 1 << 20,
    overlap: 64 << 10,
    max_pending: 64 << 20,
};

/// Scrub `reader` into `writer`, line by line.
///
/// Line endings (`\n`, `\r\n`, or none on the last line) are preserved
/// byte for byte: each line is scrubbed *with* its terminator, and no
/// detector ever matches whitespace.
///
/// Input must be UTF-8; otherwise a `VeilError::Io` (InvalidData) is returned.
pub fn scrub_lines<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    reader: R,
    writer: W,
) -> Result<()> {
    scrub_lines_with(scrubber, reader, writer, LIMITS)
}

fn scrub_lines_with<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    mut reader: R,
    mut writer: W,
    limits: Limits,
) -> Result<()> {
    // One buffer for every line, sized once: no reallocation (and so no
    // stale copy left on the heap) unless one value outgrows a window.
    // `Zeroizing` wipes it on drop, also when we leave early via `?`.
    let mut buf = Zeroizing::new(Vec::with_capacity(limits.window + 2 * limits.overlap + 8));
    let mut written = 0; // output bytes so far: where the next unit's spans start
    // A private key spans many lines, and detectors see one at a time.
    let mut key_block = (scrubber.has_detector(PemDetector::NAME)
        && scrubber.wants(Category::Secret))
    .then(KeyBlock::default);
    loop {
        buf.clear();
        let stop = fill(&mut reader, &mut buf, limits.window + 1)?;
        if buf.is_empty() {
            break; // EOF
        }
        if stop == Stop::Full {
            // No key has a line this long: whatever block was open is over.
            key_block = key_block.map(|_| KeyBlock::default());
            scrub_long_line(
                scrubber,
                &mut reader,
                &mut writer,
                &mut buf,
                limits,
                &mut written,
            )?;
            continue;
        }
        let line = std::str::from_utf8(&buf).map_err(|_| invalid_utf8())?;
        scrubber.check_cancelled()?;
        let mut findings = scrubber.detect(line);
        if let Some(block) = &mut key_block {
            findings.extend(block.scan_line(line));
        }
        let out = scrubber.scrub_with_findings(line, &findings)?;
        let spans = scrubber.take_pending();
        scrubber.emit(spans, written);
        written += out.len();
        writer.write_all(out.as_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Newline,
    Eof,
    Full,
}

/// Append to `buf` up to and including the next `\n`, until EOF, or until
/// `buf` holds `cap` bytes.
fn fill<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>, cap: usize) -> io::Result<Stop> {
    while buf.len() < cap {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(Stop::Eof);
        }
        let take = &available[..available.len().min(cap - buf.len())];
        if let Some(i) = take.iter().position(|&b| b == b'\n') {
            buf.extend_from_slice(&take[..=i]);
            reader.consume(i + 1);
            return Ok(Stop::Newline);
        }
        let n = take.len();
        buf.extend_from_slice(take);
        reader.consume(n);
    }
    Ok(Stop::Full)
}

fn invalid_utf8() -> VeilError {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "stream did not contain valid UTF-8",
    )
    .into()
}

/// Scrub one line longer than `limits.window`, whose first bytes are in `buf`.
///
/// `buf` holds `ctx` (up to `overlap` bytes already written, kept so that
/// detectors see what precedes the window, e.g. a `tel:` label) followed by
/// `pending` (not written yet). Each round detects over `ctx + pending`,
/// writes `pending` up to a cut that falls outside every finding and every
/// placeholder-shaped token, at least `overlap` bytes before the window's
/// end, and keeps the rest. The findings of a segment come from the wider
/// window, so they are the ones a whole-line scan would give.
fn scrub_long_line<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    reader: &mut R,
    writer: &mut W,
    buf: &mut Vec<u8>,
    limits: Limits,
    written: &mut usize,
) -> Result<()> {
    let mut ctx_len = 0;
    let mut target = limits.window; // bytes of `pending` wanted this round
    let mut ended = false;
    loop {
        if !ended && buf.len() - ctx_len < target {
            ended = fill(reader, buf, ctx_len + target)? != Stop::Full;
        }
        let valid = match std::str::from_utf8(buf) {
            Ok(text) => text.len(),
            // A character split by the read: finish it next round.
            Err(e) if e.error_len().is_none() && !ended => e.valid_up_to(),
            Err(_) => return Err(invalid_utf8()),
        };
        let text = std::str::from_utf8(&buf[..valid]).map_err(|_| invalid_utf8())?;
        let pending = &text[ctx_len..];
        if pending.is_empty() {
            return Ok(()); // the line ended right at the last cut
        }
        let findings = window_findings(scrubber, text, ctx_len);
        let cut = if ended {
            pending.len()
        } else {
            safe_cut(pending, &findings, limits.overlap)
        };
        if cut == 0 {
            // One value runs past the window: read more, never cut it.
            if pending.len() + limits.window > limits.max_pending {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "line too long: one value spans more than 64 MiB",
                )
                .into());
            }
            target = pending.len() + limits.window;
            continue;
        }
        let segment: Vec<Finding> = findings.into_iter().filter(|f| f.span.end <= cut).collect();
        scrubber.check_cancelled()?;
        let out = scrubber.scrub_with_findings(&pending[..cut], &segment)?;
        let spans = scrubber.take_pending();
        scrubber.emit(spans, *written);
        *written += out.len();
        writer.write_all(out.as_bytes())?;
        if ended && cut == pending.len() {
            return Ok(());
        }
        // Keep the last `overlap` written bytes as context, from a char boundary.
        let done = ctx_len + cut;
        let mut keep_from = done.saturating_sub(limits.overlap);
        while !text.is_char_boundary(keep_from) {
            keep_from += 1;
        }
        buf.copy_within(keep_from.., 0);
        buf.truncate(buf.len() - keep_from);
        ctx_len = done - keep_from;
        target = limits.window;
    }
}

/// Detector findings over `ctx + pending`, re-based onto `pending`. Findings
/// wholly inside `ctx` were written already; one that starts there and runs
/// into `pending` is clipped to its part in `pending` (best effort: the
/// windows align a regex differently only in rare cases).
fn window_findings(scrubber: &Scrubber, text: &str, ctx_len: usize) -> Vec<Finding> {
    scrubber
        .detect(text)
        .into_iter()
        .filter(|f| f.span.end > ctx_len)
        .map(|f| {
            Finding::new(
                f.span.start.max(ctx_len) - ctx_len..f.span.end - ctx_len,
                f.category,
            )
        })
        .collect()
}

/// The largest cut at most `pending.len() - overlap` (on a char boundary)
/// that falls strictly inside no finding and no placeholder-shaped token.
/// `0` when there is none. A finding truncated at the window's end either
/// starts after the limit or contains it, so it is never cut either.
fn safe_cut(pending: &str, findings: &[Finding], overlap: usize) -> usize {
    let mut cut = pending.len().saturating_sub(overlap);
    while !pending.is_char_boundary(cut) {
        cut -= 1;
    }
    let atoms: Vec<Range<usize>> = findings
        .iter()
        .map(|f| f.span.clone())
        .chain(placeholder_tokens(pending))
        .collect();
    // Each step moves the cut strictly left, so this ends.
    while let Some(start) = atoms
        .iter()
        .filter(|a| a.start < cut && cut < a.end)
        .map(|a| a.start)
        .min()
    {
        cut = start;
    }
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VeilError;
    use crate::vault::Replacement;
    use std::io::Cursor;

    fn run(input: &[u8]) -> Result<(String, Scrubber)> {
        let mut scrubber = Scrubber::with_default_detectors()?;
        let mut out = Vec::new();
        scrub_lines(&mut scrubber, Cursor::new(input), &mut out)?;
        Ok((String::from_utf8(out).expect("output is UTF-8"), scrubber))
    }

    #[test]
    fn scrubs_each_line_with_consistent_placeholders() {
        let (out, _) = run(b"login a@x.io\nlogout a@x.io from 10.0.0.9\n").unwrap();
        assert_eq!(out, "login [EMAIL_1]\nlogout [EMAIL_1] from [IP_1]\n");
    }

    #[test]
    fn preserves_crlf_and_missing_final_newline() {
        let (out, _) = run(b"a@x.io\r\nplain\r\nlast b@y.io").unwrap();
        assert_eq!(out, "[EMAIL_1]\r\nplain\r\nlast [EMAIL_2]");
    }

    #[test]
    fn empty_input_gives_empty_output() {
        assert_eq!(run(b"").unwrap().0, "");
    }

    #[test]
    fn round_trip_is_byte_identical() {
        let input =
            "2026-11-28 user=mario@corp.it città=Città\r\nIBAN IT60X0542811101000000123456\n";
        let (out, scrubber) = run(input.as_bytes()).unwrap();
        assert!(!out.contains("mario@corp.it"));
        assert_eq!(scrubber.vault().rehydrate(&out).unwrap(), input);
    }

    // ----- long lines (windowed scan) -----

    const SMALL: Limits = Limits {
        window: 256,
        overlap: 96,
        max_pending: 1 << 20,
    };
    const WHOLE: Limits = Limits {
        window: 1 << 20,
        overlap: 64 << 10,
        max_pending: 64 << 20,
    };

    fn run_with(input: &str, limits: Limits) -> Result<(String, Vec<Replacement>, Scrubber)> {
        let mut scrubber = Scrubber::with_default_detectors()?;
        let (out, spans) = run_on(&mut scrubber, input, limits)?;
        Ok((out, spans, scrubber))
    }

    /// Scrub with an existing scrubber (fresh vault): compiling the
    /// detectors once keeps the randomized tests fast.
    fn run_on(
        scrubber: &mut Scrubber,
        input: &str,
        limits: Limits,
    ) -> Result<(String, Vec<Replacement>)> {
        scrubber.clear_vault();
        let mut out = Vec::new();
        let spans = scrubber.recording_spans(|s| {
            scrub_lines_with(s, Cursor::new(input.as_bytes()), &mut out, limits)
        })?;
        Ok((String::from_utf8(out).expect("output is UTF-8"), spans))
    }

    /// Tiny LCG: deterministic, no dependency.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }

    const ITEMS: &[&str] = &[
        "mario.rossi@example.com",
        "10.0.3.7",
        "IT60 X054 2811 1010 0000 0123 456",
        "4111 1111 1111 1111",
        "tel: 06 1234567",
        "DE136695976",
        "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "lorem",
        "ipsum",
        "città",
        "😀",
        ",",
        "\"",
        ":",
        "{\"user\":\"anna@corp.it\"}",
    ];

    fn random_line(rng: &mut Lcg) -> String {
        let len = 300 + rng.next(2700);
        let mut line = String::new();
        while line.len() < len {
            line.push_str(ITEMS[rng.next(ITEMS.len())]);
            line.push_str(if rng.next(3) == 0 { ", " } else { " " });
        }
        line
    }

    #[test]
    fn windowed_long_lines_match_the_whole_line_scrub() {
        windowed_matches_whole(7, 200);
    }

    /// The same check on many more lines: `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "slow in debug builds"]
    fn windowed_long_lines_match_the_whole_line_scrub_fuzz() {
        windowed_matches_whole(1234, 5000);
    }

    fn windowed_matches_whole(seed: u64, lines: usize) {
        let mut rng = Lcg(seed);
        let mut reference = Scrubber::with_default_detectors().unwrap();
        let mut scrubber = Scrubber::with_default_detectors().unwrap();
        for i in 0..lines {
            let mut input = random_line(&mut rng);
            input.push_str(if i % 2 == 0 {
                "\n"
            } else {
                "\r\nshort a@x.io\n"
            });
            let (whole, whole_spans) = run_on(&mut reference, &input, WHOLE).unwrap();
            let (out, spans) = run_on(&mut scrubber, &input, SMALL).unwrap();
            assert_eq!(out, whole, "line {i}");
            assert_eq!(spans, whole_spans, "line {i}");
            assert_eq!(scrubber.vault().rehydrate(&out).unwrap(), input, "line {i}");
        }
    }

    fn random_token(rng: &mut Lcg, len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..len)
            .map(|_| char::from(ALPHABET[rng.next(ALPHABET.len())]))
            .collect()
    }

    #[test]
    fn literal_placeholders_in_a_long_line_round_trip() {
        // A token assigned in an earlier segment is escaped, like across
        // lines, so numbering may differ from a whole-line scan; the round
        // trip must stay exact and no value may be left in clear.
        let mut rng = Lcg(11);
        let mut scrubber = Scrubber::with_default_detectors().unwrap();
        for i in 0..100 {
            let mut input = random_line(&mut rng);
            for token in ["[EMAIL_1]", "[EMAIL_2]", "[EMAIL_99]", "[IP_1]"] {
                let at = rng.next(input.len());
                let at = (0..=at)
                    .rev()
                    .find(|&j| input.is_char_boundary(j))
                    .unwrap_or(0);
                input.insert_str(at, &format!(" {token} "));
            }
            input.push('\n');
            let (out, _) = run_on(&mut scrubber, &input, SMALL).unwrap();
            for secret in [
                "mario.rossi@example.com",
                "anna@corp.it",
                "10.0.3.7",
                "DE136695976",
            ] {
                assert!(!out.contains(secret), "line {i}: {secret}");
            }
            assert_eq!(scrubber.vault().rehydrate(&out).unwrap(), input, "line {i}");
        }
    }

    #[test]
    fn a_value_longer_than_the_overlap_is_never_cut() {
        // 200 bytes (> overlap 96), straddling the first window's end.
        let token = random_token(&mut Lcg(3), 200);
        for pad in [0, 40, 100, 150, 200, 230, 250, 300] {
            let input = format!("{}password={token} end\n", "x ".repeat(pad / 2 + 10));
            let (whole, _, _) = run_with(&input, WHOLE).unwrap();
            assert!(
                whole.contains("[SECRET_1]"),
                "{pad}: the test value must be a finding"
            );
            let (out, _, scrubber) = run_with(&input, SMALL).unwrap();
            assert_eq!(out, whole, "{pad}");
            assert_eq!(scrubber.vault().rehydrate(&out).unwrap(), input);
        }
    }

    #[test]
    fn one_value_over_max_pending_fails_closed_without_echoing_it() {
        let config = crate::config::Config::from_toml(
            "[[custom_rules]]\nname = \"BLOB\"\npattern = 'X[a-z]+'\n",
        )
        .unwrap();
        let mut scrubber = Scrubber::from_config(&config).unwrap();
        let value = format!("X{}", "q".repeat(5100));
        let input = format!("start {value} end\n");
        let limits = Limits {
            max_pending: 2048,
            ..SMALL
        };
        let mut out = Vec::new();
        let err = scrub_lines_with(&mut scrubber, Cursor::new(input), &mut out, limits)
            .expect_err("must fail");
        assert!(matches!(&err, VeilError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
        assert!(!err.to_string().contains("qqqq"), "{err}");
        assert!(
            !String::from_utf8_lossy(&out).contains("qqqq"),
            "no part written"
        );
    }

    #[test]
    fn multibyte_chars_across_read_and_cut_boundaries() {
        for shift in 0..8 {
            let input = format!(
                "{}{}a@x.io 😀 end\n",
                "y".repeat(shift),
                "😀 città ".repeat(60)
            );
            let (whole, whole_spans, _) = run_with(&input, WHOLE).unwrap();
            let (out, spans, scrubber) = run_with(&input, SMALL).unwrap();
            assert_eq!(out, whole, "{shift}");
            assert_eq!(spans, whole_spans, "{shift}");
            assert_eq!(scrubber.vault().rehydrate(&out).unwrap(), input);
        }
    }

    #[test]
    fn invalid_utf8_in_a_long_line_is_an_error() {
        let mut input = "word ".repeat(200).into_bytes();
        input.extend_from_slice(b"\xff tail\n");
        let mut scrubber = Scrubber::with_default_detectors().unwrap();
        let err = scrub_lines_with(&mut scrubber, Cursor::new(input), Vec::new(), SMALL)
            .expect_err("must fail");
        assert!(matches!(err, VeilError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
    }

    #[test]
    fn cancellation_is_checked_between_segments() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut scrubber = Scrubber::with_default_detectors().unwrap();
        scrubber.set_cancel_flag(flag);
        let input = "word ".repeat(400);
        let err = scrub_lines_with(&mut scrubber, Cursor::new(input), Vec::new(), SMALL)
            .expect_err("must be cancelled");
        assert!(matches!(err, VeilError::Cancelled));
    }

    #[test]
    fn invalid_utf8_is_an_error_not_a_silent_corruption() {
        let err = run(b"ok line\n\xff\xfe broken\n").err().expect("must fail");
        assert!(matches!(err, VeilError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
    }
}
