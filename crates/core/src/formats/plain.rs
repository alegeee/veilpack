//! Plain text / logs: streamed line by line, constant memory.
//!
//! Reading by logical unit (a line) instead of fixed-size byte chunks means
//! a secret can never be cut in half at a chunk boundary.

use std::io::{BufRead, Write};

use zeroize::Zeroizing;

use crate::error::Result;
use crate::pipeline::Scrubber;

/// Initial capacity of the line buffer. Lines up to this size never trigger
/// a reallocation, so no stale copy of their bytes is left on the heap.
const LINE_CAPACITY: usize = 64 * 1024;

/// Scrub `reader` into `writer`, line by line.
///
/// Line endings (`\n`, `\r\n`, or none on the last line) are preserved
/// byte for byte: each line is scrubbed *with* its terminator, and no
/// detector ever matches whitespace.
///
/// Input must be UTF-8; otherwise a `VeilError::Io` (InvalidData) is returned.
pub fn scrub_lines<R: BufRead, W: Write>(
    scrubber: &mut Scrubber,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    // One buffer reused for every line: zero allocations per line.
    // `Zeroizing` wipes it on drop, also when we leave early via `?`.
    let mut line = Zeroizing::new(String::with_capacity(LINE_CAPACITY));
    let mut written = 0; // output bytes so far: where this line's spans start
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break; // EOF
        }
        scrubber.check_cancelled()?;
        let out = scrubber.scrub(&line)?;
        let spans = scrubber.take_pending();
        scrubber.emit(spans, written);
        written += out.len();
        writer.write_all(out.as_bytes())?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VeilError;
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

    #[test]
    fn invalid_utf8_is_an_error_not_a_silent_corruption() {
        let err = run(b"ok line\n\xff\xfe broken\n").err().expect("must fail");
        assert!(matches!(err, VeilError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData));
    }
}
