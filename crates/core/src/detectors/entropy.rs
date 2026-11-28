//! Entropy detector: flags unknown secrets that "look random".
//!
//! Shannon entropy of a token, in bits per character:
//! `H = -Σ p_i · log2(p_i)`, where `p_i` is the relative frequency of
//! each distinct character in the token.
//!
//! The catch: `H` depends on length. A truly random 24-char key averages only
//! ~4.25 bits/char, while a random 64-char key averages ~5.18. So the threshold
//! is not a constant: a token is flagged when its entropy is close to what a
//! *random string of the same length* would have (see `random_baseline`).

use std::ops::Range;

use crate::detector::{Category, Detector, Finding};

/// Below this length entropy cannot tell random keys from readable IDs
/// (`Order2026_Item48_Ref9_Ok` scores like a random 24-char key).
/// Short secrets are left to `RegexDetector` (prefixes, `KEY=value`).
const MIN_LEN: usize = 32;
/// Longer runs are data blobs (inline images, certificates), not keys.
const MAX_LEN: usize = 512;
/// Alphabet size assumed for random keys (base64).
const ALPHABET: f64 = 64.0;
/// Allowed shortfall below the random baseline, in bits/char.
/// Calibrated by simulation: misses <1% of random keys at every length >= 32.
const MARGIN: f64 = 0.4;

/// Flags high-entropy tokens as `Category::Secret`.
pub struct EntropyDetector {
    /// `baseline[n]` = expected entropy of a random token of length `n`.
    baseline: Vec<f64>,
}

impl EntropyDetector {
    pub fn new() -> Self {
        let baseline = (0..=MAX_LEN).map(random_baseline).collect();
        Self { baseline }
    }
}

impl Default for EntropyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for EntropyDetector {
    fn name(&self) -> &'static str {
        "entropy"
    }

    fn detect(&self, input: &str) -> Vec<Finding> {
        tokens(input)
            .filter(|span| {
                let token = &input[span.clone()];
                (MIN_LEN..=MAX_LEN).contains(&token.len())
                    && !is_hex_like(token)
                    && has_three_classes(token)
                    && shannon_entropy(token) >= self.baseline[token.len()] - MARGIN
            })
            .map(|span| Finding::new(span, Category::Secret))
            .collect()
    }
}

/// Characters that can appear inside a key: ASCII letters, digits, `+ / _ -`.
/// `=` is excluded on purpose, so `API_KEY=abc...` splits into two tokens
/// (base64 `=` padding is simply left outside the span: it carries no information).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

/// Zero-copy tokenizer: yields byte ranges of maximal runs of token bytes.
///
/// Working on bytes is UTF-8 safe here: every token byte is ASCII (< 0x80),
/// and every byte of a multi-byte char is >= 0x80, so a token can never
/// start or end in the middle of a character.
fn tokens(input: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let bytes = input.as_bytes();
    let mut pos = 0;
    std::iter::from_fn(move || {
        while pos < bytes.len() && !is_token_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == bytes.len() {
            return None;
        }
        let start = pos;
        while pos < bytes.len() && is_token_byte(bytes[pos]) {
            pos += 1;
        }
        Some(start..pos)
    })
}

/// Shannon entropy in bits/char. The histogram is a fixed array on the
/// stack: tokens are ASCII-only, so 128 slots are enough. No heap at all.
fn shannon_entropy(token: &str) -> f64 {
    let mut counts = [0u32; 128];
    for b in token.bytes() {
        counts[usize::from(b & 0x7f)] += 1;
    }
    let n = token.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

/// Expected Shannon entropy of a random string of length `n` drawn uniformly
/// from `ALPHABET` symbols.
///
/// Each symbol appears `c` times with probability `Binomial(n, 1/k)`, so by
/// linearity of expectation:
/// `E[H] = k · Σ_{c=1..n} P(C = c) · (-(c/n) · log2(c/n))`.
/// The binomial pmf is built iteratively: `P(c) = P(c-1) · (n-c+1)/c · p/(1-p)`.
fn random_baseline(n: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let k = ALPHABET;
    let p = 1.0 / k;
    let nf = n as f64;
    let mut pmf = (1.0 - p).powf(nf); // P(C = 0)
    let mut expected = 0.0;
    for c in 1..=n {
        let cf = c as f64;
        pmf *= (nf - cf + 1.0) / cf * p / (1.0 - p);
        let share = cf / nf;
        expected += pmf * -share * share.log2();
    }
    k * expected
}

/// Pure hex (git SHAs, SHA-256, Docker/trace/Mongo IDs) and UUIDs (hex + `-`).
/// Ubiquitous in logs and almost never secrets; hex secrets assigned to a
/// key (`SECRET_KEY=ab12...`) are caught by `RegexDetector` instead.
fn is_hex_like(token: &str) -> bool {
    token.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Uppercase + lowercase + digit. Kills long identifiers such as
/// `AbstractSingletonProxyFactoryBean` (no digits) or `snake_case_names`.
fn has_three_classes(token: &str) -> bool {
    let b = token.as_bytes();
    b.iter().any(u8::is_ascii_uppercase)
        && b.iter().any(u8::is_ascii_lowercase)
        && b.iter().any(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic PRNG (xorshift64) so tests need no `rand` dependency
    /// and fake keys are generated at runtime (invisible to secret scanners).
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn key(&mut self, len: usize) -> String {
            const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            (0..len)
                .map(|_| B64[(self.next() % 64) as usize] as char)
                .collect()
        }
    }

    fn found(input: &str) -> Vec<&str> {
        EntropyDetector::new()
            .detect(input)
            .iter()
            .map(|f| &input[f.span.clone()])
            .collect()
    }

    #[test]
    fn entropy_of_known_strings() {
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-12); // 4 equiprobable symbols
        assert!((shannon_entropy("aabb") - 1.0).abs() < 1e-12);
    }

    #[test]
    fn baseline_matches_simulation() {
        // Means measured over 20k random base64 strings per length.
        for (n, simulated) in [(24, 4.25), (32, 4.56), (40, 4.78), (64, 5.18)] {
            let exact = random_baseline(n);
            assert!(
                (exact - simulated).abs() < 0.02,
                "n={n}: {exact} vs {simulated}"
            );
        }
    }

    #[test]
    fn baseline_is_finite_and_increasing_up_to_max_len() {
        let det = EntropyDetector::new();
        assert_eq!(det.baseline.len(), MAX_LEN + 1);
        assert!(det.baseline.iter().all(|h| h.is_finite()));
        assert!(det.baseline.windows(2).skip(1).all(|w| w[1] > w[0]));
        // Approaches but never exceeds log2(64) = 6 bits/char.
        assert!(det.baseline[MAX_LEN] > 5.8 && det.baseline[MAX_LEN] < 6.0);
    }

    #[test]
    fn tokenizer_splits_on_separators_and_equals() {
        let input = r#"API_KEY=abc "x/y+z" é-ok"#;
        let toks: Vec<&str> = tokens(input).map(|r| &input[r]).collect();
        assert_eq!(toks, vec!["API_KEY", "abc", "x/y+z", "-ok"]);
    }

    #[test]
    fn detects_random_keys_at_every_length() {
        let det = EntropyDetector::new();
        let mut rng = XorShift(0x5eed_1234_abcd_0042);
        for len in [32, 40, 64, 128, 256] {
            let (mut eligible, mut hit) = (0, 0);
            for _ in 0..2000 {
                let key = rng.key(len);
                // Keys lacking a digit/upper/lower are excluded by design; measure the rest.
                if !has_three_classes(&key) {
                    continue;
                }
                eligible += 1;
                hit += usize::from(!det.detect(&key).is_empty());
            }
            let rate = hit as f64 / eligible as f64;
            assert!(rate > 0.98, "len={len}: detection rate {rate:.3}");
        }
    }

    #[test]
    fn finds_key_with_correct_span_amid_unicode_and_json() {
        let key = XorShift(7).key(40);
        assert!(has_three_classes(&key), "seed must yield a mixed-class key");
        let input = format!(r#"{{"note": "città 🚀", "blob": "{key}"}}"#);
        assert_eq!(found(&input), vec![key.as_str()]);
    }

    #[test]
    fn ignores_hex_ids_and_uuids() {
        let input = "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 \
                     sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
                     trace 4BF92F3577B34DA6A3CE929D0E0E4736 \
                     uuid 550e8400-e29b-41d4-a716-446655440000";
        assert!(found(input).is_empty());
    }

    #[test]
    fn ignores_identifiers_paths_and_urls() {
        let input = "AbstractSingletonProxyFactoryBeanImpl \
                     com_example_service_UserController42 \
                     src/components/UserProfileCard2/index \
                     https://docs.example.com/guides/Getting-Started-2026";
        assert!(found(input).is_empty(), "{:?}", found(input));
    }

    /// Known, accepted limitation: a dense ID with 23 distinct chars out of 32
    /// (H = 4.35) is statistically indistinguishable from a random key.
    /// We bias towards false positives: scrubbing is reversible and the app lets
    /// the user un-flag a finding, while a false negative leaks a secret.
    #[test]
    fn dense_identifier_is_a_known_false_positive() {
        assert_eq!(
            found("id=Order2026_Item48_Ref9_Batch7_Ok1"),
            vec!["Order2026_Item48_Ref9_Batch7_Ok1"]
        );
    }

    #[test]
    fn ignores_short_and_huge_tokens() {
        let mut rng = XorShift(99);
        assert!(found(&rng.key(31)).is_empty()); // below MIN_LEN
        let blob = format!("data:image/png;base64,{}", rng.key(4096));
        assert!(found(&blob).is_empty()); // above MAX_LEN
    }

    #[test]
    fn works_with_vault_and_regex_detector() {
        use crate::detectors::RegexDetector;
        use crate::vault::Vault;

        let key = XorShift(2026).key(48);
        let input = format!("2026-11-28 INFO boot token={key} user=ann@corp.io\n");
        let detectors: Vec<Box<dyn Detector>> = vec![
            Box::new(RegexDetector::new().unwrap()),
            Box::new(EntropyDetector::new()),
        ];
        let findings: Vec<Finding> = detectors.iter().flat_map(|d| d.detect(&input)).collect();

        let mut vault = Vault::new();
        let scrubbed = vault.scrub(&input, &findings).unwrap();
        assert!(!scrubbed.contains(&key));
        assert_eq!(
            scrubbed,
            "2026-11-28 INFO boot token=[SECRET_1] user=[EMAIL_1]\n"
        );
        assert_eq!(vault.rehydrate(&scrubbed).unwrap(), input);
    }
}
