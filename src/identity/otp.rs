use aws_lc_rs::hmac;
use aws_lc_rs::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identity::error::IdentityError;

pub(crate) const OTP_EXPIRY_SECS: u64 = 10 * 60;

pub(crate) const OTP_MAX_ATTEMPTS: u32 = 5;

pub(crate) const RESEND_MAX_PER_WINDOW: u32 = 5;

pub(crate) const RESEND_WINDOW_SECS: u64 = 15 * 60;

const OTP_BOUND: u32 = 1_000_000;

const OTP_ACCEPT_LIMIT: u32 = 4_294_000_000u32;

pub(crate) fn generate_otp_nonce(rng: &dyn SecureRandom) -> Result<String, IdentityError> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| IdentityError::SigningError {
            reason: "failed to generate OTP nonce".to_string(),
        })?;
    Ok(hex_encode(&bytes))
}

pub(crate) fn generate_otp_digits(
    rng: &dyn SecureRandom,
) -> Result<Zeroizing<String>, IdentityError> {
    const MAX_ITERATIONS: u32 = 100;
    for _ in 0..MAX_ITERATIONS {
        let mut buf = [0u8; 4];
        rng.fill(&mut buf)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate random bytes for OTP".to_string(),
            })?;
        let raw = u32::from_le_bytes(buf);
        if raw < OTP_ACCEPT_LIMIT {
            return Ok(Zeroizing::new(format!("{:06}", raw % OTP_BOUND)));
        }
    }
    Err(IdentityError::SigningError {
        reason: "OTP generation failed: rejection sampling exceeded retry limit".to_string(),
    })
}

pub(crate) fn recipient_resend_key_suffix(recipient: &str) -> String {
    let hash = Sha256::digest(recipient.as_bytes());
    hex_encode(&hash[..4])
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailedCodeUse {
    #[default]
    SecondFactor,
    Address,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredOtp {
    pub hmac_hex: String,
    pub expiry_unix_ts: u64,
    #[serde(default = "default_otp_max_attempts")]
    pub max_attempts: u32,
    #[serde(default)]
    pub purpose: MailedCodeUse,
}

fn default_otp_max_attempts() -> u32 {
    OTP_MAX_ATTEMPTS
}

impl StoredOtp {
    pub(crate) fn create(
        rng: &dyn SecureRandom,
        key_bytes: &[u8],
        recipient: &str,
        expiry_unix_ts: u64,
        max_attempts: u32,
    ) -> Result<(Zeroizing<String>, Self), IdentityError> {
        let digits = generate_otp_digits(rng)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
        let tag = hmac::sign(&key, &otp_mac_input(recipient, &digits));
        let hmac_hex = hex_encode(tag.as_ref());
        let stored = Self {
            hmac_hex,
            expiry_unix_ts,
            max_attempts,
            purpose: MailedCodeUse::default(),
        };
        Ok((digits, stored))
    }

    pub(crate) fn is_expired(&self, now_unix_ts: u64) -> bool {
        now_unix_ts >= self.expiry_unix_ts
    }

    pub(crate) fn verify(
        &self,
        candidate_digits: &str,
        recipient: &str,
        key_bytes: &[u8],
    ) -> Result<(), IdentityError> {
        let stored_bytes =
            hex_decode(&self.hmac_hex).map_err(|()| IdentityError::InvalidEmailOtp)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
        hmac::verify(
            &key,
            &otp_mac_input(recipient, candidate_digits),
            &stored_bytes,
        )
        .map_err(|_| IdentityError::InvalidEmailOtp)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredResendCount {
    pub count: u32,
    pub window_start_unix_ts: u64,
}

impl StoredResendCount {
    pub(crate) fn new(window_start_unix_ts: u64) -> Self {
        Self {
            count: 1,
            window_start_unix_ts,
        }
    }

    pub(crate) fn is_window_expired(&self, now_unix_ts: u64) -> bool {
        now_unix_ts >= self.window_start_unix_ts + RESEND_WINDOW_SECS
    }

    pub(crate) fn is_limit_reached(&self) -> bool {
        self.count >= RESEND_MAX_PER_WINDOW
    }
}

const OTP_MAC_DOMAIN: &[u8] = b"hearth-otp-v2\0";

fn otp_mac_input(recipient: &str, digits: &str) -> Zeroizing<Vec<u8>> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        OTP_MAC_DOMAIN.len() + 8 + recipient.len() + digits.len(),
    ));
    input.extend_from_slice(OTP_MAC_DOMAIN);
    input.extend_from_slice(&(recipient.len() as u64).to_be_bytes());
    input.extend_from_slice(recipient.as_bytes());
    input.extend_from_slice(digits.as_bytes());
    input
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;

    const TEST_KEY: &[u8] = b"hearth-test-hmac-key-32-bytes!!!";
    const TEST_RECIPIENT: &str = "alice@example.test";

    #[test]
    fn nonce_is_32_hex_chars() {
        let rng = SystemRandom::new();
        let nonce = generate_otp_nonce(&rng).expect("generate_otp_nonce should succeed");
        assert_eq!(nonce.len(), 32, "nonce should be 32 hex chars (128 bits)");
        assert!(
            nonce.chars().all(|c| c.is_ascii_hexdigit()),
            "nonce must be lowercase hex: {nonce}"
        );
    }

    #[test]
    fn nonces_are_unique() {
        let rng = SystemRandom::new();
        let a = generate_otp_nonce(&rng).expect("first nonce should generate");
        let b = generate_otp_nonce(&rng).expect("second nonce should generate");
        assert_ne!(a, b, "two consecutive nonces must differ");
    }

    #[test]
    fn digits_are_six_chars() {
        let rng = SystemRandom::new();
        for _ in 0..20 {
            let code = generate_otp_digits(&rng).expect("generate_otp_digits should succeed");
            assert_eq!(
                code.len(),
                6,
                "OTP must be exactly 6 characters, got: {}",
                code.as_str()
            );
        }
    }

    #[test]
    fn digits_are_all_ascii_decimal() {
        let rng = SystemRandom::new();
        for _ in 0..20 {
            let code = generate_otp_digits(&rng).expect("generate_otp_digits should succeed");
            assert!(
                code.chars().all(|c| c.is_ascii_digit()),
                "OTP must contain only digits: {}",
                code.as_str()
            );
        }
    }

    #[test]
    fn digits_in_valid_range() {
        let rng = SystemRandom::new();
        for _ in 0..50 {
            let code = generate_otp_digits(&rng).expect("generate_otp_digits should succeed");
            let n: u32 = code.parse().expect("OTP must be a valid number");
            assert!(n < 1_000_000, "OTP {n} must be less than 1_000_000");
        }
    }

    #[test]
    fn digits_zero_padded() {
        let formatted = format!("{:06}", 42u32);
        assert_eq!(formatted, "000042");
        let formatted = format!("{:06}", 0u32);
        assert_eq!(formatted, "000000");
    }

    #[test]
    fn otp_accept_limit_excludes_bias_zone() {
        assert_eq!(OTP_ACCEPT_LIMIT, 4_294_000_000u32);
        assert_eq!(0u32 % OTP_BOUND, 0);
        assert_eq!((OTP_ACCEPT_LIMIT - 1) % OTP_BOUND, OTP_BOUND - 1);
        const _: () = assert!(
            OTP_ACCEPT_LIMIT < u32::MAX,
            "accept limit must leave a non-empty bias zone"
        );
    }

    #[test]
    fn resend_key_suffix_is_8_hex_chars() {
        let suffix = recipient_resend_key_suffix("a@example.test");
        assert_eq!(suffix.len(), 8, "suffix must be 8 hex chars: {suffix}");
        assert!(
            suffix.chars().all(|c| c.is_ascii_hexdigit()),
            "suffix must be hex: {suffix}"
        );
    }

    #[test]
    fn resend_key_suffix_differs_per_recipient() {
        let a = recipient_resend_key_suffix("a@example.test");
        let b = recipient_resend_key_suffix("b@example.test");
        assert_ne!(a, b, "different recipients must produce different suffixes");
    }

    #[test]
    fn resend_key_suffix_is_deterministic() {
        let a = recipient_resend_key_suffix("a@example.test");
        let b = recipient_resend_key_suffix("a@example.test");
        assert_eq!(a, b, "same recipient must produce the same suffix");
    }

    #[test]
    fn create_otp_returns_valid_digits_and_record() {
        let rng = SystemRandom::new();
        let expiry = 9_999_999_999u64;
        let (digits, stored) =
            StoredOtp::create(&rng, TEST_KEY, TEST_RECIPIENT, expiry, OTP_MAX_ATTEMPTS)
                .expect("StoredOtp::create should succeed");
        assert_eq!(digits.len(), 6, "digits must be 6 chars");
        assert!(
            digits.chars().all(|c| c.is_ascii_digit()),
            "digits must be numeric"
        );
        assert_eq!(stored.expiry_unix_ts, expiry);
        assert!(!stored.hmac_hex.is_empty(), "hmac_hex must not be empty");
    }

    #[test]
    fn verify_succeeds_with_correct_code() {
        let rng = SystemRandom::new();
        let (digits, stored) = StoredOtp::create(
            &rng,
            TEST_KEY,
            TEST_RECIPIENT,
            9_999_999_999,
            OTP_MAX_ATTEMPTS,
        )
        .expect("StoredOtp::create should succeed");
        assert!(
            stored.verify(&digits, TEST_RECIPIENT, TEST_KEY).is_ok(),
            "verification must succeed with the correct code"
        );
    }

    #[test]
    fn verify_fails_with_wrong_code() {
        let rng = SystemRandom::new();
        let (digits, stored) = StoredOtp::create(
            &rng,
            TEST_KEY,
            TEST_RECIPIENT,
            9_999_999_999,
            OTP_MAX_ATTEMPTS,
        )
        .expect("StoredOtp::create should succeed");
        let wrong: String = if digits.as_str() == "000000" {
            "000001".to_string()
        } else {
            "000000".to_string()
        };
        assert!(
            stored.verify(&wrong, TEST_RECIPIENT, TEST_KEY).is_err(),
            "verification must fail with a wrong code"
        );
    }

    #[test]
    fn verify_fails_with_wrong_key() {
        let rng = SystemRandom::new();
        let (digits, stored) = StoredOtp::create(
            &rng,
            TEST_KEY,
            TEST_RECIPIENT,
            9_999_999_999,
            OTP_MAX_ATTEMPTS,
        )
        .expect("StoredOtp::create should succeed");
        let other_key = b"a-completely-different-key!!!!!!!!";
        assert!(
            stored.verify(&digits, TEST_RECIPIENT, other_key).is_err(),
            "verification must fail with a different HMAC key"
        );
    }

    #[test]
    fn verify_fails_for_a_different_recipient() {
        let rng = SystemRandom::new();
        let (digits, stored) = StoredOtp::create(
            &rng,
            TEST_KEY,
            TEST_RECIPIENT,
            9_999_999_999,
            OTP_MAX_ATTEMPTS,
        )
        .expect("StoredOtp::create should succeed");
        assert!(stored.verify(&digits, TEST_RECIPIENT, TEST_KEY).is_ok());
        assert!(
            stored
                .verify(&digits, "mallory@example.test", TEST_KEY)
                .is_err(),
            "a code sent to one address must not verify for another"
        );
        assert!(
            stored.verify(&digits, "", TEST_KEY).is_err(),
            "nor for an empty recipient"
        );
    }

    #[test]
    fn mac_input_is_unambiguous_across_the_recipient_boundary() {
        assert_ne!(
            *otp_mac_input("+1555", "5123456"),
            *otp_mac_input("+15555", "123456")
        );
    }

    #[test]
    fn legacy_digits_only_mac_does_not_verify() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, TEST_KEY);
        let legacy = StoredOtp {
            hmac_hex: hex_encode(hmac::sign(&key, b"123456").as_ref()),
            expiry_unix_ts: 9_999_999_999,
            max_attempts: OTP_MAX_ATTEMPTS,
            purpose: MailedCodeUse::SecondFactor,
        };
        assert!(legacy.verify("123456", TEST_RECIPIENT, TEST_KEY).is_err());
    }

    #[test]
    fn verify_fails_with_tampered_hmac_hex() {
        let rng = SystemRandom::new();
        let (digits, mut stored) = StoredOtp::create(
            &rng,
            TEST_KEY,
            TEST_RECIPIENT,
            9_999_999_999,
            OTP_MAX_ATTEMPTS,
        )
        .expect("StoredOtp::create should succeed");
        let original_first = stored
            .hmac_hex
            .chars()
            .next()
            .expect("hmac_hex must have at least one char");
        let replacement = if original_first == 'a' { 'b' } else { 'a' };
        stored.hmac_hex = format!("{replacement}{}", &stored.hmac_hex[1..]);
        assert!(
            stored.verify(&digits, TEST_RECIPIENT, TEST_KEY).is_err(),
            "verification must fail when hmac_hex is tampered"
        );
    }

    #[test]
    fn is_expired_returns_true_when_past_expiry() {
        let rng = SystemRandom::new();
        let (_, stored) =
            StoredOtp::create(&rng, TEST_KEY, TEST_RECIPIENT, 1_000u64, OTP_MAX_ATTEMPTS)
                .expect("StoredOtp::create should succeed");
        assert!(
            stored.is_expired(1_001),
            "must be expired after expiry time"
        );
        assert!(stored.is_expired(1_000), "must be expired at expiry time");
        assert!(!stored.is_expired(999), "must not be expired before expiry");
    }

    #[test]
    fn stored_otp_max_attempts_defaults_on_legacy_record() {
        let legacy_json = r#"{
            "hmac_hex": "aabbcc",
            "expiry_unix_ts": 9999999999,
            "attempt_count": 0
        }"#;
        let stored: StoredOtp = serde_json::from_str(legacy_json).expect("deserialize");
        assert_eq!(
            stored.max_attempts, OTP_MAX_ATTEMPTS,
            "legacy record must default to module constant"
        );
    }

    #[test]
    fn new_resend_count_starts_at_one() {
        let r = StoredResendCount::new(1_000);
        assert_eq!(r.count, 1);
        assert_eq!(r.window_start_unix_ts, 1_000);
    }

    #[test]
    fn resend_window_expiry_detection() {
        let r = StoredResendCount::new(1_000);
        let window_end = 1_000 + RESEND_WINDOW_SECS;
        assert!(
            !r.is_window_expired(window_end - 1),
            "before end: not expired"
        );
        assert!(r.is_window_expired(window_end), "at end: expired");
        assert!(r.is_window_expired(window_end + 1), "after end: expired");
    }

    #[test]
    fn resend_limit_reached_at_max() {
        let mut r = StoredResendCount::new(1_000);
        r.count = RESEND_MAX_PER_WINDOW - 1;
        assert!(!r.is_limit_reached(), "one below max: not reached");
        r.count = RESEND_MAX_PER_WINDOW;
        assert!(r.is_limit_reached(), "at max: reached");
    }

    #[test]
    fn hex_encode_decode_roundtrip() {
        let original = b"hello world";
        let encoded = hex_encode(original);
        let decoded =
            hex_decode(&encoded).expect("hex_decode of round-tripped value should succeed");
        assert_eq!(decoded, original);
    }

    #[test]
    fn hex_decode_rejects_odd_length() {
        assert!(hex_decode("abc").is_err(), "odd-length hex must fail");
    }

    #[test]
    fn hex_decode_rejects_invalid_chars() {
        assert!(hex_decode("zz").is_err(), "non-hex chars must fail");
    }

    #[test]
    fn stored_otp_roundtrips_via_json() {
        let rng = SystemRandom::new();
        let (_, original) =
            StoredOtp::create(&rng, TEST_KEY, TEST_RECIPIENT, 12_345_678, OTP_MAX_ATTEMPTS)
                .expect("StoredOtp::create should succeed");
        let json = serde_json::to_vec(&original).expect("StoredOtp should serialize to JSON");
        let restored: StoredOtp =
            serde_json::from_slice(&json).expect("StoredOtp should deserialize from JSON");
        assert_eq!(restored.hmac_hex, original.hmac_hex);
        assert_eq!(restored.expiry_unix_ts, original.expiry_unix_ts);
        assert_eq!(restored.max_attempts, original.max_attempts);
    }

    #[test]
    fn stored_resend_count_roundtrips_via_json() {
        let original = StoredResendCount::new(99_999);
        let json =
            serde_json::to_vec(&original).expect("StoredResendCount should serialize to JSON");
        let restored: StoredResendCount =
            serde_json::from_slice(&json).expect("StoredResendCount should deserialize from JSON");
        assert_eq!(restored.count, original.count);
        assert_eq!(restored.window_start_unix_ts, original.window_start_unix_ts);
    }
}
