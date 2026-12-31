use std::fmt;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{generate, SecureRandom, SystemRandom};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::SessionId;
use crate::identity::credentials::{self, CredentialConfig};
use crate::identity::error::IdentityError;

const TOTP_PERIOD: u64 = 30;

const TOTP_DIGITS: u32 = 6;

const TOTP_WINDOW: u64 = 1;

const RECOVERY_CODE_COUNT: usize = 8;

const RECOVERY_CODE_LENGTH: usize = 16;

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct TotpSecret {
    bytes: [u8; 20],
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret(***)")
    }
}

impl TotpSecret {
    pub(crate) fn generate() -> Result<Self, IdentityError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut bytes = [0u8; 20];
        rng.fill(&mut bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate TOTP secret".to_string(),
            })?;
        Ok(Self { bytes })
    }

    pub(crate) fn from_base32(encoded: &str) -> Result<Self, IdentityError> {
        let decoded = data_encoding::BASE32_NOPAD
            .decode(encoded.as_bytes())
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid base32 TOTP secret: {e}"),
            })?;
        if decoded.len() != 20 {
            return Err(IdentityError::InvalidInput {
                reason: format!("TOTP secret must be 20 bytes, got {}", decoded.len()),
            });
        }
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&decoded);
        Ok(Self { bytes })
    }

    pub(crate) fn to_base32(&self) -> String {
        data_encoding::BASE32_NOPAD.encode(&self.bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TotpReplacement {
    pub secret_base32: String,
    pub recovery_codes: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredMfaState {
    pub secret_base32: String,
    pub enabled: bool,
    pub recovery_code_hashes: Vec<Option<String>>,
    pub last_used_step: Option<u64>,
    pub enabled_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_recovery_codes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_session: Option<String>,
    #[serde(default, skip_serializing_if = "Uuid::is_nil")]
    pub started_under: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<TotpReplacement>,
}

impl StoredMfaState {
    pub(crate) fn set_up_started_by(&self, session: Option<&SessionId>) -> bool {
        !self.enabled && self.pending_session == session.map(|id| id.as_uuid().to_string())
    }
}

impl std::fmt::Debug for StoredMfaState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredMfaState")
            .field("secret_base32", &"<redacted>")
            .field("enabled", &self.enabled)
            .field("recovery_code_hashes", &"<redacted>")
            .field("last_used_step", &self.last_used_step)
            .field("enabled_at", &self.enabled_at)
            .field(
                "pending_recovery_codes",
                &self.pending_recovery_codes.as_ref().map(|_| "<redacted>"),
            )
            .field("pending_session", &self.pending_session.is_some())
            .field("started_under", &self.started_under)
            .field("replacement", &self.replacement.is_some())
            .finish()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCodes {
    codes: Vec<String>,
}

impl RecoveryCodes {
    pub(crate) fn new(codes: Vec<String>) -> Self {
        Self { codes }
    }

    pub fn as_slice(&self) -> &[String] {
        &self.codes
    }

    pub fn len(&self) -> usize {
        self.codes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, String> {
        self.codes.iter()
    }
}

impl<'a> IntoIterator for &'a RecoveryCodes {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.codes.iter()
    }
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("count", &self.codes.len())
            .field("codes", &"[REDACTED]")
            .finish()
    }
}

pub struct TotpEnrollment {
    pub secret_base32: String,
    pub account: String,
    pub recovery_codes: RecoveryCodes,
}

impl TotpEnrollment {
    #[must_use]
    pub fn provisioning_uri(&self, product_name: &str) -> String {
        generate_provisioning_uri(&self.secret_base32, &self.account, product_name)
    }
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("account", &"[REDACTED]")
            .field("recovery_codes", &"[REDACTED]")
            .finish()
    }
}

fn percent_encoded(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = fmt::Write::write_fmt(&mut out, format_args!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn generate_provisioning_uri(
    secret_base32: &str,
    account: &str,
    issuer: &str,
) -> String {
    let issuer = percent_encoded(&issuer.replace(':', ""));
    let account = percent_encoded(account);
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_base32}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
    )
}

#[cfg(feature = "dev-endpoints")]
pub(crate) fn code_at(secret_base32: &str, unix_secs: u64) -> Option<String> {
    let secret = TotpSecret::from_base32(secret_base32).ok()?;
    Some(compute_totp(secret.as_bytes(), unix_secs / TOTP_PERIOD))
}

pub(crate) fn compute_totp(secret: &[u8], time_step: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let msg = time_step.to_be_bytes();
    let tag = hmac::sign(&key, &msg);
    let hash = tag.as_ref();

    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);

    let otp = binary % 10u32.pow(TOTP_DIGITS);
    format!("{otp:0>width$}", width = TOTP_DIGITS as usize)
}

pub(crate) fn step_acceptance_ends_at(step: u64) -> u64 {
    step.saturating_add(TOTP_WINDOW + 1)
        .saturating_mul(TOTP_PERIOD)
}

#[must_use]
pub fn is_totp_code(code: &str) -> bool {
    code.len() == 6 && code.chars().all(|c| c.is_ascii_digit())
}

pub(crate) fn validate_totp(
    secret: &[u8],
    code: &str,
    unix_secs: u64,
    last_used_step: Option<u64>,
) -> Option<u64> {
    let current_step = unix_secs / TOTP_PERIOD;

    let start = current_step.saturating_sub(TOTP_WINDOW);
    let end = current_step + TOTP_WINDOW;

    for step in start..=end {
        if let Some(last) = last_used_step {
            if step <= last {
                continue;
            }
        }
        if compute_totp(secret, step)
            .as_bytes()
            .ct_eq(code.as_bytes())
            .into()
        {
            return Some(step);
        }
    }
    None
}

pub(crate) fn generate_recovery_codes() -> Result<Vec<String>, IdentityError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);

    for _ in 0..RECOVERY_CODE_COUNT {
        let mut buf = [0u8; RECOVERY_CODE_LENGTH];
        rng.fill(&mut buf)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate recovery code entropy".to_string(),
            })?;

        let code: String = buf
            .iter()
            .map(|&b| {
                let idx = (b as usize) % RECOVERY_ALPHABET.len();
                RECOVERY_ALPHABET[idx] as char
            })
            .collect();
        codes.push(code);
    }

    Ok(codes)
}

pub(crate) fn hash_recovery_codes(
    codes: &[String],
    config: &CredentialConfig,
) -> Result<Vec<Option<String>>, IdentityError> {
    std::thread::scope(|s| {
        let handles: Vec<_> = codes
            .iter()
            .map(|code| {
                s.spawn(|| {
                    let hash = credentials::hash_raw_secret(code.as_bytes(), config)?;
                    Ok(Some(hash))
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| h.join().expect("recovery code hash thread panicked"))
            .collect()
    })
}

pub(crate) fn verify_recovery_code(
    code: &str,
    hashes: &[Option<String>],
) -> Result<Option<usize>, IdentityError> {
    let code: zeroize::Zeroizing<String> = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect::<String>()
        .into();
    for (i, slot) in hashes.iter().enumerate() {
        if let Some(hash) = slot {
            if credentials::verify_raw_secret(code.as_bytes(), hash)? {
                return Ok(Some(i));
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredMfaOnDisk {
    pub secret_enc: String,
    pub enabled: bool,
    pub recovery_code_hashes: Vec<Option<String>>,
    pub last_used_step: Option<u64>,
    pub enabled_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_codes_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_session: Option<String>,
    #[serde(default, skip_serializing_if = "Uuid::is_nil")]
    pub started_under: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_enc: Option<String>,
}

pub(crate) fn derive_totp_dek(signing_key_pkcs8: &[u8]) -> Result<[u8; 32], IdentityError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"hearth-totp-at-rest-v1");
    let prk = salt.extract(signing_key_pkcs8);
    let mut key = [0u8; 32];
    prk.expand(&[b"aes-256-gcm"], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key))
        .map_err(|_| IdentityError::SigningError {
            reason: "TOTP DEK HKDF expansion failed".to_string(),
        })?;
    Ok(key)
}

pub(crate) fn encrypt_totp_field(
    plaintext: &[u8],
    key_bytes: &[u8; 32],
) -> Result<String, IdentityError> {
    let rng = SystemRandom::new();
    let nonce_bytes = generate::<[u8; 12]>(&rng)
        .map_err(|_| IdentityError::SigningError {
            reason: "TOTP nonce generation failed".to_string(),
        })?
        .expose();

    let unbound =
        UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| IdentityError::SigningError {
            reason: "TOTP AES key init failed".to_string(),
        })?;
    let aes_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buf = plaintext.to_vec();
    aes_key
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
        .map_err(|_| IdentityError::SigningError {
            reason: "TOTP field encryption failed".to_string(),
        })?;

    let mut combined = Vec::with_capacity(12 + buf.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&buf);
    Ok(base64::engine::general_purpose::STANDARD.encode(&combined))
}

pub(crate) fn decrypt_totp_field(
    encoded: &str,
    key_bytes: &[u8; 32],
) -> Result<Vec<u8>, IdentityError> {
    use base64::Engine as _;
    let combined = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .map_err(|e| IdentityError::Serialization {
            reason: format!("TOTP field base64 decode failed: {e}"),
        })?;

    if combined.len() < 28 {
        return Err(IdentityError::Serialization {
            reason: "TOTP encrypted field too short (expected ≥28 bytes)".to_string(),
        });
    }
    let nonce_bytes: [u8; 12] = combined[..12].try_into().expect("12-byte slice");
    let mut buf = combined[12..].to_vec();

    let unbound =
        UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| IdentityError::SigningError {
            reason: "TOTP AES key init failed".to_string(),
        })?;
    let aes_key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let plaintext = aes_key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| IdentityError::SigningError {
            reason: "TOTP field decryption failed — corrupted data or wrong key".to_string(),
        })?;
    Ok(plaintext.to_vec())
}

pub(crate) fn serialize_mfa_state(
    state: &StoredMfaState,
    dek: &[u8; 32],
) -> Result<Vec<u8>, IdentityError> {
    let secret_enc = encrypt_totp_field(state.secret_base32.as_bytes(), dek)?;

    let pending_codes_enc = state
        .pending_recovery_codes
        .as_ref()
        .map(|codes| -> Result<String, IdentityError> {
            let json = serde_json::to_string(codes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            encrypt_totp_field(json.as_bytes(), dek)
        })
        .transpose()?;

    let replacement_enc = state
        .replacement
        .as_ref()
        .map(|new| -> Result<String, IdentityError> {
            let json = serde_json::to_vec(new).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            encrypt_totp_field(&json, dek)
        })
        .transpose()?;

    let on_disk = StoredMfaOnDisk {
        secret_enc,
        enabled: state.enabled,
        recovery_code_hashes: state.recovery_code_hashes.clone(),
        last_used_step: state.last_used_step,
        enabled_at: state.enabled_at,
        pending_codes_enc,
        pending_session: state.pending_session.clone(),
        started_under: state.started_under,
        replacement_enc,
    };

    serde_json::to_vec(&on_disk).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })
}

pub(crate) fn deserialize_mfa_state(
    bytes: &[u8],
    dek: &[u8; 32],
) -> Result<StoredMfaState, IdentityError> {
    if let Ok(on_disk) = serde_json::from_slice::<StoredMfaOnDisk>(bytes) {
        let secret_bytes = decrypt_totp_field(&on_disk.secret_enc, dek)?;
        let secret_base32 =
            String::from_utf8(secret_bytes).map_err(|_| IdentityError::Serialization {
                reason: "TOTP secret UTF-8 decode failed".to_string(),
            })?;

        let pending_recovery_codes = on_disk
            .pending_codes_enc
            .as_ref()
            .map(|enc| -> Result<Vec<String>, IdentityError> {
                let json_bytes = decrypt_totp_field(enc, dek)?;
                serde_json::from_slice(&json_bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })
            })
            .transpose()?;

        let replacement = on_disk
            .replacement_enc
            .as_ref()
            .map(|enc| -> Result<TotpReplacement, IdentityError> {
                let json = decrypt_totp_field(enc, dek)?;
                serde_json::from_slice(&json).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })
            })
            .transpose()?;

        Ok(StoredMfaState {
            secret_base32,
            enabled: on_disk.enabled,
            recovery_code_hashes: on_disk.recovery_code_hashes,
            last_used_step: on_disk.last_used_step,
            enabled_at: on_disk.enabled_at,
            pending_recovery_codes,
            pending_session: on_disk.pending_session,
            started_under: on_disk.started_under,
            replacement,
        })
    } else {
        tracing::warn!("loaded legacy plaintext MFA state — will be re-encrypted on next save");
        serde_json::from_slice::<StoredMfaState>(bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_totp_secret_with_correct_provisioning_uri() {
        let secret = TotpSecret::generate().expect("generate");
        let base32 = secret.to_base32();

        assert_eq!(
            base32.len(),
            32,
            "base32 encoding of 20 bytes should be 32 chars"
        );

        let restored = TotpSecret::from_base32(&base32).expect("from_base32");
        assert_eq!(restored.as_bytes(), secret.as_bytes());

        let uri = generate_provisioning_uri(&base32, "user@example.com", "Hearth");
        assert!(
            uri.starts_with("otpauth://totp/Hearth:user@example.com?"),
            "URI should start with otpauth://totp/issuer:account, got: {uri}"
        );
        assert!(
            uri.contains(&format!("secret={base32}")),
            "URI must contain secret"
        );
        assert!(uri.contains("issuer=Hearth"), "URI must contain issuer");
        assert!(uri.contains("algorithm=SHA1"), "URI must specify SHA1");
        assert!(uri.contains("digits=6"), "URI must specify 6 digits");
        assert!(uri.contains("period=30"), "URI must specify 30s period");
    }

    #[test]
    fn validate_totp_code_for_current_time_window_succeeds() {
        let secret = b"12345678901234567890";
        let code = compute_totp(secret, 1);

        assert_eq!(code.len(), 6, "TOTP code should be 6 digits");
        assert!(
            code.chars().all(|c| c.is_ascii_digit()),
            "TOTP code should be all digits: {code}"
        );

        assert_eq!(code, "287082", "RFC 6238 test vector for step 1");

        let matched = validate_totp(secret, &code, 59, None);
        assert_eq!(matched, Some(1), "should match step 1 at time=59");
    }

    #[test]
    fn totp_time_window_tolerance_t_minus1_and_t_plus1_accepted() {
        let secret = b"12345678901234567890";
        let current_time = 90;

        let code_current = compute_totp(secret, 3);
        let matched = validate_totp(secret, &code_current, current_time, None);
        assert!(matched.is_some(), "current step code should validate");

        let code_prev = compute_totp(secret, 2);
        let matched = validate_totp(secret, &code_prev, current_time, None);
        assert_eq!(matched, Some(2), "T-1 code should be accepted");

        let code_next = compute_totp(secret, 4);
        let matched = validate_totp(secret, &code_next, current_time, None);
        assert_eq!(matched, Some(4), "T+1 code should be accepted");

        let code_old = compute_totp(secret, 1);
        let matched = validate_totp(secret, &code_old, current_time, None);
        assert!(matched.is_none(), "T-2 code should be rejected");

        let code_far = compute_totp(secret, 5);
        let matched = validate_totp(secret, &code_far, current_time, None);
        assert!(matched.is_none(), "T+2 code should be rejected");
    }

    #[test]
    fn generate_recovery_codes_correct_count_entropy_uniqueness() {
        let codes = generate_recovery_codes().expect("generate");

        assert_eq!(codes.len(), RECOVERY_CODE_COUNT, "should generate 8 codes");

        for code in &codes {
            assert_eq!(
                code.len(),
                RECOVERY_CODE_LENGTH,
                "each code should be {RECOVERY_CODE_LENGTH} chars"
            );

            for ch in code.chars() {
                assert!(
                    RECOVERY_ALPHABET.contains(&(ch as u8)),
                    "char '{ch}' should be in recovery alphabet"
                );
            }

            assert!(!code.contains('0'), "must not contain 0");
            assert!(!code.contains('O'), "must not contain O");
            assert!(!code.contains('1'), "must not contain 1");
            assert!(!code.contains('I'), "must not contain I");
        }

        let unique: std::collections::HashSet<&String> = codes.iter().collect();
        assert_eq!(
            unique.len(),
            codes.len(),
            "all recovery codes should be unique"
        );
    }

    #[test]
    fn recovery_code_redemption_valid_succeeds_reused_rejected() {
        let codes = generate_recovery_codes().expect("generate");
        let config = CredentialConfig::fast_for_testing();

        let mut hashes = hash_recovery_codes(&codes, &config).expect("hash");

        let idx = verify_recovery_code(&codes[0], &hashes).expect("verify");
        assert_eq!(idx, Some(0), "first code should match index 0");

        hashes[0] = None;

        let idx = verify_recovery_code(&codes[0], &hashes).expect("verify");
        assert!(idx.is_none(), "used code should not match");

        let idx = verify_recovery_code(&codes[1], &hashes).expect("verify");
        assert_eq!(idx, Some(1), "second code should still match");
    }

    #[test]
    fn far_code_equal_to_a_window_code_is_accepted() {
        let secret = b"12345678901234567890";
        let base_time = 1_843_144_263;
        let far_code = compute_totp(secret, (base_time + 117) / TOTP_PERIOD);
        assert_eq!(
            far_code,
            compute_totp(secret, base_time / TOTP_PERIOD - TOTP_WINDOW),
            "the far step shares its code with the first step of the window"
        );
        assert_eq!(
            validate_totp(secret, &far_code, base_time, None),
            Some(base_time / TOTP_PERIOD - TOTP_WINDOW),
            "the code is valid for a step inside the window"
        );
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_wrap)]
            fn totp_time_window_property(
                base_time in 1_577_836_800u64..1_893_456_000u64,
                near_offset in 0u64..30u64,
                far_offset in 61u64..120u64,
            ) {
                let secret = b"12345678901234567890";

                let near_time = base_time + near_offset;
                let code = compute_totp(secret, near_time / TOTP_PERIOD);
                let result = validate_totp(secret, &code, base_time, None);
                prop_assert!(result.is_some(), "near code should validate: base={base_time}, offset={near_offset}");

                let far_time = base_time + far_offset;
                let far_code = compute_totp(secret, far_time / TOTP_PERIOD);
                let far_step = far_time / TOTP_PERIOD;
                let current_step = base_time / TOTP_PERIOD;
                let shares_a_window_code = (current_step - TOTP_WINDOW..=current_step + TOTP_WINDOW)
                    .any(|step| compute_totp(secret, step) == far_code);
                if far_step > current_step + TOTP_WINDOW && !shares_a_window_code {
                    let result = validate_totp(secret, &far_code, base_time, None);
                    prop_assert!(result.is_none(), "far code should NOT validate: base={base_time}, offset={far_offset}");
                }
            }
        }
    }

    #[test]
    fn totp_secret_debug_is_redacted() {
        let secret = TotpSecret::generate().expect("generate");
        let debug = format!("{secret:?}");
        assert!(debug.contains("***"), "debug should be redacted: {debug}");
        assert!(
            !debug.contains(&secret.to_base32()),
            "debug must not reveal secret"
        );
    }

    #[test]
    fn serialize_mfa_state_secret_not_plaintext_in_wal() {
        let secret = TotpSecret::generate().expect("generate");
        let secret_base32 = secret.to_base32();
        let state = StoredMfaState {
            secret_base32: secret_base32.clone(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: None,
            pending_session: None,
            started_under: Uuid::nil(),
            replacement: None,
        };
        let dek = [42u8; 32];
        let bytes = serialize_mfa_state(&state, &dek).expect("serialize");
        let serialized_str = String::from_utf8_lossy(&bytes);
        assert!(
            !serialized_str.contains(&secret_base32),
            "plaintext TOTP secret must not appear in WAL bytes; got: {serialized_str}"
        );
        assert!(
            !serialized_str.contains("secret_base32"),
            "legacy field name 'secret_base32' must not appear in WAL bytes"
        );
    }

    #[test]
    fn serialize_mfa_state_pending_codes_not_plaintext_in_wal() {
        let codes = vec![
            "ABCDEFGHABCDEFGH".to_string(),
            "XYZXYZXYZXYZXYZX".to_string(),
        ];
        let state = StoredMfaState {
            secret_base32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".to_string(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: Some(codes.clone()),
            pending_session: None,
            started_under: Uuid::nil(),
            replacement: None,
        };
        let dek = [7u8; 32];
        let bytes = serialize_mfa_state(&state, &dek).expect("serialize");
        let serialized_str = String::from_utf8_lossy(&bytes);
        for code in &codes {
            assert!(
                !serialized_str.contains(code.as_str()),
                "plaintext recovery code '{code}' must not appear in WAL bytes"
            );
        }
        assert!(
            !serialized_str.contains("pending_recovery_codes"),
            "legacy field name must not appear in WAL bytes"
        );
    }

    #[test]
    fn serialize_deserialize_mfa_state_roundtrip() {
        let codes = generate_recovery_codes().expect("generate");
        let state = StoredMfaState {
            secret_base32: TotpSecret::generate().expect("gen").to_base32(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: Some(codes),
            pending_session: None,
            started_under: Uuid::nil(),
            replacement: None,
        };
        let dek = [99u8; 32];
        let bytes = serialize_mfa_state(&state, &dek).expect("serialize");
        let restored = deserialize_mfa_state(&bytes, &dek).expect("deserialize");
        assert_eq!(restored.secret_base32, state.secret_base32);
        assert_eq!(
            restored.pending_recovery_codes,
            state.pending_recovery_codes
        );
        assert_eq!(restored.enabled, state.enabled);
    }

    #[test]
    fn deserialize_mfa_state_wrong_key_returns_error() {
        let state = StoredMfaState {
            secret_base32: TotpSecret::generate().expect("gen").to_base32(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: None,
            pending_session: None,
            started_under: Uuid::nil(),
            replacement: None,
        };
        let dek_correct = [1u8; 32];
        let dek_wrong = [2u8; 32];
        let bytes = serialize_mfa_state(&state, &dek_correct).expect("serialize");
        let result = deserialize_mfa_state(&bytes, &dek_wrong);
        assert!(
            result.is_err(),
            "decryption with wrong key must fail, not silently return garbage"
        );
    }

    #[test]
    fn recovery_codes_have_16_char_80_bit_entropy() {
        let codes = generate_recovery_codes().expect("generate");
        assert_eq!(
            codes.len(),
            RECOVERY_CODE_COUNT,
            "must generate {RECOVERY_CODE_COUNT} codes"
        );
        for code in &codes {
            assert_eq!(
                code.len(),
                16,
                "each code must be 16 chars (80-bit entropy); got {} chars",
                code.len()
            );
        }
        let unique: std::collections::HashSet<&String> = codes.iter().collect();
        assert_eq!(unique.len(), codes.len(), "all codes must be unique");
    }

    #[test]
    fn totp_enrollment_debug_is_redacted() {
        let enrollment = TotpEnrollment {
            secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            account: "ann@example.com".to_string(),
            recovery_codes: RecoveryCodes::new(vec!["ABC123XY".to_string()]),
        };
        let debug = format!("{enrollment:?}");
        assert!(
            debug.contains("REDACTED"),
            "debug should show REDACTED: {debug}"
        );
        assert!(
            !debug.contains("JBSWY3DPEHPK3PXP"),
            "must not reveal secret"
        );
        assert!(
            !debug.contains("ABC123XY"),
            "must not reveal recovery codes"
        );
    }
}
