use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::Argon2;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use pbkdf2::pbkdf2;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::error::IdentityError;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PepperKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for PepperKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PepperKey([REDACTED])")
    }
}

impl PepperKey {
    pub fn new(bytes: Vec<u8>) -> Result<Self, IdentityError> {
        if bytes.len() < 32 {
            return Err(IdentityError::InvalidInput {
                reason: format!("pepper key must be at least 32 bytes, got {}", bytes.len()),
            });
        }
        Ok(Self { bytes })
    }

    pub fn from_hex(hex: &str) -> Result<Self, IdentityError> {
        let bytes = hex::decode(hex).map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid pepper hex: {e}"),
        })?;
        Self::new(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone)]
pub struct PepperConfig {
    pub active_version: u32,
    pub active_key: PepperKey,
    pub previous_version: Option<u32>,
    pub previous_key: Option<PepperKey>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CleartextPassword {
    bytes: Vec<u8>,
}

impl fmt::Debug for CleartextPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CleartextPassword(***)")
    }
}

impl CleartextPassword {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn from_string(s: String) -> Self {
        Self {
            bytes: s.into_bytes(),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PasswordAlgorithm {
    Argon2id,
    Bcrypt,
    Scrypt,
    Pbkdf2Sha256,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub algorithm: PasswordAlgorithm,
    pub hash: String,
    pub created_at: i64,
    #[serde(default)]
    pub pepper_version: Option<u32>,
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredential")
            .field("algorithm", &self.algorithm)
            .field("hash", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("pepper_version", &self.pepper_version)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct CredentialConfig {
    pub memory_cost_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
    pub pepper: Option<PepperConfig>,
}

impl Default for CredentialConfig {
    fn default() -> Self {
        Self {
            memory_cost_kib: 19_456,
            time_cost: 2,
            parallelism: 1,
            pepper: None,
        }
    }
}

pub const OWASP_ARGON2_MIN_MEMORY_KIB_T2: u32 = 19_456;

pub const OWASP_ARGON2_MIN_MEMORY_KIB_T1: u32 = 47_104;

pub const ARGON2_MAX_MEMORY_KIB: u32 = work_factor::MAX_ARGON2_M;
pub const ARGON2_MAX_TIME_COST: u32 = work_factor::MAX_ARGON2_T;
pub const ARGON2_MAX_PARALLELISM: u32 = work_factor::MAX_ARGON2_P;

pub fn validate_argon2_cost(memory_cost_kib: u32, time_cost: u32) -> Result<(), String> {
    let ok = (time_cost >= 2 && memory_cost_kib >= OWASP_ARGON2_MIN_MEMORY_KIB_T2)
        || (time_cost >= 1 && memory_cost_kib >= OWASP_ARGON2_MIN_MEMORY_KIB_T1);
    if ok {
        return Ok(());
    }
    Err(format!(
        "Argon2id cost (memory_cost {memory_cost_kib} KiB, time_cost {time_cost}) is below the \
         OWASP Password Storage Cheat Sheet floor. Use at least \
         {OWASP_ARGON2_MIN_MEMORY_KIB_T2} KiB with time_cost 2, or \
         {OWASP_ARGON2_MIN_MEMORY_KIB_T1} KiB with time_cost 1. Weaker parameters make \
         offline cracking of a stolen credential store materially cheaper."
    ))
}

impl CredentialConfig {
    #[must_use]
    pub fn meets_owasp_floor(&self) -> bool {
        validate_argon2_cost(self.memory_cost_kib, self.time_cost).is_ok()
    }

    pub fn fast_for_testing() -> Self {
        Self {
            memory_cost_kib: 256,
            time_cost: 1,
            parallelism: 1,
            pepper: None,
        }
    }

    pub fn fast_for_testing_with_pepper(active_version: u32, active_key: PepperKey) -> Self {
        Self {
            pepper: Some(PepperConfig {
                active_version,
                active_key,
                previous_version: None,
                previous_key: None,
            }),
            ..Self::fast_for_testing()
        }
    }

    fn to_argon2(&self) -> Result<Argon2<'static>, IdentityError> {
        let params =
            argon2::Params::new(self.memory_cost_kib, self.time_cost, self.parallelism, None)
                .map_err(|e| IdentityError::InvalidInput {
                    reason: format!("invalid Argon2id parameters: {e}"),
                })?;
        Ok(Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        ))
    }
}

fn apply_pepper(password_bytes: &[u8], pepper: &PepperKey) -> Vec<u8> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(pepper.as_bytes())
        .expect("HMAC accepts any key length — invariant: PepperKey::new validates ≥32 bytes");
    mac.update(password_bytes);
    mac.finalize().into_bytes().to_vec()
}

pub fn hash_password(
    password: &CleartextPassword,
    config: &CredentialConfig,
    created_at: i64,
) -> Result<StoredCredential, IdentityError> {
    let argon2 = config.to_argon2()?;
    let salt = SaltString::generate(&mut OsRng);

    let (effective_input, pepper_version) = if let Some(pepper_cfg) = &config.pepper {
        let peppered = apply_pepper(password.as_bytes(), &pepper_cfg.active_key);
        (peppered, Some(pepper_cfg.active_version))
    } else {
        (password.as_bytes().to_vec(), None)
    };

    let hash =
        argon2
            .hash_password(&effective_input, &salt)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("password hashing failed: {e}"),
            })?;

    Ok(StoredCredential {
        algorithm: PasswordAlgorithm::Argon2id,
        hash: hash.to_string(),
        created_at,
        pepper_version,
    })
}

#[allow(dead_code)]
pub(crate) fn verify_password(
    password: &CleartextPassword,
    credential: &StoredCredential,
) -> Result<bool, IdentityError> {
    verify_hash(password, &credential.hash)
}

pub fn verify_password_with_pepper(
    password: &CleartextPassword,
    credential: &StoredCredential,
    config: &CredentialConfig,
) -> Result<(bool, bool), IdentityError> {
    let Some(pepper_cfg) = &config.pepper else {
        let matches = verify_hash(password, &credential.hash)?;
        let needs_rehash = matches && credential.pepper_version.is_some();
        return Ok((matches, needs_rehash));
    };

    match credential.pepper_version {
        Some(v) if v == pepper_cfg.active_version => {
            let peppered = apply_pepper(password.as_bytes(), &pepper_cfg.active_key);
            let pw_peppered = CleartextPassword::new(peppered);
            let matches = verify_hash(&pw_peppered, &credential.hash)?;
            Ok((matches, false))
        }
        Some(v) if pepper_cfg.previous_version == Some(v) && pepper_cfg.previous_key.is_some() => {
            let prev_key = pepper_cfg.previous_key.as_ref().expect("checked is_some");
            let peppered = apply_pepper(password.as_bytes(), prev_key);
            let pw_peppered = CleartextPassword::new(peppered);
            let matches = verify_hash(&pw_peppered, &credential.hash)?;
            Ok((matches, matches))
        }
        Some(_) => Ok((false, false)),
        None => {
            let matches = verify_hash(password, &credential.hash)?;
            Ok((matches, matches))
        }
    }
}

pub(crate) fn argon2_params_need_rehash(hash_str: &str, config: &CredentialConfig) -> bool {
    if !hash_str.starts_with("$argon2id$") {
        return false;
    }
    let mut m: Option<u32> = None;
    let mut t: Option<u32> = None;
    let mut p: Option<u32> = None;
    for seg in hash_str.split('$') {
        if seg.contains("m=") {
            for kv in seg.split(',') {
                if let Some(v) = kv.strip_prefix("m=") {
                    m = v.parse().ok();
                } else if let Some(v) = kv.strip_prefix("t=") {
                    t = v.parse().ok();
                } else if let Some(v) = kv.strip_prefix("p=") {
                    p = v.parse().ok();
                }
            }
            break;
        }
    }
    m.map_or(false, |v| v != config.memory_cost_kib)
        || t.map_or(false, |v| v != config.time_cost)
        || p.map_or(false, |v| v != config.parallelism)
}

static HASH_VERIFICATIONS: AtomicU64 = AtomicU64::new(0);

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn hash_verification_count() -> u64 {
    HASH_VERIFICATIONS.load(Ordering::Relaxed)
}

mod work_factor {
    pub(super) const MAX_BCRYPT_COST: u32 = 17;
    pub(super) const MAX_ARGON2_M: u32 = 1_048_576;
    pub(super) const MAX_ARGON2_T: u32 = 64;
    pub(super) const MAX_ARGON2_P: u32 = 16;
    pub(super) const MAX_SCRYPT_LN: u32 = 20;
    pub(super) const MAX_SCRYPT_R: u32 = 32;
    pub(super) const MAX_SCRYPT_P: u32 = 16;
}

fn phc_param_within(
    parsed: &PasswordHash<'_>,
    name: &str,
    max: u32,
    algorithm: &str,
) -> Result<(), IdentityError> {
    let Some(value) = parsed.params.get(name) else {
        return Ok(());
    };
    let Ok(n) = value.decimal() else {
        return Ok(());
    };
    if n > max {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "{algorithm} parameter {name}={n} exceeds the maximum this server will \
                 verify ({max}); the stored hash chooses the work factor, so an unbounded \
                 one lets it choose the server's CPU and memory cost"
            ),
        });
    }
    Ok(())
}

fn argon2_params_within(parsed: &PasswordHash<'_>) -> Result<(), IdentityError> {
    phc_param_within(parsed, "m", work_factor::MAX_ARGON2_M, "argon2")?;
    phc_param_within(parsed, "t", work_factor::MAX_ARGON2_T, "argon2")?;
    phc_param_within(parsed, "p", work_factor::MAX_ARGON2_P, "argon2")
}

fn scrypt_params_within(parsed: &PasswordHash<'_>) -> Result<(), IdentityError> {
    phc_param_within(parsed, "ln", work_factor::MAX_SCRYPT_LN, "scrypt")?;
    phc_param_within(parsed, "r", work_factor::MAX_SCRYPT_R, "scrypt")?;
    phc_param_within(parsed, "p", work_factor::MAX_SCRYPT_P, "scrypt")
}

static OVER_CEILING_SECRET_HASH_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn bcrypt_cost_within_limit(hash_str: &str) -> Result<(), IdentityError> {
    let Some(rest) = hash_str.get(4..) else {
        return Ok(());
    };
    let Some((cost_str, _)) = rest.split_once('$') else {
        return Ok(());
    };
    let Ok(cost) = cost_str.parse::<u32>() else {
        return Ok(());
    };
    if cost > work_factor::MAX_BCRYPT_COST {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "bcrypt cost {cost} exceeds the maximum this server will verify ({}); \
                 the stored hash chooses the work factor, so an unbounded one lets it \
                 choose the server's CPU cost",
                work_factor::MAX_BCRYPT_COST
            ),
        });
    }
    Ok(())
}

pub(crate) fn verify_hash(
    password: &CleartextPassword,
    hash_str: &str,
) -> Result<bool, IdentityError> {
    HASH_VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
    if hash_str.starts_with("$2b$") || hash_str.starts_with("$2a$") || hash_str.starts_with("$2y$")
    {
        bcrypt_cost_within_limit(hash_str)?;
        return Ok(bcrypt::verify(password.as_bytes(), hash_str).unwrap_or(false));
    }

    if hash_str.starts_with("$pbkdf2-sha256$") {
        return verify_pbkdf2_sha256(password.as_bytes(), hash_str);
    }

    let parsed = PasswordHash::new(hash_str).map_err(|e| IdentityError::InvalidInput {
        reason: format!("invalid password hash format: {e}"),
    })?;

    let alg_id = parsed.algorithm;
    if alg_id == argon2::ARGON2ID_IDENT {
        argon2_params_within(&parsed)?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    } else if alg_id == scrypt::ALG_ID {
        scrypt_params_within(&parsed)?;
        Ok(scrypt::Scrypt
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    } else {
        Err(IdentityError::InvalidInput {
            reason: format!("unsupported password hash algorithm: {alg_id}"),
        })
    }
}

const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;

fn pbkdf2_iterations(params: &str) -> Result<u32, IdentityError> {
    let iterations = params
        .strip_prefix("i=")
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: format!("invalid pbkdf2 iterations: {params}"),
        })?;
    if iterations == 0 {
        return Err(IdentityError::InvalidInput {
            reason: "pbkdf2 iterations must be non-zero".to_string(),
        });
    }
    if iterations > PBKDF2_MAX_ITERATIONS {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "pbkdf2 iterations {iterations} exceeds the maximum this server will \
                 verify ({PBKDF2_MAX_ITERATIONS}); the stored hash chooses the work \
                 factor, so an unbounded one lets it choose the server's CPU cost"
            ),
        });
    }
    Ok(iterations)
}

struct Pbkdf2Sha256Hash {
    iterations: u32,
    salt: Vec<u8>,
    digest: Vec<u8>,
}

fn verify_pbkdf2_sha256(password: &[u8], hash_str: &str) -> Result<bool, IdentityError> {
    let parsed = parse_pbkdf2_sha256(hash_str)?;
    let mut derived = vec![0u8; parsed.digest.len()];
    pbkdf2::<Hmac<Sha256>>(password, &parsed.salt, parsed.iterations, &mut derived).map_err(
        |e| IdentityError::InvalidInput {
            reason: format!("pbkdf2 derivation failed: {e}"),
        },
    )?;

    Ok(derived.ct_eq(&parsed.digest).into())
}

fn parse_pbkdf2_sha256(hash_str: &str) -> Result<Pbkdf2Sha256Hash, IdentityError> {
    let mut parts = hash_str.split('$');
    let _empty = parts.next();
    let algo = parts.next().ok_or_else(|| IdentityError::InvalidInput {
        reason: "invalid pbkdf2 hash: missing algorithm".to_string(),
    })?;
    if algo != "pbkdf2-sha256" {
        return Err(IdentityError::InvalidInput {
            reason: format!("unexpected pbkdf2 variant: {algo}"),
        });
    }
    let params = parts.next().ok_or_else(|| IdentityError::InvalidInput {
        reason: "invalid pbkdf2 hash: missing parameters".to_string(),
    })?;
    let iterations = pbkdf2_iterations(params)?;
    let salt_b64 = parts.next().ok_or_else(|| IdentityError::InvalidInput {
        reason: "invalid pbkdf2 hash: missing salt".to_string(),
    })?;
    let hash_b64 = parts.next().ok_or_else(|| IdentityError::InvalidInput {
        reason: "invalid pbkdf2 hash: missing hash".to_string(),
    })?;
    if parts.next().is_some() {
        return Err(IdentityError::InvalidInput {
            reason: "invalid pbkdf2 hash: trailing data".to_string(),
        });
    }

    let salt = STANDARD_NO_PAD
        .decode(salt_b64)
        .map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid pbkdf2 salt: {e}"),
        })?;
    let digest = STANDARD_NO_PAD
        .decode(hash_b64)
        .map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid pbkdf2 hash: {e}"),
        })?;
    if digest.len() < PBKDF2_MIN_DIGEST_BYTES {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "pbkdf2 digest of {} bytes is shorter than {PBKDF2_MIN_DIGEST_BYTES}",
                digest.len()
            ),
        });
    }
    Ok(Pbkdf2Sha256Hash {
        iterations,
        salt,
        digest,
    })
}

const PBKDF2_MIN_DIGEST_BYTES: usize = 16;

pub(crate) fn check_importable_hash(hash_str: &str) -> Result<(), IdentityError> {
    let invalid = |reason: String| IdentityError::InvalidInput { reason };
    if hash_str.starts_with("$2a$") || hash_str.starts_with("$2b$") || hash_str.starts_with("$2y$")
    {
        hash_str
            .parse::<bcrypt::HashParts>()
            .map_err(|_| invalid("malformed bcrypt hash".to_string()))?;
        return bcrypt_cost_within_limit(hash_str);
    }
    if hash_str.starts_with("$pbkdf2-sha256$") {
        parse_pbkdf2_sha256(hash_str)?;
        return Ok(());
    }
    if hash_str.starts_with("$argon2id$") || hash_str.starts_with("$scrypt$") {
        let parsed = PasswordHash::new(hash_str)
            .map_err(|e| invalid(format!("invalid password hash format: {e}")))?;
        if parsed.salt.is_none() || parsed.hash.is_none() {
            return Err(invalid(
                "password hash has no salt or no digest".to_string(),
            ));
        }
        if parsed.algorithm == argon2::ARGON2ID_IDENT {
            argon2_params_within(&parsed)?;
            argon2::Params::try_from(&parsed)
                .map_err(|e| invalid(format!("invalid argon2 parameters: {e}")))?;
        } else {
            scrypt_params_within(&parsed)?;
            scrypt::Params::try_from(&parsed)
                .map_err(|e| invalid(format!("invalid scrypt parameters: {e}")))?;
        }
        return Ok(());
    }
    Err(invalid(
        "unsupported password hash format: Hearth verifies bcrypt ($2a$, $2b$, $2y$), \
         $argon2id$, $scrypt$ and $pbkdf2-sha256$"
            .to_string(),
    ))
}

pub(crate) fn hash_raw_secret(
    secret: &[u8],
    config: &CredentialConfig,
) -> Result<String, IdentityError> {
    let argon2 = config.to_argon2()?;
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2
        .hash_password(secret, &salt)
        .map_err(|e| IdentityError::InvalidInput {
            reason: format!("secret hashing failed: {e}"),
        })?;
    Ok(hash.to_string())
}

pub(crate) fn verify_raw_secret(secret: &[u8], hash_str: &str) -> Result<bool, IdentityError> {
    HASH_VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
    let parsed = PasswordHash::new(hash_str).map_err(|e| IdentityError::InvalidInput {
        reason: format!("invalid hash format: {e}"),
    })?;
    if let Err(e) = argon2_params_within(&parsed) {
        if OVER_CEILING_SECRET_HASH_LOGGED.swap(true, Ordering::Relaxed) {
            tracing::debug!(reason = %e, "refused to verify a secret against an over-ceiling hash");
        } else {
            tracing::warn!(
                reason = %e,
                "refused to verify a secret against a stored Argon2 hash whose cost is above \
                 the server's ceiling; the secret is treated as not matching (logged once)"
            );
        }
        return Ok(false);
    }
    Ok(Argon2::default().verify_password(secret, &parsed).is_ok())
}

pub(crate) const FAST_CLIENT_SECRET_PREFIX: &str = "$hearth-sha256$v=1$";

const DUMMY_FAST_CLIENT_SECRET_HASH: &str =
    "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

static FAST_SECRET_VERIFICATIONS: AtomicU64 = AtomicU64::new(0);

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn fast_secret_verification_count() -> u64 {
    FAST_SECRET_VERIFICATIONS.load(Ordering::Relaxed)
}

fn fast_client_secret_digest(secret: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = Sha256::digest(secret);
    let mut out = String::with_capacity(FAST_CLIENT_SECRET_PREFIX.len() + 43);
    out.push_str(FAST_CLIENT_SECRET_PREFIX);
    STANDARD_NO_PAD.encode_string(digest, &mut out);
    out
}

pub(crate) fn hash_generated_client_secret(
    secret: &crate::identity::oidc::GeneratedClientSecret,
) -> String {
    fast_client_secret_digest(secret.expose().as_bytes())
}

pub(crate) fn is_fast_client_secret_hash(stored: &str) -> bool {
    stored.starts_with(FAST_CLIENT_SECRET_PREFIX)
}

pub(crate) fn validate_stored_client_secret_hash(stored: &str) -> Result<(), IdentityError> {
    if let Some(digest) = stored.strip_prefix(FAST_CLIENT_SECRET_PREFIX) {
        let decodes_to_a_digest = digest.len() == 43
            && STANDARD_NO_PAD
                .decode(digest)
                .is_ok_and(|bytes| bytes.len() == 32);
        if decodes_to_a_digest {
            return Ok(());
        }
        return Err(IdentityError::InvalidInput {
            reason: "malformed $hearth-sha256$v=1$ client secret hash".to_string(),
        });
    }
    if let Ok(parsed) = PasswordHash::new(stored) {
        if parsed.algorithm.as_str() == "argon2id" && parsed.hash.is_some() {
            return argon2_params_within(&parsed);
        }
    }
    Err(IdentityError::InvalidInput {
        reason: "unsupported client secret hash format: expected $argon2id$ or \
                 $hearth-sha256$v=1$"
            .to_string(),
    })
}

fn verify_fast_client_secret(secret: &[u8], stored: &str) -> bool {
    FAST_SECRET_VERIFICATIONS.fetch_add(1, Ordering::Relaxed);
    let presented = fast_client_secret_digest(secret);
    crate::core::secrets::ct_eq_secret_str(&presented, stored)
}

pub(crate) fn verify_client_secret(secret: &[u8], stored: &str) -> Result<bool, IdentityError> {
    if is_fast_client_secret_hash(stored) {
        return Ok(verify_fast_client_secret(secret, stored));
    }
    verify_raw_secret(secret, stored)
}

pub(crate) fn verify_dummy_client_secret(secret: &[u8]) {
    let _ = verify_fast_client_secret(secret, DUMMY_FAST_CLIENT_SECRET_HASH);
}

pub(crate) fn compute_dummy_hash(config: &CredentialConfig) -> String {
    let argon2 = config.to_argon2().expect("default config should be valid");
    let salt = SaltString::generate(&mut OsRng);
    let dummy_password = b"dummy_password_for_timing_defense";
    argon2
        .hash_password(dummy_password, &salt)
        .expect("dummy hash should succeed")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> CredentialConfig {
        CredentialConfig::fast_for_testing()
    }

    #[test]
    fn owasp_floor_accepts_both_published_parameter_sets() {
        assert!(validate_argon2_cost(19_456, 2).is_ok());
        assert!(validate_argon2_cost(47_104, 1).is_ok());
        assert!(validate_argon2_cost(65_536, 3).is_ok());
    }

    #[test]
    fn owasp_floor_rejects_costs_below_the_published_sets() {
        for (m, t) in [
            (19_455_u32, 2_u32),
            (256, 1),
            (47_103, 1),
            (1_024, 3),
            (65_536, 0),
        ] {
            let err = validate_argon2_cost(m, t)
                .expect_err(&format!("m={m} t={t} must be refused by the OWASP floor"));
            assert!(
                err.contains("OWASP"),
                "refusal must name the standard it enforces, got: {err}"
            );
        }
    }

    #[test]
    fn the_production_default_credential_config_clears_the_floor() {
        let d = CredentialConfig::default();
        assert!(
            validate_argon2_cost(d.memory_cost_kib, d.time_cost).is_ok(),
            "the shipped production default must not be refused by its own floor"
        );
    }

    #[test]
    fn fast_for_testing_is_below_the_floor_and_reports_it() {
        let t = CredentialConfig::fast_for_testing();
        assert!(
            validate_argon2_cost(t.memory_cost_kib, t.time_cost).is_err(),
            "fast_for_testing is deliberately below the floor; the check must see that"
        );
        assert!(
            !t.meets_owasp_floor(),
            "meets_owasp_floor must agree with validate_argon2_cost"
        );
        assert!(CredentialConfig::default().meets_owasp_floor());
    }

    #[test]
    fn cleartext_password_debug_is_redacted() {
        let pw = CleartextPassword::from_string("supersecret".to_string());
        let debug = format!("{pw:?}");
        assert!(
            !debug.contains("supersecret"),
            "debug must not reveal password: {debug}"
        );
        assert!(
            debug.contains("***"),
            "debug should show redacted placeholder: {debug}"
        );
    }

    #[test]
    fn cleartext_password_as_bytes() {
        let pw = CleartextPassword::from_string("hello".to_string());
        assert_eq!(pw.as_bytes(), b"hello");
    }

    #[test]
    fn cleartext_password_from_raw_bytes() {
        let pw = CleartextPassword::new(vec![0x00, 0xFF, 0x42]);
        assert_eq!(pw.as_bytes(), &[0x00, 0xFF, 0x42]);
    }

    #[test]
    fn stored_credential_debug_redacts_hash() {
        let cred = StoredCredential {
            algorithm: PasswordAlgorithm::Argon2id,
            hash: "$argon2id$v=19$m=256,t=1,p=1$somesalt$somehash".to_string(),
            created_at: 1_000_000,
            pepper_version: None,
        };
        let debug = format!("{cred:?}");
        assert!(
            !debug.contains("somesalt"),
            "debug must not reveal salt: {debug}"
        );
        assert!(
            !debug.contains("somehash"),
            "debug must not reveal hash: {debug}"
        );
        assert!(
            debug.contains("REDACTED"),
            "debug should show REDACTED: {debug}"
        );
    }

    #[test]
    fn stored_credential_serde_roundtrip() {
        let cred = StoredCredential {
            algorithm: PasswordAlgorithm::Argon2id,
            hash: "$argon2id$v=19$m=256,t=1,p=1$salt$hash".to_string(),
            created_at: 1_000_000,
            pepper_version: Some(3),
        };
        let json = serde_json::to_string(&cred).expect("serialize");
        let deserialized: StoredCredential = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized.algorithm, cred.algorithm);
        assert_eq!(deserialized.hash, cred.hash);
        assert_eq!(deserialized.created_at, cred.created_at);
        assert_eq!(deserialized.pepper_version, cred.pepper_version);
    }

    #[test]
    fn stored_credential_pepper_version_serde_default() {
        let json =
            r#"{"algorithm":"Argon2id","hash":"$argon2id$v=19$m=256,t=1,p=1$x$y","created_at":0}"#;
        let cred: StoredCredential = serde_json::from_str(json).expect("deserialize legacy");
        assert_eq!(
            cred.pepper_version, None,
            "legacy credentials must deserialize with pepper_version=None"
        );
    }

    #[test]
    fn hash_and_verify_correct_password() {
        let config = test_config();
        let pw = CleartextPassword::from_string("correct-horse-battery-staple".to_string());
        let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

        assert_eq!(cred.algorithm, PasswordAlgorithm::Argon2id);
        assert!(
            cred.hash.starts_with("$argon2id$"),
            "hash should be PHC format"
        );

        let result = verify_password(&pw, &cred).expect("verify");
        assert!(result, "correct password should verify");
    }

    #[test]
    fn hash_and_verify_wrong_password() {
        let config = test_config();
        let pw = CleartextPassword::from_string("correct-password".to_string());
        let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

        let wrong = CleartextPassword::from_string("wrong-password".to_string());
        let result = verify_password(&wrong, &cred).expect("verify");
        assert!(!result, "wrong password should not verify");
    }

    #[test]
    fn different_hashes_for_same_password() {
        let config = test_config();
        let pw1 = CleartextPassword::from_string("same-password".to_string());
        let pw2 = CleartextPassword::from_string("same-password".to_string());
        let cred1 = hash_password(&pw1, &config, 1_000_000).expect("hash1");
        let cred2 = hash_password(&pw2, &config, 1_000_000).expect("hash2");

        assert_ne!(
            cred1.hash, cred2.hash,
            "same password should produce different hashes (different salts)"
        );
    }

    #[test]
    fn verify_bcrypt_hash() {
        let hash = bcrypt::hash(b"bcrypt-password", bcrypt::DEFAULT_COST).expect("bcrypt hash");
        let pw = CleartextPassword::from_string("bcrypt-password".to_string());
        let result = verify_hash(&pw, &hash).expect("verify");
        assert!(result, "correct password should verify against bcrypt hash");

        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = verify_hash(&wrong, &hash).expect("verify");
        assert!(
            !result,
            "wrong password should not verify against bcrypt hash"
        );
    }

    #[test]
    fn verify_bcrypt_2y_hash() {
        let canonical = bcrypt::hash(b"TestMigration1!", 4).expect("bcrypt hash");
        let php_variant = canonical.replacen("$2b$", "$2y$", 1);
        assert!(php_variant.starts_with("$2y$"), "prefix swap sanity check");

        let pw = CleartextPassword::from_string("TestMigration1!".to_string());
        let result = verify_hash(&pw, &php_variant).expect("verify_hash must not error on $2y$");
        assert!(result, "$2y$ hash must verify against the correct password");

        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = verify_hash(&wrong, &php_variant).expect("verify_hash must not error on $2y$");
        assert!(!result, "$2y$ hash must reject a wrong password");
    }

    #[test]
    fn verify_scrypt_hash() {
        use password_hash::PasswordHasher;
        let params = scrypt::Params::new(8, 1, 1, 32).expect("scrypt params");
        let salt = SaltString::generate(&mut OsRng);
        let scrypt_hasher = scrypt::Scrypt;
        let hash = scrypt_hasher
            .hash_password_customized(b"scrypt-password", None, None, params, &salt)
            .expect("scrypt hash");

        let pw = CleartextPassword::from_string("scrypt-password".to_string());
        let result = verify_hash(&pw, &hash.to_string()).expect("verify");
        assert!(result, "correct password should verify against scrypt hash");

        let wrong = CleartextPassword::from_string("wrong".to_string());
        let result = verify_hash(&wrong, &hash.to_string()).expect("verify");
        assert!(
            !result,
            "wrong password should not verify against scrypt hash"
        );
    }

    fn build_pbkdf2_phc(password: &[u8], iterations: u32, salt: &[u8]) -> String {
        let mut derived = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(password, salt, iterations, &mut derived)
            .expect("pbkdf2 derivation");
        format!(
            "$pbkdf2-sha256$i={iterations}${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(derived),
        )
    }

    #[test]
    fn sibling_verifiers_refuse_an_absurd_work_factor() {
        let pw = CleartextPassword::from_string("pw".to_string());

        let err = verify_hash(
            &pw,
            "$2b$31$abcdefghijklmnopqrstuvwxyz012345678901234567890123",
        )
        .expect_err("bcrypt cost 31 must be refused");
        assert!(err.to_string().contains("bcrypt cost 31"), "got: {err}");

        let err = verify_hash(
            &pw,
            "$argon2id$v=19$m=4294967295,t=2,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
        )
        .expect_err("a four-terabyte argon2 memory parameter must be refused");
        assert!(err.to_string().contains("argon2 parameter m"), "got: {err}");

        let err = verify_hash(
            &pw,
            "$scrypt$ln=40,r=8,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
        )
        .expect_err("an absurd scrypt ln must be refused");
        assert!(
            err.to_string().contains("scrypt parameter ln"),
            "got: {err}"
        );
    }

    #[test]
    fn sibling_verifiers_still_accept_recommended_parameters() {
        let pw = CleartextPassword::from_string("correct horse".to_string());

        let stored = hash_password(&pw, &CredentialConfig::default(), 0).expect("hash");
        assert!(
            verify_hash(&pw, &stored.hash).expect("verify"),
            "the default argon2 parameters must still verify"
        );

        for cost in [10u32, 14] {
            let h = bcrypt::hash(pw.as_bytes(), cost).expect("bcrypt hash");
            assert!(
                verify_hash(&pw, &h).expect("bcrypt verify must be attempted, not refused"),
                "bcrypt cost {cost} must still verify"
            );
        }
    }

    #[test]
    fn pbkdf2_iterations_are_bounded() {
        let err = pbkdf2_iterations(&format!("i={}", u32::MAX))
            .expect_err("an absurd work factor must be refused");
        assert!(
            err.to_string().contains("exceeds the maximum"),
            "the refusal must say what is wrong; got: {err}"
        );

        let err = pbkdf2_iterations(&format!("i={}", PBKDF2_MAX_ITERATIONS + 1))
            .expect_err("one over the ceiling must be refused");
        assert!(err.to_string().contains("exceeds the maximum"));
    }

    #[test]
    fn pbkdf2_iterations_still_accepts_real_world_counts() {
        assert_eq!(
            pbkdf2_iterations(&format!("i={PBKDF2_MAX_ITERATIONS}")).expect("ceiling is inclusive"),
            PBKDF2_MAX_ITERATIONS
        );
        for n in [27_500u32, 210_000, 600_000] {
            assert_eq!(
                pbkdf2_iterations(&format!("i={n}"))
                    .unwrap_or_else(|e| panic!("{n} must verify: {e}")),
                n
            );
        }
    }

    #[test]
    fn pbkdf2_iterations_still_refuses_zero() {
        assert!(pbkdf2_iterations("i=0").is_err());
        assert!(pbkdf2_iterations("nonsense").is_err());
    }

    #[test]
    fn verify_pbkdf2_sha256_correct_password() {
        let phc = build_pbkdf2_phc(b"keycloak-password", 1000, b"keycloak-salt-16");
        let pw = CleartextPassword::from_string("keycloak-password".to_string());
        assert!(
            verify_hash(&pw, &phc).expect("verify"),
            "should accept correct password"
        );
    }

    #[test]
    fn verify_pbkdf2_sha256_wrong_password() {
        let phc = build_pbkdf2_phc(b"keycloak-password", 1000, b"keycloak-salt-16");
        let wrong = CleartextPassword::from_string("different".to_string());
        assert!(
            !verify_hash(&wrong, &phc).expect("verify"),
            "should reject wrong password"
        );
    }

    #[test]
    fn verify_pbkdf2_sha256_via_stored_credential() {
        let phc = build_pbkdf2_phc(b"migrated-password", 1000, b"stable-salt-abc");
        let cred = StoredCredential {
            algorithm: PasswordAlgorithm::Pbkdf2Sha256,
            hash: phc,
            created_at: 1_000_000,
            pepper_version: None,
        };
        let pw = CleartextPassword::from_string("migrated-password".to_string());
        assert!(verify_password(&pw, &cred).expect("verify"));
    }

    #[test]
    fn verify_pbkdf2_sha256_rejects_malformed_phc() {
        let pw = CleartextPassword::from_string("x".to_string());
        let bad = "$pbkdf2-sha256$i=$c2FsdA$aGFzaA";
        assert!(verify_hash(&pw, bad).is_err(), "malformed PHC must error");
    }

    #[test]
    fn verify_pbkdf2_sha256_refuses_a_digest_shorter_than_16_bytes() {
        let pw = CleartextPassword::from_string("keycloak-password".to_string());
        let salt = STANDARD_NO_PAD.encode(b"keycloak-salt-16");
        let phc_with_digest_of = |len: usize| {
            let mut derived = vec![0u8; len];
            pbkdf2::<Hmac<Sha256>>(
                b"keycloak-password",
                b"keycloak-salt-16",
                1000,
                &mut derived,
            )
            .expect("pbkdf2 derivation");
            format!(
                "$pbkdf2-sha256$i=1000${salt}${}",
                STANDARD_NO_PAD.encode(derived)
            )
        };
        for len in [0, 1, 15] {
            let result = verify_hash(&pw, &phc_with_digest_of(len));
            assert!(
                matches!(
                    &result,
                    Err(IdentityError::InvalidInput { reason }) if reason.contains("shorter than 16")
                ),
                "a {len}-byte digest must be refused: {result:?}"
            );
        }
        assert!(
            verify_hash(&pw, &phc_with_digest_of(16)).expect("a 16-byte digest verifies"),
            "a 16-byte digest of the right password must verify"
        );
    }

    #[test]
    fn custom_params_respected() {
        let config = CredentialConfig {
            memory_cost_kib: 512,
            time_cost: 2,
            parallelism: 1,
            pepper: None,
        };
        let pw = CleartextPassword::from_string("test-password".to_string());
        let cred = hash_password(&pw, &config, 1_000_000).expect("hash");

        assert!(
            cred.hash.contains("m=512"),
            "hash should contain m=512: {}",
            cred.hash
        );
        assert!(
            cred.hash.contains("t=2"),
            "hash should contain t=2: {}",
            cred.hash
        );

        let result = verify_password(&pw, &cred).expect("verify");
        assert!(result, "custom-params hash should still verify");
    }

    #[test]
    fn default_credential_config_meets_owasp_2023_minimum() {
        let config = CredentialConfig::default();
        assert_eq!(
            config.memory_cost_kib, 19_456,
            "memory cost must be 19 MiB (OWASP 2023 minimum m=19456); see HEA-823"
        );
        assert_eq!(
            config.time_cost, 2,
            "time cost must be >= 2 iterations (OWASP 2023 minimum); see HEA-823"
        );
        assert_eq!(
            config.parallelism, 1,
            "parallelism must be >= 1 (OWASP 2023 minimum); see HEA-823"
        );
    }

    #[test]
    fn params_need_rehash_detects_memory_change() {
        let config = CredentialConfig {
            memory_cost_kib: 512,
            time_cost: 2,
            parallelism: 1,
            pepper: None,
        };
        let pw = CleartextPassword::from_string("pw".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        assert!(!argon2_params_need_rehash(&cred.hash, &config));

        let new_config = CredentialConfig {
            memory_cost_kib: 1024,
            ..config.clone()
        };
        assert!(argon2_params_need_rehash(&cred.hash, &new_config));
    }

    #[test]
    fn params_need_rehash_detects_time_change() {
        let config = CredentialConfig {
            memory_cost_kib: 512,
            time_cost: 1,
            parallelism: 1,
            pepper: None,
        };
        let pw = CleartextPassword::from_string("pw".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        let new_config = CredentialConfig {
            time_cost: 3,
            ..config.clone()
        };
        assert!(argon2_params_need_rehash(&cred.hash, &new_config));
    }

    #[test]
    fn params_need_rehash_detects_parallelism_change() {
        let config = CredentialConfig {
            memory_cost_kib: 512,
            time_cost: 2,
            parallelism: 1,
            pepper: None,
        };
        let pw = CleartextPassword::from_string("pw".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");
        assert!(!argon2_params_need_rehash(&cred.hash, &config));
        let new_config = CredentialConfig {
            parallelism: 2,
            ..config.clone()
        };
        assert!(
            argon2_params_need_rehash(&cred.hash, &new_config),
            "parallelism change must trigger rehash (HSS-010)"
        );
    }

    #[test]
    fn params_need_rehash_false_for_non_argon2id() {
        let config = CredentialConfig::default();
        let bcrypt_hash = "$2b$12$fakebcrypthashfakebcrypthashfakebcrypthashfakebcrypt";
        assert!(!argon2_params_need_rehash(bcrypt_hash, &config));
    }

    #[test]
    fn dummy_hash_is_valid_argon2id() {
        let config = test_config();
        let dummy = compute_dummy_hash(&config);
        assert!(
            dummy.starts_with("$argon2id$"),
            "dummy hash should be argon2id"
        );

        let parsed = PasswordHash::new(&dummy).expect("should parse as PHC");
        assert_eq!(parsed.algorithm, argon2::ARGON2ID_IDENT);
    }

    #[test]
    fn password_algorithm_debug_is_safe() {
        let alg = PasswordAlgorithm::Argon2id;
        let debug = format!("{alg:?}");
        assert!(debug.contains("Argon2id"), "should show variant name");
    }

    #[test]
    fn cleartext_password_has_no_display() {
        fn assert_no_display<T: fmt::Debug>() {}
        assert_no_display::<CleartextPassword>();
    }

    fn test_pepper_key() -> PepperKey {
        PepperKey::new(vec![0xABu8; 32]).expect("32 bytes is valid")
    }

    #[allow(dead_code)]
    fn test_pepper_config(version: u32, key: PepperKey) -> PepperConfig {
        PepperConfig {
            active_version: version,
            active_key: key,
            previous_version: None,
            previous_key: None,
        }
    }

    #[test]
    fn pepper_key_too_short_is_rejected() {
        let result = PepperKey::new(vec![0u8; 31]);
        assert!(result.is_err(), "31 bytes should be rejected");
    }

    #[test]
    fn pepper_key_exactly_32_bytes_accepted() {
        let result = PepperKey::new(vec![0u8; 32]);
        assert!(result.is_ok(), "32 bytes should be accepted");
    }

    #[test]
    fn pepper_key_debug_is_redacted() {
        let key = test_pepper_key();
        let debug = format!("{key:?}");
        assert!(
            !debug.contains("AB") && !debug.contains("ab"),
            "pepper key debug must not reveal key bytes: {debug}"
        );
        assert!(
            debug.contains("REDACTED"),
            "pepper key debug should show REDACTED: {debug}"
        );
    }

    #[test]
    fn pepper_key_from_hex() {
        let key = PepperKey::from_hex(&"ab".repeat(32)).expect("valid hex");
        assert_eq!(key.as_bytes().len(), 32);
    }

    #[test]
    fn pepper_key_from_hex_too_short() {
        assert!(PepperKey::from_hex(&"ab".repeat(31)).is_err());
    }

    #[test]
    fn hash_with_pepper_embeds_pepper_version() {
        let key = test_pepper_key();
        let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
        let pw = CleartextPassword::from_string("correct-horse".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        assert_eq!(cred.pepper_version, Some(1), "pepper_version must be set");
    }

    #[test]
    fn hash_without_pepper_has_no_pepper_version() {
        let config = CredentialConfig::fast_for_testing();
        let pw = CleartextPassword::from_string("password".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");
        assert_eq!(cred.pepper_version, None);
    }

    #[test]
    fn verify_with_active_pepper_correct_password() {
        let key = PepperKey::new(vec![0x55u8; 32]).expect("ok");
        let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
        let pw = CleartextPassword::from_string("hunter2".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        let (matches, needs_rehash) =
            verify_password_with_pepper(&pw, &cred, &config).expect("verify");
        assert!(matches, "correct password should verify");
        assert!(!needs_rehash, "up-to-date pepper needs no rehash");
    }

    #[test]
    fn verify_with_active_pepper_wrong_password() {
        let key = PepperKey::new(vec![0x55u8; 32]).expect("ok");
        let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
        let pw = CleartextPassword::from_string("hunter2".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        let wrong = CleartextPassword::from_string("wrong".to_string());
        let (matches, needs_rehash) =
            verify_password_with_pepper(&wrong, &cred, &config).expect("verify");
        assert!(!matches, "wrong password must not verify");
        assert!(!needs_rehash, "wrong password produces no rehash");
    }

    #[test]
    fn verify_with_previous_pepper_triggers_rehash() {
        let old_key = PepperKey::new(vec![0x11u8; 32]).expect("ok");
        let old_config = CredentialConfig::fast_for_testing_with_pepper(1, old_key.clone());
        let pw = CleartextPassword::from_string("supersecret".to_string());
        let cred = hash_password(&pw, &old_config, 0).expect("hash with old pepper");
        assert_eq!(cred.pepper_version, Some(1));

        let new_key = PepperKey::new(vec![0x22u8; 32]).expect("ok");
        let rotated_config = CredentialConfig {
            pepper: Some(PepperConfig {
                active_version: 2,
                active_key: new_key,
                previous_version: Some(1),
                previous_key: Some(old_key),
            }),
            ..CredentialConfig::fast_for_testing()
        };

        let (matches, needs_rehash) =
            verify_password_with_pepper(&pw, &cred, &rotated_config).expect("verify");
        assert!(
            matches,
            "previous pepper should still verify during grace window"
        );
        assert!(needs_rehash, "previous pepper match must trigger rehash");
    }

    #[test]
    fn verify_with_unknown_pepper_version_rejected() {
        let key = PepperKey::new(vec![0x33u8; 32]).expect("ok");
        let mut cred = {
            let cfg = CredentialConfig::fast_for_testing_with_pepper(99, key.clone());
            let pw = CleartextPassword::from_string("pw".to_string());
            hash_password(&pw, &cfg, 0).expect("hash")
        };
        cred.pepper_version = Some(99);

        let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
        let pw = CleartextPassword::from_string("pw".to_string());
        let (matches, needs_rehash) =
            verify_password_with_pepper(&pw, &cred, &config).expect("verify");
        assert!(!matches, "unknown pepper version must be rejected");
        assert!(!needs_rehash);
    }

    #[test]
    fn verify_legacy_credential_triggers_rehash_when_pepper_configured() {
        let legacy_config = CredentialConfig::fast_for_testing();
        let pw = CleartextPassword::from_string("legacy_pass".to_string());
        let cred = hash_password(&pw, &legacy_config, 0).expect("hash");
        assert_eq!(cred.pepper_version, None);

        let key = PepperKey::new(vec![0x77u8; 32]).expect("ok");
        let peppered_config = CredentialConfig::fast_for_testing_with_pepper(1, key);

        let (matches, needs_rehash) =
            verify_password_with_pepper(&pw, &cred, &peppered_config).expect("verify");
        assert!(matches, "legacy credential should still verify");
        assert!(
            needs_rehash,
            "legacy credential must be flagged for pepper rehash"
        );
    }

    #[test]
    fn verify_no_pepper_config_no_pepper_version_unchanged() {
        let config = CredentialConfig::fast_for_testing();
        let pw = CleartextPassword::from_string("simple".to_string());
        let cred = hash_password(&pw, &config, 0).expect("hash");

        let (matches, needs_rehash) =
            verify_password_with_pepper(&pw, &cred, &config).expect("verify");
        assert!(matches);
        assert!(!needs_rehash);
    }

    #[test]
    fn different_peppers_produce_different_hashes() {
        let key_a = PepperKey::new(vec![0xAAu8; 32]).expect("ok");
        let key_b = PepperKey::new(vec![0xBBu8; 32]).expect("ok");
        let config_a = CredentialConfig::fast_for_testing_with_pepper(1, key_a);
        let config_b = CredentialConfig::fast_for_testing_with_pepper(2, key_b);
        let pw = CleartextPassword::from_string("same-password".to_string());
        let cred_a = hash_password(&pw, &config_a, 0).expect("hash a");
        let cred_b = hash_password(&pw, &config_b, 0).expect("hash b");
        assert_ne!(
            cred_a.hash, cred_b.hash,
            "different peppers must produce different hashes"
        );
    }

    #[test]
    fn wrong_pepper_does_not_verify() {
        let key_a = PepperKey::new(vec![0xAAu8; 32]).expect("ok");
        let key_b = PepperKey::new(vec![0xBBu8; 32]).expect("ok");
        let config_a = CredentialConfig::fast_for_testing_with_pepper(1, key_a);
        let config_b = CredentialConfig::fast_for_testing_with_pepper(1, key_b);
        let pw = CleartextPassword::from_string("same-password".to_string());
        let cred = hash_password(&pw, &config_a, 0).expect("hash");
        let (matches, _) = verify_password_with_pepper(&pw, &cred, &config_b).expect("verify");
        assert!(
            !matches,
            "wrong pepper key must not verify even with correct password"
        );
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
                let config = CredentialConfig::fast_for_testing();
                let pw = CleartextPassword::new(bytes);
                let _ = hash_password(&pw, &config, 1_000_000);
            }

            #[test]
            fn hash_roundtrip_always_verifies(s in ".{1,128}") {
                let config = CredentialConfig::fast_for_testing();
                let pw = CleartextPassword::from_string(s.clone());
                let cred = hash_password(&pw, &config, 1_000_000).expect("hash should succeed");
                let pw2 = CleartextPassword::from_string(s);
                let result = verify_password(&pw2, &cred).expect("verify should succeed");
                prop_assert!(result, "password should verify after hashing");
            }

            #[test]
            fn hash_roundtrip_with_pepper_always_verifies(s in ".{1,128}") {
                let key = PepperKey::new(vec![0xDEu8; 32]).expect("ok");
                let config = CredentialConfig::fast_for_testing_with_pepper(1, key);
                let pw = CleartextPassword::from_string(s.clone());
                let cred = hash_password(&pw, &config, 1_000_000).expect("hash should succeed");
                let pw2 = CleartextPassword::from_string(s);
                let (matches, needs_rehash) =
                    verify_password_with_pepper(&pw2, &cred, &config).expect("verify");
                prop_assert!(matches, "peppered password should verify after hashing");
                prop_assert!(!needs_rehash, "active pepper needs no rehash");
            }

            #[test]
            fn stored_credential_roundtrip(
                alg_idx in 0_usize..4,
                hash in ".*",
                created_at in any::<i64>(),
                pepper_version in proptest::option::of(any::<u32>()),
            ) {
                let algorithm = [
                    PasswordAlgorithm::Argon2id,
                    PasswordAlgorithm::Bcrypt,
                    PasswordAlgorithm::Scrypt,
                    PasswordAlgorithm::Pbkdf2Sha256,
                ][alg_idx].clone();
                let cred = StoredCredential { algorithm, hash, created_at, pepper_version };
                let bytes = crate::codec::encode(&cred).expect("encode");
                let dec: StoredCredential = crate::codec::decode(&bytes).expect("decode");
                prop_assert_eq!(&cred.algorithm, &dec.algorithm);
                prop_assert_eq!(&cred.hash, &dec.hash);
                prop_assert_eq!(cred.created_at, dec.created_at);
                prop_assert_eq!(cred.pepper_version, dec.pepper_version);
            }

            #[test]
            fn credential_history_roundtrip(
                items in proptest::collection::vec(
                    (0_usize..4, ".*", any::<i64>(), proptest::option::of(any::<u32>())),
                    0..5,
                )
            ) {
                let algorithms = [
                    PasswordAlgorithm::Argon2id,
                    PasswordAlgorithm::Bcrypt,
                    PasswordAlgorithm::Scrypt,
                    PasswordAlgorithm::Pbkdf2Sha256,
                ];
                let history: Vec<StoredCredential> = items
                    .into_iter()
                    .map(|(alg_idx, hash, created_at, pepper_version)| StoredCredential {
                        algorithm: algorithms[alg_idx].clone(),
                        hash,
                        created_at,
                        pepper_version,
                    })
                    .collect();
                let bytes = crate::codec::encode(history.as_slice()).expect("encode");
                let decoded: Vec<StoredCredential> = crate::codec::decode(&bytes).expect("decode");
                prop_assert_eq!(history.len(), decoded.len());
                for (orig, dec) in history.iter().zip(decoded.iter()) {
                    prop_assert_eq!(&orig.algorithm, &dec.algorithm);
                    prop_assert_eq!(&orig.hash, &dec.hash);
                    prop_assert_eq!(orig.created_at, dec.created_at);
                    prop_assert_eq!(orig.pepper_version, dec.pepper_version);
                }
            }
        }
    }

    use crate::identity::oidc::GeneratedClientSecret;

    fn secret_work(f: impl FnOnce()) -> (u64, u64) {
        let slow = hash_verification_count();
        let fast = fast_secret_verification_count();
        f();
        (
            hash_verification_count() - slow,
            fast_secret_verification_count() - fast,
        )
    }

    #[test]
    fn generated_client_secret_carries_256_bits_from_the_csprng() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let a = GeneratedClientSecret::generate();
        let b = GeneratedClientSecret::generate();
        let raw = URL_SAFE_NO_PAD
            .decode(a.expose())
            .expect("a generated secret is unpadded base64url");
        assert_eq!(raw.len(), 32, "256 bits of entropy, not a UUID's 122");
        assert_ne!(a.expose(), b.expose());
        assert_eq!(
            format!("{a:?}"),
            "GeneratedClientSecret(<redacted>)",
            "Debug must not reveal the plaintext"
        );
    }

    #[test]
    fn generated_secret_hash_is_self_describing_and_not_a_phc_argon2_string() {
        let secret = GeneratedClientSecret::generate();
        let stored = hash_generated_client_secret(&secret);
        assert!(
            stored.starts_with(FAST_CLIENT_SECRET_PREFIX),
            "fast hash must carry the {FAST_CLIENT_SECRET_PREFIX} prefix, got {stored:?}"
        );
        assert!(is_fast_client_secret_hash(&stored));
        assert!(
            !stored.contains(secret.expose()),
            "the stored form must not contain the plaintext"
        );
        let legacy = hash_raw_secret(b"caller-chosen", &test_config()).expect("argon2");
        assert!(legacy.starts_with("$argon2id$"));
        assert!(
            !is_fast_client_secret_hash(&legacy),
            "an Argon2id PHC string must never be mistaken for a fast hash"
        );
    }

    #[test]
    fn fast_hash_verifies_the_right_secret_with_no_argon2_work() {
        let secret = GeneratedClientSecret::generate();
        let stored = hash_generated_client_secret(&secret);

        let (slow, fast) = secret_work(|| {
            assert!(verify_client_secret(secret.expose().as_bytes(), &stored).expect("verify"));
        });
        assert_eq!(
            (slow, fast),
            (0, 1),
            "one SHA-256 verification, no Argon2id"
        );

        let (slow, fast) = secret_work(|| {
            assert!(!verify_client_secret(b"not-the-secret", &stored).expect("verify"));
        });
        assert_eq!(
            (slow, fast),
            (0, 1),
            "a WRONG secret for a fast client must cost no Argon2id either — \
             that is the amplification vector"
        );
    }

    #[test]
    fn legacy_argon2_client_secret_hashes_still_verify() {
        let stored = hash_raw_secret(b"legacy-secret", &test_config()).expect("argon2");
        let (slow, fast) = secret_work(|| {
            assert!(verify_client_secret(b"legacy-secret", &stored).expect("verify"));
            assert!(!verify_client_secret(b"wrong", &stored).expect("verify"));
        });
        assert_eq!((slow, fast), (2, 0), "legacy hashes are detected by format");
    }

    fn argon2id_hash_with(secret: &[u8], m: u32, t: u32, p: u32) -> String {
        let params = argon2::Params::new(m, t, p, None).expect("params");
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        argon2
            .hash_password(secret, &SaltString::generate(&mut OsRng))
            .expect("hash")
            .to_string()
    }

    #[test]
    fn client_secret_verification_refuses_argon2_costs_above_the_ceiling() {
        let over_t = argon2id_hash_with(b"right-secret", 8, work_factor::MAX_ARGON2_T + 1, 1);
        assert!(
            !verify_raw_secret(b"right-secret", &over_t).expect("a refusal is a non-match"),
            "a hash above the t ceiling must never verify, even with the right secret"
        );
        assert!(
            !verify_client_secret(b"right-secret", &over_t).expect("a refusal is a non-match"),
            "the client-secret dispatcher must inherit the refusal"
        );

        let within = argon2id_hash_with(b"right-secret", 8, work_factor::MAX_ARGON2_T, 1);
        assert!(verify_raw_secret(b"right-secret", &within).expect("verify"));

        let started = std::time::Instant::now();
        let absurd = "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
                      $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ";
        assert!(!verify_raw_secret(b"anything", absurd).expect("a refusal is a non-match"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the refusal must happen before the KDF runs"
        );
    }

    #[test]
    fn stored_client_secret_hash_validation_refuses_argon2_costs_above_the_ceiling() {
        for (hash, param) in [
            (
                "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
                 $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
                "argon2 parameter m",
            ),
            (
                "$argon2id$v=19$m=256,t=65,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
                "argon2 parameter t",
            ),
            (
                "$argon2id$v=19$m=256,t=1,p=17$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ",
                "argon2 parameter p",
            ),
        ] {
            let err = validate_stored_client_secret_hash(hash).expect_err(hash);
            assert!(err.to_string().contains(param), "{hash}: got {err}");
        }
        let ok = hash_raw_secret(b"s", &test_config()).expect("argon2");
        validate_stored_client_secret_hash(&ok).expect("the server's own hash must pass");
    }

    #[test]
    fn dummy_client_secret_verification_costs_exactly_what_the_fast_arm_costs() {
        let (slow, fast) = secret_work(|| verify_dummy_client_secret(b"anything"));
        assert_eq!(
            (slow, fast),
            (0, 1),
            "the unknown/public arms must do the fast arm's work — no more (Argon2id \
             would reveal client existence and keep the amplification), no less"
        );
    }

    #[test]
    fn malformed_fast_hashes_fail_closed() {
        let secret = GeneratedClientSecret::generate();
        let stored = hash_generated_client_secret(&secret);
        let truncated = &stored[..stored.len() - 4];
        assert!(!verify_client_secret(secret.expose().as_bytes(), truncated).expect("verify"));
        assert!(
            !verify_client_secret(secret.expose().as_bytes(), FAST_CLIENT_SECRET_PREFIX)
                .expect("verify")
        );
        let v2 = stored.replacen("v=1", "v=2", 1);
        assert!(!is_fast_client_secret_hash(&v2));
        let outcome = verify_client_secret(secret.expose().as_bytes(), &v2);
        assert!(
            matches!(outcome, Ok(false)),
            "an unknown fast-hash version must never verify, got {outcome:?}"
        );
    }

    #[test]
    fn importable_hash_accepts_each_format_that_sign_in_verifies() {
        use password_hash::PasswordHasher;
        let pw = CleartextPassword::from_string("import-pw".to_string());
        let salt = SaltString::generate(&mut OsRng);
        let scrypt_hash = scrypt::Scrypt
            .hash_password_customized(
                b"import-pw",
                None,
                None,
                scrypt::Params::new(8, 1, 1, 32).expect("scrypt params"),
                &salt,
            )
            .expect("scrypt hash")
            .to_string();
        let argon2_hash = hash_password(&pw, &CredentialConfig::fast_for_testing(), 0)
            .expect("argon2 hash")
            .hash;
        let bcrypt_hash = bcrypt::hash("import-pw", 4).expect("bcrypt hash");
        let hashes = [
            bcrypt_hash.replacen("$2b$", "$2y$", 1),
            bcrypt_hash,
            argon2_hash,
            scrypt_hash,
            build_pbkdf2_phc(b"import-pw", 1_000, b"import-salt"),
        ];
        for hash in &hashes {
            let prefix = &hash[..10];
            check_importable_hash(hash).unwrap_or_else(|e| panic!("{prefix}: {e}"));
            assert!(
                verify_hash(&pw, hash).expect("verify"),
                "{prefix}: the password must verify"
            );
        }
    }

    #[test]
    fn importable_hash_refuses_what_sign_in_cannot_verify() {
        let digest = STANDARD_NO_PAD.encode([7u8; 32]);
        let salt = "c29tZXNhbHQ";
        let bcrypt_cost_18 = bcrypt::hash("import-pw", 4)
            .expect("bcrypt hash")
            .replacen("$04$", "$18$", 1);
        let cases = [
            (String::new(), "unsupported password hash format"),
            (
                "5f4dcc3b5aa765d61d8327deb882cf99".to_string(),
                "unsupported password hash format",
            ),
            (
                format!("$argon2i$v=19$m=65536,t=2,p=1${salt}${digest}"),
                "unsupported password hash format",
            ),
            ("$2b$10$tooshort".to_string(), "malformed bcrypt hash"),
            (bcrypt_cost_18, "exceeds the maximum"),
            (
                format!("$argon2id$v=19$m=65536,t=2,p=1${salt}"),
                "no salt or no digest",
            ),
            (
                format!("$argon2id$v=19$m=7,t=1,p=1${salt}${digest}"),
                "invalid argon2 parameters",
            ),
            (
                format!("$argon2id$v=19$m=65536,t=2,p=1,x=3${salt}${digest}"),
                "invalid argon2 parameters",
            ),
            (
                format!("$argon2id$v=19$m=2097152,t=2,p=1${salt}${digest}"),
                "exceeds the maximum",
            ),
            (
                format!("$scrypt$ln=21,r=8,p=1${salt}${digest}"),
                "exceeds the maximum",
            ),
            (
                format!("$pbkdf2-sha256$i=2000001${salt}${digest}"),
                "exceeds the maximum",
            ),
            (format!("$pbkdf2-sha256$i=1000${salt}"), "missing hash"),
            (format!("$pbkdf2-sha256$i=1000${salt}$"), "shorter than 16"),
            (
                format!("$pbkdf2-sha256$i=1000${salt}$AAAAAAAAAAA"),
                "shorter than 16",
            ),
        ];
        for (hash, expected) in &cases {
            let err = check_importable_hash(hash)
                .expect_err("the import check must refuse this hash")
                .to_string();
            assert!(err.contains(expected), "{expected}: got {err}");
            if !hash.is_empty() {
                assert!(
                    !err.contains(hash.as_str()),
                    "the reason echoed the hash: {err}"
                );
            }
        }
    }
}
