use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use pbkdf2::pbkdf2;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::argon2_pool::{self, PooledArgon2};
use crate::identity::error::IdentityError;
use crate::identity::kdf_gate;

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

pub(crate) fn refuse_argon2_cost_above_limit(
    memory_cost_kib: Option<u32>,
    time_cost: Option<u32>,
) -> Result<(), String> {
    for (name, cost, limit) in [
        (
            "password_memory_cost",
            memory_cost_kib,
            ARGON2_MAX_MEMORY_KIB,
        ),
        ("password_time_cost", time_cost, ARGON2_MAX_TIME_COST),
    ] {
        if let Some(cost) = cost.filter(|cost| *cost > limit) {
            return Err(format!("{name} {cost} is above the limit of {limit}"));
        }
    }
    Ok(())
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

    fn to_argon2(&self) -> Result<PooledArgon2<'static>, IdentityError> {
        let params =
            argon2::Params::new(self.memory_cost_kib, self.time_cost, self.parallelism, None)
                .map_err(|e| IdentityError::InvalidInput {
                    reason: format!("invalid Argon2id parameters: {e}"),
                })?;
        Ok(PooledArgon2::new(
            argon2_pool::global(),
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
    let (effective_input, pepper_version) = if let Some(pepper_cfg) = &config.pepper {
        let peppered = apply_pepper(password.as_bytes(), &pepper_cfg.active_key);
        (peppered, Some(pepper_cfg.active_version))
    } else {
        (password.as_bytes().to_vec(), None)
    };

    Ok(StoredCredential {
        algorithm: PasswordAlgorithm::Argon2id,
        hash: argon2id(Zeroizing::new(effective_input), config, "password")?,
        created_at,
        pepper_version,
    })
}

fn argon2id(
    secret: Zeroizing<Vec<u8>>,
    config: &CredentialConfig,
    what: &str,
) -> Result<String, IdentityError> {
    let argon2 = config.to_argon2()?;
    let salt = SaltString::generate(&mut OsRng);
    kdf_gate::compute(move || {
        argon2
            .hash_password(&secret, &salt)
            .map(|hash| hash.to_string())
    })?
    .map_err(|e| IdentityError::InvalidInput {
        reason: format!("{what} hashing failed: {e}"),
    })
}

#[cfg(test)]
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
    m.is_some_and(|v| v != config.memory_cost_kib)
        || t.is_some_and(|v| v != config.time_cost)
        || p.is_some_and(|v| v != config.parallelism)
}

static HASH_VERIFICATIONS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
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

mod import_limit {
    pub(super) const ARGON2_KIB_PASSES: u64 = 8 * 19_456 * 2;
    pub(super) const ARGON2_KIB: u64 = 8 * 19_456;
    pub(super) const BCRYPT_COST: u32 = 13;
    pub(super) const SCRYPT_N_R_P: u64 = (1 << 17) * 8;
    pub(super) const PBKDF2_ROUNDS: u64 = 1_200_000;
    pub(super) const PBKDF2_BYTES: usize = 64;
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

pub(crate) const BCRYPT_MAX_BYTES: usize = 72;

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
    let password = Zeroizing::new(password.as_bytes().to_vec());
    let hash_str = hash_str.to_string();
    kdf_gate::compute(move || matches_hash(&password, &hash_str))?
}

fn matches_hash(password: &[u8], hash_str: &str) -> Result<bool, IdentityError> {
    if hash_str.starts_with("$2b$") || hash_str.starts_with("$2a$") || hash_str.starts_with("$2y$")
    {
        bcrypt_cost_within_limit(hash_str)?;
        return Ok(bcrypt::verify(password, hash_str).unwrap_or(false));
    }

    if hash_str.starts_with("$pbkdf2-sha256$") {
        return verify_pbkdf2_sha256(password, hash_str);
    }

    let parsed = PasswordHash::new(hash_str).map_err(|e| IdentityError::InvalidInput {
        reason: format!("invalid password hash format: {e}"),
    })?;

    let alg_id = parsed.algorithm;
    if alg_id == argon2::ARGON2ID_IDENT {
        argon2_params_within(&parsed)?;
        Ok(PooledArgon2::verifier(argon2_pool::global())
            .verify_password(password, &parsed)
            .is_ok())
    } else if alg_id == scrypt::ALG_ID {
        scrypt_params_within(&parsed)?;
        Ok(scrypt::Scrypt.verify_password(password, &parsed).is_ok())
    } else {
        Err(IdentityError::InvalidInput {
            reason: format!("unsupported password hash algorithm: {alg_id}"),
        })
    }
}

const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
const PBKDF2_MAX_ROUNDS: u64 = 2 * PBKDF2_MAX_ITERATIONS as u64;
const PBKDF2_MAX_BYTES: usize = 1024;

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
    Ok(iterations)
}

fn pbkdf2_iterations_within_limit(iterations: u32) -> Result<(), IdentityError> {
    if iterations > PBKDF2_MAX_ITERATIONS {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "pbkdf2 iterations {iterations} exceeds the maximum this server will \
                 verify ({PBKDF2_MAX_ITERATIONS}); the stored hash chooses the work \
                 factor, so an unbounded one lets it choose the server's CPU cost"
            ),
        });
    }
    Ok(())
}

struct Pbkdf2Sha256Hash {
    iterations: u32,
    salt: Vec<u8>,
    digest: Vec<u8>,
}

impl Pbkdf2Sha256Hash {
    fn rounds(&self) -> u64 {
        u64::from(self.iterations).saturating_mul(self.digest.len().div_ceil(32) as u64)
    }

    fn within_sign_in_limits(&self) -> Result<(), IdentityError> {
        pbkdf2_iterations_within_limit(self.iterations)?;
        let above = |what: String| {
            Err(IdentityError::InvalidInput {
                reason: format!("{what} exceeds the maximum this server will verify"),
            })
        };
        for (name, bytes) in [("salt", self.salt.len()), ("digest", self.digest.len())] {
            if bytes > PBKDF2_MAX_BYTES {
                return above(format!("pbkdf2 {name} of {bytes} bytes"));
            }
        }
        if self.rounds() > PBKDF2_MAX_ROUNDS {
            return above(format!("pbkdf2 cost of {} rounds", self.rounds()));
        }
        Ok(())
    }
}

fn verify_pbkdf2_sha256(password: &[u8], hash_str: &str) -> Result<bool, IdentityError> {
    let parsed = parse_pbkdf2_sha256(hash_str)?;
    parsed.within_sign_in_limits()?;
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

pub(crate) fn check_importable_hash(
    hash_str: &str,
    config: &CredentialConfig,
) -> Result<(), IdentityError> {
    usable_hash(hash_str, Some(config)).map_err(|e| match e {
        IdentityError::InvalidInput { reason } => IdentityError::InvalidInput {
            reason: format!(
                "{reason}; import the user without this hash and send the user a password email"
            ),
        },
        other => other,
    })
}

pub(crate) fn check_hash_can_sign_in(hash_str: &str) -> Result<(), IdentityError> {
    usable_hash(hash_str, None)
}

fn usable_hash(
    hash_str: &str,
    import_limit_of: Option<&CredentialConfig>,
) -> Result<(), IdentityError> {
    let invalid = |reason: String| IdentityError::InvalidInput { reason };
    if hash_str.starts_with("$2a$") || hash_str.starts_with("$2b$") || hash_str.starts_with("$2y$")
    {
        let cost = hash_str
            .parse::<bcrypt::HashParts>()
            .map_err(|_| invalid("malformed bcrypt hash".to_string()))?
            .get_cost();
        if import_limit_of.is_none() {
            return bcrypt_cost_within_limit(hash_str);
        }
        return within_import_limit(cost, import_limit::BCRYPT_COST, || {
            format!("bcrypt cost {cost}")
        });
    }
    if hash_str.starts_with("$pbkdf2-sha256$") {
        let parsed = parse_pbkdf2_sha256(hash_str)?;
        if import_limit_of.is_none() {
            return parsed.within_sign_in_limits();
        }
        for (name, bytes) in [("salt", parsed.salt.len()), ("digest", parsed.digest.len())] {
            within_import_limit(bytes, import_limit::PBKDF2_BYTES, || {
                format!("pbkdf2-sha256 {name} of {bytes} bytes")
            })?;
        }
        let (iterations, bytes) = (parsed.iterations, parsed.digest.len());
        let rounds = parsed.rounds();
        return within_import_limit(rounds, import_limit::PBKDF2_ROUNDS, || {
            format!(
                "pbkdf2-sha256 with {iterations} iterations for a {bytes}-byte digest \
                 ({rounds} rounds)"
            )
        });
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
            phc_param_within(&parsed, "p", work_factor::MAX_ARGON2_P, "argon2")?;
            let params = argon2::Params::try_from(&parsed)
                .map_err(|e| invalid(format!("invalid argon2 parameters: {e}")))?;
            if let Some(config) = import_limit_of {
                argon2_within_import_limit(&params, config)?;
            }
            return argon2_params_within(&parsed);
        }
        let params = scrypt::Params::try_from(&parsed)
            .map_err(|e| invalid(format!("invalid scrypt parameters: {e}")))?;
        let (log_n, r, p) = (params.log_n(), params.r(), params.p());
        let work = (1_u64 << log_n)
            .saturating_mul(r.into())
            .saturating_mul(p.into());
        if import_limit_of.is_some() {
            within_import_limit(work, import_limit::SCRYPT_N_R_P, || {
                format!("scrypt cost ln={log_n}, r={r}, p={p} (N x r x p = {work})")
            })?;
        }
        return scrypt_params_within(&parsed);
    }
    Err(invalid(
        "unsupported password hash format: Hearth verifies bcrypt ($2a$, $2b$, $2y$), \
         $argon2id$, $scrypt$ and $pbkdf2-sha256$"
            .to_string(),
    ))
}

fn argon2_within_import_limit(
    params: &argon2::Params,
    config: &CredentialConfig,
) -> Result<(), IdentityError> {
    let (memory, time) = (params.m_cost(), params.t_cost());
    let configured = u64::from(config.memory_cost_kib) * u64::from(config.time_cost);
    let work = u64::from(memory) * u64::from(time);
    within_import_limit(
        work,
        configured.max(import_limit::ARGON2_KIB_PASSES),
        || format!("argon2id cost m={memory}, t={time} (m x t = {work})"),
    )?;
    within_import_limit(
        memory.into(),
        import_limit::ARGON2_KIB.max(config.memory_cost_kib.into()),
        || format!("argon2id memory m={memory} KiB"),
    )
}

fn within_import_limit<T: Copy + PartialOrd + fmt::Display>(
    cost: T,
    limit: T,
    what: impl FnOnce() -> String,
) -> Result<(), IdentityError> {
    if cost <= limit {
        return Ok(());
    }
    Err(IdentityError::InvalidInput {
        reason: format!("{} is above the import limit of {limit}", what()),
    })
}

pub(crate) fn hash_raw_secret(
    secret: &[u8],
    config: &CredentialConfig,
) -> Result<String, IdentityError> {
    argon2id(Zeroizing::new(secret.to_vec()), config, "secret")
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
    let secret = Zeroizing::new(secret.to_vec());
    let hash_str = hash_str.to_string();
    Ok(kdf_gate::compute(move || {
        PasswordHash::new(&hash_str).is_ok_and(|parsed| {
            PooledArgon2::verifier(argon2_pool::global())
                .verify_password(&secret, &parsed)
                .is_ok()
        })
    })?)
}

pub(crate) const FAST_CLIENT_SECRET_PREFIX: &str = "$hearth-sha256$v=1$";

const DUMMY_FAST_CLIENT_SECRET_HASH: &str =
    "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

static FAST_SECRET_VERIFICATIONS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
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
    let nobodys_password = SaltString::generate(&mut OsRng);
    argon2
        .hash_password(nobodys_password.as_str().as_bytes(), &salt)
        .expect("dummy hash should succeed")
        .to_string()
}

#[cfg(test)]
mod tests;
