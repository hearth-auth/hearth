use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::audit::{
    Actor, AuditAction, AuditContext, AuditEngine, AuditMetadata, CreateAuditEvent,
};
use crate::core::{
    AgentId, ClientId, Clock, CustomClaims, EpochCell, ImportOutcome, OrganizationId, RealmId,
    SessionId, UserId,
};
use crate::identity::claims_config::{
    resolve_claims_for_target, ClaimEvaluationContext, ClaimTarget,
};
use crate::identity::credentials::{self, CleartextPassword, CredentialConfig, StoredCredential};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::session_version::SessionVersionStore;
fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

struct StackKeyBuf {
    buf: [u8; 128],
    len: usize,
    overflow: bool,
}

impl StackKeyBuf {
    fn new() -> Self {
        Self {
            buf: [0; 128],
            len: 0,
            overflow: false,
        }
    }

    fn as_str(&self) -> Option<&str> {
        if self.overflow {
            return None;
        }
        std::str::from_utf8(&self.buf[..self.len]).ok()
    }
}

impl std::fmt::Write for StackKeyBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.len.checked_add(bytes.len()) else {
            self.overflow = true;
            return Err(std::fmt::Error);
        };
        if end > self.buf.len() {
            self.overflow = true;
            return Err(std::fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

fn validate_agent_capabilities(caps: &[String]) -> Result<(), crate::identity::IdentityError> {
    if caps.len() > 50 {
        return Err(crate::identity::IdentityError::InvalidInput {
            reason: format!("too many capabilities: max 50 allowed, got {}", caps.len()),
        });
    }
    for cap in caps {
        if cap.len() > 256 {
            return Err(crate::identity::IdentityError::InvalidInput {
                reason: "each capability string must not exceed 256 characters".to_string(),
            });
        }
    }
    Ok(())
}

use crate::identity::magic_link::{
    self, PasswordLinkPurpose, StoredPasswordReset, MAGIC_LINK_EXPIRY_MICROS,
    PASSWORD_RESET_EXPIRY_MICROS, SET_PASSWORD_EXPIRY_MICROS,
};

pub(crate) fn validate_claim_payload(
    target: ClaimTarget,
    roles: &[String],
    groups: &[String],
    permissions: &[String],
) -> Result<(), IdentityError> {
    const MAX_PERMISSIONS: usize = 100;
    const MAX_ROLES: usize = 50;
    const MAX_GROUPS: usize = 50;
    const MAX_CLAIM_BYTES: usize = 8192;

    let target_prefix = match target {
        ClaimTarget::AccessToken => "access_token",
        ClaimTarget::IdToken => "id_token",
        ClaimTarget::UserInfo => "userinfo",
    };

    if permissions.len() > MAX_PERMISSIONS {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_permissions_per_token"),
            limit_value: MAX_PERMISSIONS,
            actual: permissions.len(),
        });
    }
    if roles.len() > MAX_ROLES {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_roles_per_token"),
            limit_value: MAX_ROLES,
            actual: roles.len(),
        });
    }
    if groups.len() > MAX_GROUPS {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_groups_per_token"),
            limit_value: MAX_GROUPS,
            actual: groups.len(),
        });
    }

    let payload = ClaimPayloadSize {
        roles,
        groups,
        permissions,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|e| IdentityError::Internal {
        reason: format!("token size serialization failed: {e}"),
    })?;
    if bytes.len() > MAX_CLAIM_BYTES {
        return Err(IdentityError::TokenTooLarge {
            limit: format!("{target_prefix}_claims_bytes_per_token"),
            limit_value: MAX_CLAIM_BYTES,
            actual: bytes.len(),
        });
    }

    Ok(())
}

const EMAIL_VERIFY_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

const EMAIL_RESERVED_MICROS: i64 = 90 * 24 * 60 * 60 * 1_000_000;

const EMAIL_CHANGE_TOKEN_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

const PROMPT_NONE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;

const PROMPT_NONE_MAX_PROBES: u32 = 50;

const SESSION_PAGE_WALK_MAX: usize = 2_000;

#[derive(Default)]
struct CreatedIndexWalk {
    sessions: Vec<Session>,
    first_walked: Option<SessionId>,
    last_walked: Option<SessionId>,
    more: bool,
}

const CLOCK_SKEW_SECS: i64 = 60;

const CLIENT_TOKEN_CUTOFF_PREFIX: &str = "client-cutoff:";

const AUDIENCE_TOKEN_CUTOFF_PREFIX: &str = "aud-cutoff:";

const AUDIENCE_CUTOFF_HASH_HEX_LEN: usize = 32;

fn audience_cutoff_hash_hex(aud: &str, out: &mut [u8; AUDIENCE_CUTOFF_HASH_HEX_LEN]) {
    use sha2::Digest as _;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha2::Sha256::digest(aud.as_bytes());
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (pair, byte) in pairs.iter_mut().zip(digest.iter()) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
}

const EPOCH_SYNC_INTERVAL_MICROS: i64 = 200_000;

const REALM_EPOCH_WINDOWS: usize = 1024;

fn realm_epoch_window(realm_id: &RealmId) -> usize {
    let (hi, lo) = realm_id.as_uuid().as_u64_pair();
    #[allow(clippy::cast_possible_truncation)]
    let hash = (hi ^ lo) as usize;
    hash & (REALM_EPOCH_WINDOWS - 1)
}

const SESSION_CACHE_MAX: usize = 4096;

const IMPORT_PIPELINE_DEPTH: usize = 64;

const RESTORE_PIPELINE_DEPTH: usize = WRITE_PIPELINE_DEPTH;

type ImportRows = Vec<(Vec<u8>, Vec<u8>)>;

enum ImportSlot {
    Done(Result<User, IdentityError>),
    Pending(User, crate::audit::AuditPendingWrite),
}

impl ImportSlot {
    fn leads_commit(&self) -> bool {
        matches!(self, Self::Pending(_, pending) if pending.handle.leads_commit())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredEmailVerification {
    user_id: String,
    created_at_micros: i64,
    used: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredEmailReservation {
    reserved_at_micros: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredSlugReservation {
    slug: String,
    expires_at_micros: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredEmailChangeToken {
    user_id: String,
    new_email: String,
    old_email: String,
    created_at_micros: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredPromptNoneTracker {
    count: u32,
    window_start_micros: i64,
}

use crate::identity::oidc::{
    OAuthClient, OidcConfig, OidcDiscoveryDocument, RefreshBindContext, StoredGrantFamily,
};
use crate::identity::tokens::{self, Audience, SigningKey, TokenClaims, TokenConfig, TokenPair};
use crate::identity::totp::{self, StoredMfaState};
use crate::identity::types::{
    Agent, AgentOwner, AgentStatus, ConsentKey, CreateOrganizationRequest, CreateUserRequest,
    ImportClientRequest, ImportUserRequest, Organization, OrganizationMembership,
    OrganizationStatus, Realm, RealmStatus, RegistrationPolicy, Session, SessionContext,
    SessionLimitPolicy, UpdateRealmRequest, UpdateUserRequest, User, UserStatus,
};
use crate::identity::validation;
use crate::identity::webauthn::{
    self, CeremonyType, StoredWebAuthnCredential, WebAuthnChallengeStore, WebAuthnCredentialInfo,
};
use crate::identity::IdentityEngine;
use crate::rbac::registry::{classify_scope_string, ScopeKind};
use crate::storage::write_pipeline::WRITE_PIPELINE_DEPTH;
use crate::storage::StorageEngine;

pub(super) mod aat;
mod advisory_lock;
pub(super) mod approval;
mod audit_metadata;
mod audit_record;
pub(crate) mod client_jwks;
mod consent;
mod control;
pub(super) mod cross_realm;
mod grant_family_revocation;
mod id_token_keys;
mod identity_engine;
mod mfa_single_use;
pub(super) mod oauth;
mod operator_token;
mod orphan_audit;
mod realm_cascade;
mod refresh_commit;
mod restore_records;
mod retired_keys;
mod scim_paging;
mod scope_grant;
mod search_merge;
mod sharded_cache;
mod single_use;
pub(super) mod spiffe;
mod start_up_window;
pub(super) mod txn;
mod user_search;
mod user_walk;

pub use start_up_window::StartUpWindow;

use audit_record::AuditGap;
use retired_keys::KeyFamily;
use sharded_cache::ShardedEpochMap;

#[derive(Clone, Debug, Default)]
pub struct TokenIssuanceContext {
    pub client_id: Option<crate::core::ClientId>,
    pub granted_scopes: BTreeSet<String>,
    pub oid: Option<String>,
    pub resource: Option<crate::core::Uri>,
    pub dpop_jkt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub max_failed_attempts: u32,
    pub lockout_duration_micros: i64,
    pub ip_max_attempts: u32,
    pub ip_window_micros: i64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lockout_duration_micros: 5 * 60 * 1_000_000,
            ip_max_attempts: 10,
            ip_window_micros: 60 * 1_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub ttl_micros: i64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl_micros: 24 * 60 * 60 * 1_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IdentityConfig {
    pub default_status: UserStatus,
    pub credential: CredentialConfig,
    pub session: SessionConfig,
    pub token: TokenConfig,
    pub oidc: OidcConfig,
    pub rate_limit: RateLimitConfig,
    pub cleanup: crate::identity::cleanup::CleanupConfig,
    pub cascade_chunk_size: usize,
    pub cascade_background_threshold: usize,
    pub reserved_slugs: Vec<String>,
    pub slug_cooldown_secs: u64,
    pub key_encryption_key: Option<crate::identity::key_encryption::StorageKek>,
    pub max_act_chain_depth: u8,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            default_status: UserStatus::Active,
            credential: CredentialConfig::default(),
            session: SessionConfig::default(),
            token: TokenConfig::default(),
            oidc: OidcConfig::default(),
            rate_limit: RateLimitConfig::default(),
            cleanup: crate::identity::cleanup::CleanupConfig::default(),
            cascade_chunk_size: 200,
            cascade_background_threshold: 1_000,
            reserved_slugs: Vec::new(),
            slug_cooldown_secs: 30 * 86_400,
            key_encryption_key: None,
            max_act_chain_depth: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct HeldSecondFactors {
    totp: bool,
    email_otp: bool,
    webauthn: bool,
}

impl HeldSecondFactors {
    fn any(self) -> bool {
        self.totp || self.email_otp || self.webauthn
    }

    fn any_besides_webauthn(self) -> bool {
        self.totp || self.email_otp
    }

    fn any_besides_email_otp(self) -> bool {
        self.totp || self.webauthn
    }
}

#[derive(Debug, Clone)]
struct AttemptTracker {
    failed_count: u32,
    last_failure_micros: i64,
}

fn remaining_lockout(
    tracker: &AttemptTracker,
    max_attempts: u32,
    lockout_micros: i64,
    now_micros: i64,
) -> Option<std::time::Duration> {
    if tracker.failed_count < max_attempts {
        return None;
    }
    let left =
        lockout_micros.saturating_sub(now_micros.saturating_sub(tracker.last_failure_micros));
    u64::try_from(left)
        .ok()
        .filter(|&micros| micros > 0)
        .map(std::time::Duration::from_micros)
}

const FAILURE_MEMORY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

#[derive(Serialize, Deserialize)]
struct RateTrackerBlob {
    failed_count: u64,
    last_failure_micros: i64,
}

#[derive(Deserialize)]
struct RateTrackerLastFailure {
    last_failure_micros: i64,
}

#[derive(Serialize, Deserialize)]
struct PasswordResetWatermark {
    #[serde(default)]
    at_micros: i64,
}

#[derive(Serialize)]
struct ClaimPayloadSize<'a> {
    roles: &'a [String],
    groups: &'a [String],
    permissions: &'a [String],
}

#[derive(Deserialize)]
struct ClientDataChallenge {
    #[serde(default)]
    challenge: Option<String>,
}

fn parse_blob(value: &[u8]) -> Option<(u32, i64)> {
    let blob = serde_json::from_slice::<RateTrackerBlob>(value).ok()?;
    Some((blob.failed_count as u32, blob.last_failure_micros))
}

fn failure_count_is_forgotten(
    tracker: &AttemptTracker,
    max_attempts: u32,
    now_micros: i64,
) -> bool {
    tracker.failed_count < max_attempts
        && now_micros.saturating_sub(tracker.last_failure_micros) >= FAILURE_MEMORY_MICROS
}

fn forget_failure_counts(
    map: &mut HashMap<String, AttemptTracker>,
    prefix: &str,
    max_attempts: u32,
    now_micros: i64,
) -> u64 {
    let before = map.len() as u64;
    map.retain(|key, t| {
        !(key.starts_with(prefix) && failure_count_is_forgotten(t, max_attempts, now_micros))
    });
    before.saturating_sub(map.len() as u64)
}

fn prune_rate_tracker(map: &mut HashMap<String, AttemptTracker>, cutoff_micros: i64) -> u64 {
    let before = map.len() as u64;
    map.retain(|_, t| t.last_failure_micros >= cutoff_micros);
    before.saturating_sub(map.len() as u64)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SamlStoredKey {
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) cert: Vec<u8>,
}

#[derive(Clone)]
struct RetiringSigningKey {
    deadline_secs: u64,
    key: Arc<SigningKey>,
}

pub struct EmbeddedIdentityEngine {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    config: IdentityConfig,
    rbac: Arc<dyn crate::rbac::RbacEngine>,
    audit: Arc<dyn AuditEngine>,
    dummy_hash: String,
    dummy_hashes: Mutex<std::collections::HashMap<RealmId, String>>,
    orphan_audit: orphan_audit::OrphanAuditLimiter,
    scim_page_memo: scim_paging::PositionMemo,
    signing_key: Arc<SigningKey>,
    realm_signing_keys: Arc<ShardedEpochMap<RealmId, Arc<SigningKey>>>,
    realm_retiring_keys: Arc<ShardedEpochMap<RealmId, Arc<Vec<RetiringSigningKey>>>>,
    realm_id_token_rsa_keys: Arc<ShardedEpochMap<RealmId, Arc<tokens::RsaIdTokenSigningKey>>>,
    realm_id_token_rsa_retiring_keys:
        Arc<ShardedEpochMap<RealmId, Arc<Vec<id_token_keys::RetiringRsaIdTokenKey>>>>,
    realm_key_epoch: Arc<ShardedEpochMap<RealmId, u64>>,
    control: Arc<control::ControlPlane>,
    control_worker: Vec<std::thread::JoinHandle<()>>,
    epoch_sync_after: AtomicI64,
    realm_epoch_due: Box<[AtomicI64]>,
    realm_status_cache: Arc<EpochCell<HashMap<RealmId, RealmStatus>>>,
    // INVARIANT: guard is always released inside a scoped block before any I/O or storage call.
    realm_saml_keys: Mutex<HashMap<String, Arc<crate::identity::tokens::RsaSigningKey>>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    attempt_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    mfa_attempt_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; no .await in scope.
    mfa_dek_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    magic_link_rate_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    password_reset_rate_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    registration_email_rate_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    registration_ip_rate_trackers: Mutex<HashMap<String, AttemptTracker>>,
    // INVARIANT: guard released before method returns; all callers are non-async helpers.
    ip_login_rate_trackers: Mutex<HashMap<String, AttemptTracker>>,
    webauthn_challenges: WebAuthnChallengeStore,
    // INVARIANT: inner (per-user) guard held only across the sync count-check + create window; no .await in scope.
    session_limit_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: inner (per-realm) guard held only across the sync JTI check-and-consume window; no .await in scope.
    jti_locks: advisory_lock::AdvisoryLockMap,
    token_redemption_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    // INVARIANT: outer guard released in scoped block before inner per-request lock is acquired.
    // INVARIANT: inner (per-request) guard held only across the sync read-check-mint-write window; no .await in scope.
    approval_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
    // INVARIANT: inner (per-txn) guard held only across the sync guard-read + sign + guard-write; no .await in scope.
    txn_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: guard held for the entire sync realm lifecycle operation; released when the method returns.
    realm_ops_lock: Mutex<()>,
    // INVARIANT: guard held for the entire sync org write operation; released when the method returns.
    org_write_lock: Mutex<()>,
    search_merge_lock: Mutex<std::collections::HashMap<RealmId, Vec<u8>>>,
    hibp: Arc<crate::identity::hibp::HibpClient>,
    pre_token_client: Arc<crate::identity::pre_token_webhook::PreTokenWebhookClient>,
    approval_client: Arc<crate::identity::approval_notifier::ApprovalWebhookClient>,
    sv_store: Arc<SessionVersionStore>,
    session_cache: Arc<control::SessionCache>,
    session_cache_gen: Arc<AtomicU64>,
    token_claims_cache: Arc<control::ClaimsCache>,
    token_claims_cache_gen: Arc<AtomicU64>,
    // INVARIANT: guard released before any I/O or storage call.
    dpop_nonce_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    blocked_dpop_jkt_cache: Arc<ShardedEpochMap<String, ()>>,
    revoked_jti_cache: Arc<ShardedEpochMap<String, i64>>,
    // INVARIANT: guard released before method returns; no .await in scope.
    agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor,
    // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
    // INVARIANT: inner (per-code) guard held only across the sync load + validate + delete window; no .await in scope.
    code_exchange_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    session_row_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: inner (per-family) guard held only across the sync rotation window; no .await in scope.
    grant_family_locks: advisory_lock::AdvisoryLockMap,
    // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
    // INVARIANT: inner (per-code) guard held only across the sync verify window; no .await in scope.
    otp_redemption_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl std::fmt::Debug for EmbeddedIdentityEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedIdentityEngine")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl crate::cluster::ReplicatedWriteObserver for EmbeddedIdentityEngine {
    fn on_replicated_put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) {
        self.rbac.on_replicated_row(realm_id, key);
        self.audit.on_replicated_row(realm_id, key);
        if keys::is_system_realm(realm_id) && key == keys::encode_control_epoch().as_slice() {
            match crate::storage::decode_u64_counter(Some(value)) {
                Ok(epoch) => self.control.signal(epoch),
                Err(err) => tracing::warn!(error = %err, "replicated control epoch is corrupted"),
            }
            return;
        }
        if keys::is_system_realm(realm_id) {
            if let Some(rotated) = keys::parse_realm_key_epoch_realm(key) {
                if let Ok(epoch) = <[u8; 8]>::try_from(value).map(u64::from_le_bytes) {
                    self.observe_realm_key_epoch(&rotated, epoch);
                }
                return;
            }
        }
        let prefix = keys::revoked_jti_scan_prefix();
        if let Some(jti_bytes) = key.strip_prefix(prefix.as_slice()) {
            let jti = String::from_utf8_lossy(jti_bytes);
            self.control.apply(
                Some(control::ControlOp::RevokeJti {
                    key: control::revoked_jti_cache_key(realm_id, &jti),
                    exp: control::decode_revoked_jti_expiry(value),
                }),
                None,
            );
        }
    }

    fn on_replicated_delete(&self, realm_id: &RealmId, key: &[u8]) {
        self.rbac.on_replicated_row(realm_id, key);
        self.audit.on_replicated_row(realm_id, key);
        let prefix = keys::revoked_jti_scan_prefix();
        if let Some(jti_bytes) = key.strip_prefix(prefix.as_slice()) {
            let jti = String::from_utf8_lossy(jti_bytes);
            self.control.apply(
                Some(control::ControlOp::ForgetJti {
                    key: control::revoked_jti_cache_key(realm_id, &jti),
                }),
                None,
            );
        }
    }

    fn on_leadership_acquired(&self) {
        self.control.on_leadership_acquired();
    }

    fn on_replicated_reset(
        &self,
        store: &dyn StorageEngine,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.rbac.on_replicated_snapshot();
        self.audit.on_replicated_snapshot();
        self.control.reload_after_reset(store).map_err(|e| {
            tracing::error!(
                error = %e,
                "failed to rebuild the control caches after snapshot install"
            );
            Box::new(e) as Box<dyn std::error::Error + Send + Sync>
        })
    }
}

impl Drop for EmbeddedIdentityEngine {
    fn drop(&mut self) {
        self.control.shutdown();
        for worker in std::mem::take(&mut self.control_worker) {
            let _ = worker.join();
        }
    }
}

impl EmbeddedIdentityEngine {
    fn claim_profile_overrides(
        &self,
        realm_id: &RealmId,
    ) -> Vec<crate::identity::claims_config::ClaimMapping> {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|realm| realm.config().claim_profile.clone())
            .map(|profile| {
                profile
                    .mappings
                    .into_iter()
                    .filter(|m| !crate::rbac::registry::TIER1_CLAIMS.contains(&m.claim.as_str()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn apply_claim_profile(
        &self,
        realm_id: &RealmId,
        user: &User,
        client: &OAuthClient,
        resolved: &crate::rbac::ResolvedPermissions,
        granted_scopes: &BTreeSet<String>,
        oid: Option<&str>,
        target: ClaimTarget,
    ) -> (Vec<String>, Vec<String>, Vec<String>, CustomClaims) {
        let permissions: Vec<String> = resolved
            .permissions
            .iter()
            .map(|permission| permission.as_str().to_string())
            .collect();
        let overrides = self.claim_profile_overrides(realm_id);
        let ctx = ClaimEvaluationContext {
            user,
            client,
            roles: &resolved.roles,
            groups: &resolved.groups,
            permissions: &permissions,
            granted_scopes,
            oid,
        };
        let mut claims = resolve_claims_for_target(target, &overrides, &ctx);
        let roles = claims.texts("roles");
        let groups = claims.texts("groups");
        let permissions = claims.texts("permissions");
        claims.remove("roles");
        claims.remove("groups");
        claims.retain(|name| !crate::rbac::registry::TIER1_CLAIMS.contains(&name));
        (roles, groups, permissions, claims)
    }

    pub(super) fn fire_pre_token_webhook(
        &self,
        realm_id: &RealmId,
        user_id: &str,
        client_id: &str,
        grant_type: &'static str,
        scope: Option<&str>,
        session_id: Option<&str>,
        existing_roles: &[String],
        existing_groups: &[String],
        existing_permissions: &[String],
        existing_custom: &CustomClaims,
    ) -> Result<CustomClaims, IdentityError> {
        use crate::identity::pre_token_webhook::{ExistingClaims, PreTokenWebhookRequest};
        use crate::identity::types::PreTokenWebhookErrorPolicy;

        let cfg = match self
            .get_realm(realm_id)?
            .as_ref()
            .and_then(|r| r.config().pre_token_webhook.as_ref())
            .cloned()
        {
            Some(c) => c,
            None => return Ok(CustomClaims::new()),
        };

        let request = PreTokenWebhookRequest {
            event: "pre_token",
            realm_id: realm_id.to_string(),
            user_id: user_id.to_string(),
            client_id: client_id.to_string(),
            grant_type,
            scope: scope.map(str::to_string),
            session_id: session_id.map(str::to_string),
            existing_claims: ExistingClaims {
                roles: existing_roles.to_vec(),
                groups: existing_groups.to_vec(),
                permissions: existing_permissions.to_vec(),
                custom: existing_custom.clone(),
            },
        };

        match self.pre_token_client.call(
            &cfg.url,
            cfg.timeout_ms,
            cfg.hmac_secret.as_deref(),
            &request,
        ) {
            Ok(extra) => Ok(extra),
            Err(e) => match cfg.on_error {
                PreTokenWebhookErrorPolicy::FailOpen => {
                    tracing::warn!(
                        realm_id = %realm_id,
                        url = %cfg.url,
                        error = %e,
                        "pre-token webhook failed (fail_open): issuing token without extra claims"
                    );
                    Ok(CustomClaims::new())
                }
                PreTokenWebhookErrorPolicy::FailClosed => {
                    Err(IdentityError::PreTokenWebhookFailed {
                        reason: e.to_string(),
                    })
                }
            },
        }
    }

    fn validate_client_scope_request(
        &self,
        client: &OAuthClient,
        raw_scope: &str,
    ) -> Result<(), IdentityError> {
        validation::validate_scope_tokens(raw_scope)?;
        let requested: Vec<&str> = raw_scope
            .split_whitespace()
            .filter(|scope| !scope.is_empty())
            .collect();
        if client.trust_level() == crate::identity::ClientTrustLevel::ThirdParty
            && requested.is_empty()
        {
            return Err(IdentityError::InvalidScope {
                reason: "third-party clients must request at least one scope".to_string(),
            });
        }
        for scope in requested {
            if classify_scope_string(scope) == Some(ScopeKind::OidcStandard) {
                continue;
            }

            if !client.declared_scopes().is_empty()
                && !client
                    .declared_scopes()
                    .iter()
                    .any(|declared| declared == scope)
            {
                return Err(IdentityError::InvalidScope {
                    reason: format!("client did not declare scope '{scope}'"),
                });
            }

            if client.trust_level() == crate::identity::ClientTrustLevel::ThirdParty
                && classify_scope_string(scope) == Some(ScopeKind::Permission)
            {
                return Err(IdentityError::InvalidScope {
                    reason: format!(
                        "third-party clients cannot request raw permission scope '{scope}'"
                    ),
                });
            }
        }
        Ok(())
    }

    fn audit_realm_mfa_change(
        &self,
        realm_id: &RealmId,
        audit_ctx: Option<&AuditContext>,
        previous: bool,
        realm: &Realm,
    ) -> Result<(), IdentityError> {
        let now = crate::identity::realm_requires_mfa(realm.config());
        if now == previous {
            return Ok(());
        }
        self.record_mfa_requirement_changed(realm_id, audit_ctx.map(|c| &c.actor), previous, now)
    }

    fn record_mfa_requirement_changed(
        &self,
        realm_id: &RealmId,
        actor: Option<&crate::audit::Actor>,
        old: bool,
        new: bool,
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor: actor.cloned().unwrap_or(crate::audit::Actor::System),
            metadata: Some(AuditMetadata::of(&audit_metadata::Change { old, new })),
        };
        Ok(self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::MfaRequirementChanged,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?)
    }

    fn suspend_agent_audited(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        audit_ctx: Option<&crate::audit::AuditContext>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = IdentityEngine::get_agent(self, realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(AgentStatus::Suspended);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::AgentSuspended,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    pub fn new(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let rbac: Arc<dyn crate::rbac::RbacEngine> = Arc::new(
            crate::rbac::EmbeddedRbacEngine::new(Arc::clone(&storage), Arc::clone(&clock)),
        );
        Self::with_rbac(storage, clock, config, rbac, audit)
    }

    pub fn with_rbac(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let dummy_hash = credentials::compute_dummy_hash(&config.credential);
        let kek = config.key_encryption_key.as_ref().map(|k| k.as_bytes());
        Self::enroll_store_in_key_encryption(&storage, kek)?;
        let signing_key = Arc::new(Self::load_or_persist_global_signing_key(&storage, kek)?);
        let mut engine =
            Self::assemble(storage, clock, config, rbac, audit, dummy_hash, signing_key);
        engine.purge_legacy_oidc_rsa_keys();
        engine.seed_system_realm_if_absent()?;
        engine.restore_attempt_trackers_from_wal()?;
        engine.control.reload()?;
        engine.control_worker = engine.control.start();
        Ok(engine)
    }

    fn assemble(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
        dummy_hash: String,
        signing_key: Arc<SigningKey>,
    ) -> Self {
        let sv_store = Arc::new(SessionVersionStore::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let caches = control::ControlCaches::new(config.token.claims_cache_max);
        let control =
            control::ControlPlane::new(Arc::clone(&storage), Arc::clone(&clock), caches.clone());
        Self {
            storage,
            clock,
            config,
            rbac,
            audit,
            dummy_hash,
            dummy_hashes: Mutex::new(std::collections::HashMap::new()),
            orphan_audit: orphan_audit::OrphanAuditLimiter::new(),
            scim_page_memo: scim_paging::PositionMemo::new(),
            signing_key,
            realm_signing_keys: Arc::new(ShardedEpochMap::new()),
            realm_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_key_epoch: Arc::new(ShardedEpochMap::new()),
            control: Arc::clone(&control),
            control_worker: Vec::new(),
            epoch_sync_after: AtomicI64::new(0),
            realm_epoch_due: (0..REALM_EPOCH_WINDOWS)
                .map(|_| AtomicI64::new(0))
                .collect(),
            realm_status_cache: Arc::clone(&caches.realm_status),
            // INVARIANT: guard released in scoped block before I/O in get_or_create_saml_signing_key.
            realm_saml_keys: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            mfa_attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; no .await in scope.
            mfa_dek_cache: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            magic_link_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            password_reset_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_email_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_ip_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            ip_login_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            webauthn_challenges: WebAuthnChallengeStore::new(),
            session_limit_locks: Mutex::new(HashMap::new()),
            jti_locks: Mutex::new(HashMap::new()),
            token_redemption_locks: Mutex::new(HashMap::new()),
            approval_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
            txn_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
            code_exchange_locks: Mutex::new(HashMap::new()),
            session_row_locks: Mutex::new(HashMap::new()),
            grant_family_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
            otp_redemption_locks: Mutex::new(HashMap::new()),
            // INVARIANT: guard held for entire sync realm lifecycle op; released when method returns.
            realm_ops_lock: Mutex::new(()),
            // INVARIANT: guard held for entire sync org write op; released when method returns.
            org_write_lock: Mutex::new(()),
            search_merge_lock: Mutex::new(std::collections::HashMap::new()),
            hibp: Arc::new(crate::identity::hibp::HibpClient::new()),
            pre_token_client: Arc::new(
                crate::identity::pre_token_webhook::PreTokenWebhookClient::new(),
            ),
            approval_client: Arc::new(
                crate::identity::approval_notifier::ApprovalWebhookClient::new(),
            ),
            sv_store,
            session_cache: Arc::clone(&caches.sessions),
            session_cache_gen: Arc::clone(&caches.session_gen),
            token_claims_cache: Arc::clone(&caches.claims),
            token_claims_cache_gen: Arc::clone(&caches.claims_gen),
            dpop_nonce_cache: Mutex::new(HashMap::new()),
            blocked_dpop_jkt_cache: Arc::clone(&caches.blocked_jkt),
            revoked_jti_cache: Arc::clone(&caches.revoked_jti),
            // INVARIANT: guard released before method returns; no .await in scope.
            agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor::new(
                crate::abuse::agent_monitor::AgentRateConfig::default(),
            ),
        }
    }

    fn walk_prefix(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        each: &mut crate::storage::EntryVisitor<'_>,
    ) -> Result<(), IdentityError> {
        let end = keys::prefix_end(prefix);
        self.storage
            .visit_entries(realm_id, prefix, &end, each)
            .map_err(Self::storage_err)
    }

    pub fn read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Self, IdentityError> {
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let signing_key = Arc::new(Self::load_or_persist_global_signing_key(&storage, kek)?);
        let engine = Self::assemble(
            storage,
            Arc::clone(&self.clock),
            self.config.clone(),
            rbac,
            audit,
            self.dummy_hash.clone(),
            signing_key,
        );
        engine.control.reload()?;
        Ok(engine)
    }

    #[allow(clippy::too_many_lines)]
    fn restore_attempt_trackers_from_wal(&self) -> Result<(), IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_prefix = keys::realm_id_scan_prefix();
        let realm_end = keys::prefix_end(&realm_prefix);
        let realm_entries = self
            .storage
            .scan(&sys_realm, &realm_prefix, &realm_end)
            .map_err(Self::storage_err)?;

        let now = self.clock.now().as_micros();

        for realm_entry in &realm_entries {
            let realm: Realm = match serde_json::from_slice(&realm_entry.value) {
                Ok(r) => r,
                Err(_) => continue,
            };
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            let realm_id = realm.id();

            {
                let prefix = keys::attempt_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
                let mut map = self.attempt_trackers.lock().expect("tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= max_attempts
                            && now - last_failure_micros >= lockout_micros
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(uuid_str) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) else {
                            continue;
                        };
                        let user_id = UserId::new(uuid);
                        let mem_key = Self::tracker_key(realm_id, &user_id);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::ip_login_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let window = self.config.rate_limit.ip_window_micros;
                let max_count = self.config.rate_limit.ip_max_attempts;
                let mut map = self
                    .ip_login_rate_trackers
                    .lock()
                    .expect("ip login tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= max_count && now - last_failure_micros >= window {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(ip) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::ip_login_tracker_key(realm_id, ip);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::mfa_tracker_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::MFA_MAX_ATTEMPTS
                            && now - last_failure_micros >= Self::MFA_LOCKOUT_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(uuid_str) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) else {
                            continue;
                        };
                        let user_id = UserId::new(uuid);
                        let mem_key = Self::mfa_tracker_key(realm_id, &user_id);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::magic_link_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .magic_link_rate_trackers
                    .lock()
                    .expect("magic link tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::MAGIC_LINK_MAX_REQUESTS
                            && now - last_failure_micros >= Self::MAGIC_LINK_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::magic_link_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::password_reset_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .password_reset_rate_trackers
                    .lock()
                    .expect("password reset tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::PASSWORD_RESET_MAX_REQUESTS
                            && now - last_failure_micros >= Self::PASSWORD_RESET_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key = Self::password_reset_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }

            {
                let prefix = keys::registration_email_rl_scan_prefix();
                let end = keys::prefix_end(&prefix);
                let mut map = self
                    .registration_email_rate_trackers
                    .lock()
                    .expect("registration email tracker lock");
                if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                    for entry in entries {
                        let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value)
                        else {
                            continue;
                        };
                        if failed_count >= Self::REGISTRATION_EMAIL_MAX_REQUESTS
                            && now - last_failure_micros >= Self::REGISTRATION_RATE_WINDOW_MICROS
                        {
                            continue;
                        }
                        if entry.key.len() <= prefix.len() {
                            continue;
                        }
                        let Ok(email_hash) = std::str::from_utf8(&entry.key[prefix.len()..]) else {
                            continue;
                        };
                        let mem_key =
                            Self::registration_email_tracker_key_hashed(realm_id, email_hash);
                        map.insert(
                            mem_key,
                            AttemptTracker {
                                failed_count,
                                last_failure_micros,
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn insert_revoked_jti_cache(&self, realm_id: &RealmId, jti: &str, exp_secs: i64) {
        self.publish_control(Some(control::ControlOp::RevokeJti {
            key: control::revoked_jti_cache_key(realm_id, jti),
            exp: exp_secs,
        }));
    }

    pub(super) fn block_dpop_jkt_inner(
        &self,
        realm_id: &RealmId,
        jkt: &str,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_blocked_dpop_jkt(jkt);
        self.storage
            .put(realm_id, &key, b"")
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::BlockJkt(jkt.to_string())));
        Ok(())
    }

    pub(super) fn unblock_dpop_jkt_inner(
        &self,
        realm_id: &RealmId,
        jkt: &str,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_blocked_dpop_jkt(jkt);
        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::UnblockJkt(jkt.to_string())));
        Ok(())
    }

    pub fn with_signing_key(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
        signing_key: Arc<SigningKey>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Self {
        let dummy_hash = credentials::compute_dummy_hash(&config.credential);
        let sv_store = Arc::new(SessionVersionStore::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let caches = control::ControlCaches::new(config.token.claims_cache_max);
        let control =
            control::ControlPlane::new(Arc::clone(&storage), Arc::clone(&clock), caches.clone());
        let mut engine = Self {
            storage,
            clock,
            config,
            rbac,
            audit,
            dummy_hash,
            dummy_hashes: Mutex::new(std::collections::HashMap::new()),
            orphan_audit: orphan_audit::OrphanAuditLimiter::new(),
            scim_page_memo: scim_paging::PositionMemo::new(),
            signing_key,
            realm_signing_keys: Arc::new(ShardedEpochMap::new()),
            realm_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_keys: Arc::new(ShardedEpochMap::new()),
            realm_id_token_rsa_retiring_keys: Arc::new(ShardedEpochMap::new()),
            realm_key_epoch: Arc::new(ShardedEpochMap::new()),
            control: Arc::clone(&control),
            control_worker: Vec::new(),
            epoch_sync_after: AtomicI64::new(0),
            realm_epoch_due: (0..REALM_EPOCH_WINDOWS)
                .map(|_| AtomicI64::new(0))
                .collect(),
            realm_status_cache: Arc::clone(&caches.realm_status),
            // INVARIANT: guard released in scoped block before I/O in get_or_create_saml_signing_key.
            realm_saml_keys: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            mfa_attempt_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; no .await in scope.
            mfa_dek_cache: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            magic_link_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            password_reset_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_email_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            registration_ip_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            ip_login_rate_trackers: Mutex::new(HashMap::new()),
            // INVARIANT: guard released before method returns; all callers are non-async helpers.
            webauthn_challenges: WebAuthnChallengeStore::new(),
            session_limit_locks: Mutex::new(HashMap::new()),
            jti_locks: Mutex::new(HashMap::new()),
            token_redemption_locks: Mutex::new(HashMap::new()),
            approval_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-txn lock is acquired.
            txn_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released in scoped block before inner per-code lock is acquired.
            code_exchange_locks: Mutex::new(HashMap::new()),
            session_row_locks: Mutex::new(HashMap::new()),
            grant_family_locks: Mutex::new(HashMap::new()),
            // INVARIANT: outer guard released inside otp_redemption_lock() before returning the inner Arc.
            otp_redemption_locks: Mutex::new(HashMap::new()),
            // INVARIANT: guard held for entire sync realm lifecycle op; released when method returns.
            realm_ops_lock: Mutex::new(()),
            // INVARIANT: guard held for entire sync org write op; released when method returns.
            org_write_lock: Mutex::new(()),
            search_merge_lock: Mutex::new(std::collections::HashMap::new()),
            hibp: Arc::new(crate::identity::hibp::HibpClient::new()),
            pre_token_client: Arc::new(
                crate::identity::pre_token_webhook::PreTokenWebhookClient::new(),
            ),
            approval_client: Arc::new(
                crate::identity::approval_notifier::ApprovalWebhookClient::new(),
            ),
            sv_store,
            session_cache: Arc::clone(&caches.sessions),
            session_cache_gen: Arc::clone(&caches.session_gen),
            token_claims_cache: Arc::clone(&caches.claims),
            token_claims_cache_gen: Arc::clone(&caches.claims_gen),
            dpop_nonce_cache: Mutex::new(HashMap::new()),
            blocked_dpop_jkt_cache: Arc::clone(&caches.blocked_jkt),
            revoked_jti_cache: Arc::clone(&caches.revoked_jti),
            // INVARIANT: guard released before method returns; no .await in scope.
            agent_rate_monitor: crate::abuse::agent_monitor::AgentRateMonitor::new(
                crate::abuse::agent_monitor::AgentRateConfig::default(),
            ),
        };
        engine.purge_legacy_oidc_rsa_keys();
        if let Err(e) = engine.seed_system_realm_if_absent() {
            tracing::warn!(error = %e, "with_signing_key: seed_system_realm_if_absent failed");
        }
        if let Err(e) = engine.restore_attempt_trackers_from_wal() {
            tracing::warn!(error = %e, "with_signing_key: restore_attempt_trackers_from_wal failed");
        }
        if let Err(e) = engine.control.reload() {
            tracing::warn!(error = %e, "with_signing_key: loading the control caches failed");
            engine.control.request_full_reload();
        }
        engine.control_worker = engine.control.start();
        engine
    }

    pub fn with_hibp_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::hibp::HibpTransport>,
    ) -> Self {
        self.hibp = Arc::new(crate::identity::hibp::HibpClient::with_transport(transport));
        self
    }

    pub fn with_pre_token_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::pre_token_webhook::PreTokenWebhookTransport>,
    ) -> Self {
        self.pre_token_client = Arc::new(
            crate::identity::pre_token_webhook::PreTokenWebhookClient::with_transport(transport),
        );
        self
    }

    pub fn with_approval_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::identity::approval_notifier::ApprovalWebhookTransport>,
    ) -> Self {
        self.approval_client = Arc::new(
            crate::identity::approval_notifier::ApprovalWebhookClient::with_transport(transport),
        );
        self
    }

    fn seed_system_realm_if_absent(&self) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&sys_realm);

        if self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Ok(());
        }

        let now = self.clock.now();
        let realm = Realm::new(
            sys_realm.clone(),
            keys::SYSTEM_REALM_NAME.to_string(),
            RealmStatus::Active,
            crate::identity::types::RealmConfig::default(),
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let realm_signing_key = SigningKey::generate()?;
        let key_storage_key = keys::encode_realm_signing_key(&sys_realm);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        self.storage
            .put_batch(
                &sys_realm,
                &[(realm_key, realm_bytes), (key_storage_key, key_stored)],
            )
            .map_err(Self::storage_err)?;

        self.realm_signing_keys
            .insert(sys_realm.clone(), Arc::new(realm_signing_key));

        Ok(())
    }

    fn enroll_store_in_key_encryption(
        storage: &Arc<dyn StorageEngine>,
        kek: Option<&[u8; 32]>,
    ) -> Result<(), IdentityError> {
        let Some(kek) = kek else { return Ok(()) };
        let sys_realm = keys::system_realm_id();
        let marker = keys::encode_kek_enrollment_marker();
        let already = storage
            .get(&sys_realm, &marker)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        if already.is_some() {
            return Ok(());
        }

        let mut rewrapped = 0_usize;
        let stored = crate::identity::kek_rotation::stored_keys(storage.as_ref())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        for entry in stored {
            if crate::identity::key_encryption::is_enveloped(&entry.value) {
                continue;
            }
            let wrapped = crate::identity::key_encryption::wrap_key(&entry.value, Some(kek))?;
            storage
                .put(&entry.realm, &entry.key, &wrapped)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?;
            rewrapped += 1;
        }

        storage
            .put(&sys_realm, &marker, &[1_u8])
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        tracing::info!(
            rewrapped,
            "key_encryption_key enrolled: every stored signing key is now HKEY-enveloped"
        );
        Ok(())
    }

    fn load_or_persist_global_signing_key(
        storage: &Arc<dyn StorageEngine>,
        kek: Option<&[u8; 32]>,
    ) -> Result<SigningKey, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_global_signing_key();

        if let Some(raw) = storage
            .get(&sys_realm, &storage_key)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            return SigningKey::from_pkcs8(&key_bytes);
        }

        let signing_key = SigningKey::generate()?;
        let plaintext = Zeroizing::new(signing_key.pkcs8_bytes().to_vec());
        let stored = crate::identity::key_encryption::wrap_key(&plaintext, kek)?;
        storage
            .put(&sys_realm, &storage_key, &stored)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        Ok(signing_key)
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    fn tracker_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    fn check_rate_limit(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let key = Self::tracker_key(realm_id, user_id);
        let trackers = self.attempt_trackers.lock().expect("tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < lockout_micros {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    fn record_failed_attempt(&self, realm_id: &RealmId, user_id: &UserId) -> u32 {
        let key = Self::tracker_key(realm_id, user_id);
        let now = self.clock.now().as_micros();
        let mut trackers = self.attempt_trackers.lock().expect("tracker lock");
        let tracker = trackers.entry(key).or_insert(AttemptTracker {
            failed_count: 0,
            last_failure_micros: now,
        });
        tracker.failed_count += 1;
        tracker.last_failure_micros = now;
        let count = tracker.failed_count;
        let last = tracker.last_failure_micros;
        drop(trackers);

        let wal_key = keys::encode_attempt_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(count),
            last_failure_micros: last,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        count
    }

    fn clear_attempts(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::tracker_key(realm_id, user_id);
        let mut trackers = self.attempt_trackers.lock().expect("tracker lock");
        trackers.remove(&key);
        drop(trackers);

        let wal_key = keys::encode_attempt_tracker(user_id);
        if let Err(e) = self.storage.delete_node_local(realm_id, &wal_key) {
            tracing::warn!(error = %e, "failed to clear persisted rate-limit tracker");
        }
    }

    fn effective_rate_limit(&self, realm_id: &RealmId) -> (u32, i64) {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            let max = realm
                .config()
                .max_failed_logins
                .unwrap_or(self.config.rate_limit.max_failed_attempts);
            let dur = realm
                .config()
                .lockout_duration_micros
                .unwrap_or(self.config.rate_limit.lockout_duration_micros);
            return (max, dur);
        }
        (
            self.config.rate_limit.max_failed_attempts,
            self.config.rate_limit.lockout_duration_micros,
        )
    }

    fn effective_token_ttl_secs(&self, realm_id: &RealmId) -> (i64, i64) {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            let cfg = realm.config();
            let access = cfg
                .access_token_ttl_micros
                .map(|m| m / 1_000_000)
                .unwrap_or(self.config.token.access_token_ttl_secs);
            let refresh = cfg
                .refresh_token_ttl_micros
                .map(|m| m / 1_000_000)
                .unwrap_or(self.config.token.refresh_token_ttl_secs);
            return (access, refresh);
        }
        (
            self.config.token.access_token_ttl_secs,
            self.config.token.refresh_token_ttl_secs,
        )
    }

    fn check_allowed_auth_method(
        &self,
        realm_id: &RealmId,
        method: &'static str,
    ) -> Result<(), IdentityError> {
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(allowed) = realm.config().allowed_auth_methods.as_ref() {
                if !allowed.iter().any(|m| m == method) {
                    return Err(IdentityError::AuthMethodNotAllowed { method });
                }
            }
        }
        Ok(())
    }

    fn ip_login_tracker_key(realm_id: &RealmId, ip: &str) -> String {
        format!(
            "login-ip:{}:{}",
            realm_id.as_uuid(),
            crate::core::rate_limit_key_str(ip)
        )
    }

    pub fn ip_login_retry_after_micros(&self, realm_id: &RealmId, ip: &str) -> i64 {
        if ip.is_empty() {
            return 0;
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let trackers = self
            .ip_login_rate_trackers
            .lock()
            .expect("ip login tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= self.config.rate_limit.ip_max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                let remaining = self.config.rate_limit.ip_window_micros - elapsed;
                if remaining > 0 {
                    return remaining;
                }
            }
        }
        0
    }

    pub fn check_ip_login_rate_limit(
        &self,
        realm_id: &RealmId,
        ip: &str,
    ) -> Result<(), IdentityError> {
        if ip.is_empty() {
            return Ok(());
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let trackers = self
            .ip_login_rate_trackers
            .lock()
            .expect("ip login tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= self.config.rate_limit.ip_max_attempts {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < self.config.rate_limit.ip_window_micros {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub fn record_ip_login_attempt(&self, realm_id: &RealmId, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let key = Self::ip_login_tracker_key(realm_id, ip);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };

        let wal_key = keys::encode_ip_login_tracker(ip);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        if new_count == self.config.rate_limit.ip_max_attempts {
            let ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::IpAttempts {
                    ip,
                    attempt_count: new_count,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::IpLoginLimitExceeded,
                "ip",
                ip,
            )
            .unwrap_or_else(AuditGap::already_failing);
        }
    }

    const MFA_MAX_ATTEMPTS: u32 = 5;
    const MFA_LOCKOUT_MICROS: i64 = 5 * 60 * 1_000_000;
    const OTP_LOCK_MAP_PRUNE_THRESHOLD: usize = 1024;

    fn set_password_reset_watermark(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        at_micros: i64,
    ) -> Result<(), IdentityError> {
        let current = self.password_reset_watermark(realm_id, user_id)?;
        if at_micros <= current {
            return Ok(());
        }
        let key = keys::encode_password_reset_watermark(user_id);
        let bytes = serde_json::to_vec(&PasswordResetWatermark { at_micros }).map_err(|e| {
            IdentityError::Serialization {
                reason: e.to_string(),
            }
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn password_reset_watermark(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<i64, IdentityError> {
        let key = keys::encode_password_reset_watermark(user_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(0);
        };
        let watermark: PasswordResetWatermark =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(watermark.at_micros)
    }

    fn count_otp_resend(
        &self,
        realm_id: &RealmId,
        resend_key: &[u8],
        now_unix_ts: u64,
        limit_err: IdentityError,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredResendCount;

        let current = match self
            .storage
            .get(realm_id, resend_key)
            .map_err(Self::storage_err)?
        {
            None => None,
            Some(bytes) => Some(serde_json::from_slice::<StoredResendCount>(&bytes).map_err(
                |e| IdentityError::Serialization {
                    reason: e.to_string(),
                },
            )?),
        };
        let next = match current {
            Some(resend) if !resend.is_window_expired(now_unix_ts) => {
                if resend.is_limit_reached() {
                    return Err(limit_err);
                }
                let mut updated = resend;
                updated.count = updated.count.saturating_add(1);
                updated
            }
            _ => StoredResendCount::new(now_unix_ts),
        };
        let bytes = serde_json::to_vec(&next).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, resend_key, &bytes)
            .map_err(Self::storage_err)
    }

    fn refuse_breached_password(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        subject: &str,
    ) -> Result<(), IdentityError> {
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        let bc = &realm.config().breach_check;
        if !bc.enabled {
            return Ok(());
        }
        let api_key = if bc.hibp_api_key.expose_secret().is_empty() {
            None
        } else {
            Some(bc.hibp_api_key.expose_secret().as_str())
        };
        match self.hibp.is_pwned(password.as_bytes(), api_key) {
            Ok(true) => {
                self.record_audit(
                    realm_id,
                    None,
                    crate::audit::AuditAction::PasswordCompromisedRejected,
                    "credential",
                    subject,
                )
                .unwrap_or_else(AuditGap::already_failing);
                Err(IdentityError::PasswordCompromised)
            }
            Ok(false) => Ok(()),
            Err(e) => {
                tracing::warn!(
                    subject = %subject,
                    reason = %e,
                    "HIBP breach-check unavailable; accepting password (fail-open)"
                );
                self.record_audit(
                    realm_id,
                    None,
                    crate::audit::AuditAction::BreachCheckUnavailable,
                    "credential",
                    subject,
                )?;
                Ok(())
            }
        }
    }

    fn held_second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<HeldSecondFactors, IdentityError> {
        let totp = self.mfa_enabled(realm_id, user_id)?;
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(HeldSecondFactors {
                totp,
                ..HeldSecondFactors::default()
            });
        };
        let methods = realm.config().mfa_methods.clone();
        let offers = |name: &str| methods.as_ref().is_none_or(|m| m.iter().any(|x| x == name));
        let Some(user) = self.get_user(realm_id, user_id)? else {
            return Ok(HeldSecondFactors {
                totp,
                ..HeldSecondFactors::default()
            });
        };
        let webauthn = offers("webauthn") && {
            let prefix = keys::encode_webauthn_credentials_prefix(user_id);
            let end = keys::prefix_end(&prefix);
            !self
                .storage
                .scan(realm_id, &prefix, &end)
                .map_err(Self::storage_err)?
                .is_empty()
        };
        Ok(HeldSecondFactors {
            totp,
            email_otp: offers("email_otp") && user.email_otp_enabled(),
            webauthn,
        })
    }

    fn mfa_tracker_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("mfa:{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    fn require_mfa_method(
        &self,
        realm_id: &RealmId,
        method: &'static str,
    ) -> Result<(), IdentityError> {
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        let config = realm.config();
        let Some(methods) = config.mfa_methods.as_ref() else {
            return Ok(());
        };
        if methods.iter().any(|m| m == method) {
            Ok(())
        } else {
            Err(IdentityError::MfaMethodNotAllowed { method })
        }
    }

    fn check_mfa_rate_limit(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::MFA_MAX_ATTEMPTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::MFA_LOCKOUT_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    fn record_mfa_failed_attempt(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_mfa_tracker(user_id);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    fn clear_mfa_attempts(&self, realm_id: &RealmId, user_id: &UserId) {
        let key = Self::mfa_tracker_key(realm_id, user_id);
        let mut trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
        trackers.remove(&key);
        drop(trackers);
        let wal_key = keys::encode_mfa_tracker(user_id);
        if let Err(e) = self.storage.delete_node_local(realm_id, &wal_key) {
            tracing::warn!(error = %e, "failed to clear persisted rate-limit tracker");
        }
    }

    const MAGIC_LINK_MAX_REQUESTS: u32 = 3;
    const MAGIC_LINK_RATE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;

    fn magic_link_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::magic_link_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    fn magic_link_tracker_key_hashed(realm_id: &RealmId, email_hash: &str) -> String {
        format!("magic:{}:{email_hash}", realm_id.as_uuid())
    }

    fn check_magic_link_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let key = Self::magic_link_tracker_key(realm_id, email);
        let trackers = self
            .magic_link_rate_trackers
            .lock()
            .expect("magic link tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::MAGIC_LINK_MAX_REQUESTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::MAGIC_LINK_RATE_WINDOW_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    fn record_magic_link_request(&self, realm_id: &RealmId, email: &str) {
        let key = Self::magic_link_tracker_key(realm_id, email);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self
                .magic_link_rate_trackers
                .lock()
                .expect("magic link tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_magic_link_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    const PASSWORD_RESET_MAX_REQUESTS: u32 = 3;
    const PASSWORD_RESET_RATE_WINDOW_MICROS: i64 = 15 * 60 * 1_000_000;

    fn password_reset_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::password_reset_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    fn password_reset_tracker_key_hashed(realm_id: &RealmId, email_hash: &str) -> String {
        format!("reset:{}:{email_hash}", realm_id.as_uuid())
    }

    fn check_password_reset_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let key = Self::password_reset_tracker_key(realm_id, email);
        let trackers = self
            .password_reset_rate_trackers
            .lock()
            .expect("password reset tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::PASSWORD_RESET_MAX_REQUESTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::PASSWORD_RESET_RATE_WINDOW_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    fn record_password_reset_request(&self, realm_id: &RealmId, email: &str) {
        let key = Self::password_reset_tracker_key(realm_id, email);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self
                .password_reset_rate_trackers
                .lock()
                .expect("password reset tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_password_reset_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    fn issue_password_link(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        normalized_email: &str,
        purpose: PasswordLinkPurpose,
    ) -> Result<String, IdentityError> {
        let token = magic_link::generate_magic_link_token()?;
        let token_hash = Self::sha256_hex(token.as_str().as_bytes());

        let now = self.clock.now().as_micros();
        self.set_password_reset_watermark(realm_id, user_id, now)?;
        let stored = StoredPasswordReset {
            email: normalized_email.to_string(),
            user_id: user_id.as_uuid().to_string(),
            created_at_micros: now,
            used: false,
            purpose,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_password_reset_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_password_reset_request(realm_id, normalized_email);
        Ok(token.as_str().to_string())
    }

    fn password_link_ttl_micros(&self, realm_id: &RealmId, purpose: PasswordLinkPurpose) -> i64 {
        let realm = self.get_realm(realm_id).ok().flatten();
        let config = realm.as_ref().map(crate::identity::Realm::config);
        match purpose {
            PasswordLinkPurpose::Reset => config
                .and_then(|c| c.password_reset_token_ttl_micros)
                .unwrap_or(PASSWORD_RESET_EXPIRY_MICROS),
            PasswordLinkPurpose::Setup => config
                .and_then(|c| c.set_password_token_ttl_micros)
                .unwrap_or(SET_PASSWORD_EXPIRY_MICROS),
        }
    }

    fn password_link_is_live(
        &self,
        realm_id: &RealmId,
        stored: &StoredPasswordReset,
    ) -> Result<bool, IdentityError> {
        if stored.used {
            return Ok(false);
        }
        let Ok(uuid) = uuid::Uuid::parse_str(&stored.user_id) else {
            return Ok(false);
        };
        let user_id = UserId::new(uuid);
        if stored.created_at_micros < self.password_reset_watermark(realm_id, &user_id)? {
            return Ok(false);
        }
        let Some(user) = self.get_user(realm_id, &user_id)? else {
            return Ok(false);
        };
        if !user.email().eq_ignore_ascii_case(&stored.email) {
            return Ok(false);
        }
        let age = self.clock.now().as_micros() - stored.created_at_micros;
        Ok(age <= self.password_link_ttl_micros(realm_id, stored.purpose))
    }

    const REGISTRATION_EMAIL_MAX_REQUESTS: u32 = 3;
    const REGISTRATION_IP_MAX_REQUESTS: u32 = 10;
    const REGISTRATION_RATE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;

    fn registration_email_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::registration_email_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    fn registration_email_tracker_key_hashed(realm_id: &RealmId, email_hash: &str) -> String {
        format!("reg-email:{}:{email_hash}", realm_id.as_uuid())
    }

    fn check_registration_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        {
            let trackers = self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock");
            if let Some(tracker) = trackers.get(&email_key) {
                if tracker.failed_count >= Self::REGISTRATION_EMAIL_MAX_REQUESTS
                    && now - tracker.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS
                {
                    return Err(IdentityError::RateLimited);
                }
            }
        }

        if let Some(ip) = client_ip {
            let ip_key = crate::core::rate_limit_key_str(ip);
            let trackers = self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock");
            if let Some(tracker) = trackers.get(&ip_key) {
                if tracker.failed_count >= Self::REGISTRATION_IP_MAX_REQUESTS
                    && now - tracker.last_failure_micros < Self::REGISTRATION_RATE_WINDOW_MICROS
                {
                    return Err(IdentityError::RateLimited);
                }
            }
        }

        Ok(())
    }

    fn record_registration_attempt(
        &self,
        realm_id: &RealmId,
        email: &str,
        client_ip: Option<&str>,
    ) {
        let now = self.clock.now().as_micros();

        let email_key = Self::registration_email_tracker_key(realm_id, email);
        let new_count = {
            let mut trackers = self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock");
            let tracker = trackers.entry(email_key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
            tracker.failed_count
        };
        let wal_key = keys::encode_registration_email_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        if let Some(ip) = client_ip {
            let ip_key = crate::core::rate_limit_key_str(ip);
            let mut trackers = self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock");
            let tracker = trackers.entry(ip_key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.failed_count += 1;
            tracker.last_failure_micros = now;
        }
    }

    fn get_or_create_realm_mfa_dek(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError> {
        {
            let cache = self.mfa_dek_cache.lock().expect("mfa_dek_cache poisoned");
            if let Some(k) = cache.get(realm_id) {
                return Ok(*k);
            }
        }

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let storage_key = keys::mfa_dek_key();

        let key_bytes: [u8; 32] = match self
            .storage
            .get(realm_id, &storage_key)
            .map_err(Self::storage_err)?
        {
            Some(raw) => {
                let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)
                    .map_err(|e| IdentityError::SigningError {
                        reason: format!("MFA DEK unwrap failed: {e}"),
                    })?;
                if plaintext.len() != 32 {
                    return Err(IdentityError::SigningError {
                        reason: format!(
                            "MFA DEK has wrong length: {} bytes (expected 32)",
                            plaintext.len()
                        ),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&plaintext);
                arr
            }
            None => {
                let rng = ring::rand::SystemRandom::new();
                let mut key = [0u8; 32];
                rng.fill(&mut key)
                    .map_err(|_| IdentityError::SigningError {
                        reason: "MFA DEK generation failed".into(),
                    })?;
                let wrapped =
                    crate::identity::key_encryption::wrap_key(&key, kek).map_err(|e| {
                        IdentityError::SigningError {
                            reason: format!("MFA DEK wrap failed: {e}"),
                        }
                    })?;
                self.storage
                    .put(realm_id, &storage_key, &wrapped)
                    .map_err(Self::storage_err)?;
                key
            }
        };

        let mut cache = self.mfa_dek_cache.lock().expect("mfa_dek_cache poisoned");
        cache.insert(realm_id.clone(), key_bytes);
        Ok(key_bytes)
    }

    fn load_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<StoredMfaState>, IdentityError> {
        let key = keys::encode_mfa_totp_key(user_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(b) => {
                let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
                match totp::deserialize_mfa_state(&b, &dek) {
                    Ok(state) => Ok(Some(state)),
                    Err(_) => {
                        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
                        let legacy_dek =
                            Zeroizing::new(totp::derive_totp_dek(signing_key.pkcs8_bytes())?);
                        let state = totp::deserialize_mfa_state(&b, &legacy_dek)?;
                        drop(legacy_dek);
                        self.save_mfa_state(realm_id, user_id, &state)?;
                        Ok(Some(state))
                    }
                }
            }
            None => Ok(None),
        }
    }

    fn save_mfa_state(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        state: &StoredMfaState,
    ) -> Result<(), IdentityError> {
        let dek = self.get_or_create_realm_mfa_dek(realm_id)?;
        let key = keys::encode_mfa_totp_key(user_id);
        let bytes = totp::serialize_mfa_state(state, &dek)?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn check_user_creation(
        &self,
        realm_id: &RealmId,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        self.require_active_realm(realm_id)?;
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_users {
                    let prefix = keys::user_id_scan_prefix();
                    self.check_resource_quota(realm_id, "users", &prefix, max)?;
                }
            }
        }
        Ok(())
    }

    fn create_user_with_status(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        status: UserStatus,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<User, IdentityError> {
        self.create_user_record(realm_id, request, status, false, audit_ctx)
    }

    fn create_user_record(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        status: UserStatus,
        email_verified: bool,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<User, IdentityError> {
        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name = if request.display_name.trim().is_empty() {
            let synthesized = format!("{} {}", first_name, last_name).trim().to_string();
            if synthesized.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "Display name or first/last name is required".to_string(),
                });
            }
            validation::validate_display_name(&synthesized)?
        } else {
            validation::validate_display_name(&request.display_name)?
        };

        let email_key = keys::encode_user_email(&email);
        let existing = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;
        if existing.is_some() {
            return Err(IdentityError::DuplicateEmail);
        }

        let reserved_key = keys::encode_email_reserved(&email);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reserved_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(reservation) = serde_json::from_slice::<StoredEmailReservation>(&bytes) {
                let now = self.clock.now().as_micros();
                if now - reservation.reserved_at_micros < EMAIL_RESERVED_MICROS {
                    return Err(IdentityError::EmailReserved);
                }
                let _ = self.storage.delete(realm_id, &reserved_key);
            }
        }

        let user_id = UserId::generate();
        let now = self.clock.now();

        let realm_config = self
            .get_realm(realm_id)?
            .map(|r| r.config().clone())
            .unwrap_or_default();

        let required_actions = realm_config.default_required_actions.clone();

        let mut user = User::new(
            user_id.clone(),
            email.clone(),
            display_name,
            first_name,
            last_name,
            status,
            required_actions,
            now,
            now,
        );

        {
            let user_attr_defs = realm_config
                .attribute_definitions
                .as_ref()
                .map(|d| &d.users);
            validation::validate_attributes(
                &request.attributes,
                user_attr_defs.map(Vec::as_slice),
            )?;
            if !request.attributes.is_empty() {
                user.set_attributes(request.attributes.clone());
            }
        }
        if email_verified {
            user.set_email_verified(true);
        }

        let user_bytes = Self::serialize_user(&user)?;
        let user_id_bytes = keys::encode_user_id_value(&user_id);
        let id_key = keys::encode_user_id(&user_id);
        let mut entries = vec![(email_key, user_id_bytes), (id_key, user_bytes)];
        entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
        self.storage
            .put_batch(realm_id, &entries)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::UserCreated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user)
    }

    fn validate_user_attributes(
        attributes: &BTreeMap<String, String>,
    ) -> Result<(), IdentityError> {
        const MAX_TOTAL: usize = 16 * 1024;
        const MAX_VALUE: usize = 1024;
        const MAX_KEY_LEN: usize = 64;
        let mut total = 0usize;
        for (k, v) in attributes {
            if k.is_empty() {
                return Err(IdentityError::InvalidAttribute {
                    reason: "attribute key must not be empty".to_string(),
                });
            }
            if k.len() > MAX_KEY_LEN {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute key '{k}' exceeds {MAX_KEY_LEN} chars"),
                });
            }
            if !k
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
            {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute key '{k}' contains invalid characters"),
                });
            }
            if v.len() > MAX_VALUE {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute value for '{k}' exceeds {MAX_VALUE} bytes"),
                });
            }
            total += k.len() + v.len();
            if total > MAX_TOTAL {
                return Err(IdentityError::InvalidAttribute {
                    reason: "total attributes size exceeds 16 KiB".to_string(),
                });
            }
        }
        Ok(())
    }

    fn serialize_user(user: &User) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(&user.to_storage_record())
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    fn deserialize_user(bytes: &[u8]) -> Result<User, IdentityError> {
        crate::codec::decode::<crate::identity::types::user::UserStorageRecord>(bytes)
            .map(User::from_storage_record)
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    fn write_user_record(
        &self,
        realm_id: &RealmId,
        before: Option<&User>,
        user: &User,
        record: (Vec<u8>, Vec<u8>),
    ) -> Result<(), IdentityError> {
        let (mut puts, deletes) = crate::identity::user_index::index_writes(before, Some(user));
        puts.push(record);
        self.storage
            .write_batch(realm_id, &puts, &deletes)
            .map_err(Self::storage_err)
    }

    fn sorted_user_page(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        page: &crate::core::PageRequest,
    ) -> Result<Vec<User>, IdentityError> {
        use crate::identity::user_index;

        let limit = page.limit.clamp(1, crate::core::MAX_PAGE_LIMIT);
        let prefix = user_index::index_prefix(field, dir);
        let mut items: Vec<User> = Vec::new();
        let mut position = page.offset;
        while (items.len() as u64) < u64::from(limit) {
            #[allow(clippy::cast_possible_truncation)]
            let want = limit - items.len() as u32;
            let walk_cap = position.saturating_add(u64::from(want));
            let (entries, _) = self
                .storage
                .scan_prefix_paged(realm_id, &prefix, position, want, walk_cap)
                .map_err(Self::storage_err)?;
            for entry in &entries {
                let Some(user_id) = user_index::entry_user_id(field, dir, &entry.key, &entry.value)
                else {
                    continue;
                };
                let Some(bytes) = self
                    .storage
                    .get(realm_id, &keys::encode_user_id(&user_id))
                    .map_err(Self::storage_err)?
                else {
                    continue;
                };
                let user = Self::deserialize_user(&bytes)?;
                if user_index::index_key(&user, field, dir) == entry.key {
                    items.push(user);
                }
            }
            if entries.len() < want as usize {
                break;
            }
            position = position.saturating_add(entries.len() as u64);
        }
        Ok(items)
    }

    fn storage_err(e: crate::storage::StorageError) -> IdentityError {
        IdentityError::Storage(Box::new(e))
    }

    #[inline]
    fn require_serving_reads(&self) -> Result<(), IdentityError> {
        self.storage.serves_reads().map_err(Self::storage_err)
    }

    fn serialize_credential(cred: &StoredCredential) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(cred).map_err(|reason| IdentityError::Serialization { reason })
    }

    fn deserialize_credential(bytes: &[u8]) -> Result<StoredCredential, IdentityError> {
        crate::codec::decode(bytes).map_err(|reason| IdentityError::Serialization { reason })
    }

    fn serialize_credential_history(
        history: &[StoredCredential],
    ) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(history).map_err(|reason| IdentityError::Serialization { reason })
    }

    fn deserialize_credential_history(
        bytes: &[u8],
    ) -> Result<Vec<StoredCredential>, IdentityError> {
        crate::codec::decode(bytes).map_err(|reason| IdentityError::Serialization { reason })
    }

    fn password_policy_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<crate::identity::PasswordPolicy>, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .and_then(|r| r.config().password_policy.clone()))
    }

    fn check_realm_argon2_floor(
        &self,
        config: &crate::identity::RealmConfig,
    ) -> Result<(), IdentityError> {
        if config.password_memory_cost.is_none() && config.password_time_cost.is_none() {
            return Ok(());
        }
        if !self.config.credential.meets_owasp_floor() {
            return Ok(());
        }
        let memory = config
            .password_memory_cost
            .unwrap_or(self.config.credential.memory_cost_kib);
        let time = config
            .password_time_cost
            .unwrap_or(self.config.credential.time_cost);
        credentials::validate_argon2_cost(memory, time)
            .map_err(|reason| IdentityError::InvalidInput { reason })
    }

    fn credential_config_for_realm(
        &self,
        realm_id: &RealmId,
    ) -> Result<CredentialConfig, IdentityError> {
        let mut cfg = self.config.credential.clone();
        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(memory_cost) = realm.config().password_memory_cost {
                cfg.memory_cost_kib = memory_cost;
            }
            if let Some(time_cost) = realm.config().password_time_cost {
                cfg.time_cost = time_cost;
            }
        }
        Ok(cfg)
    }

    fn magic_link_expiry_micros(&self, realm_id: &RealmId) -> i64 {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|r| r.config().magic_link_ttl_micros)
            .unwrap_or(MAGIC_LINK_EXPIRY_MICROS)
    }

    fn require_jit_registration_allowed(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();
        match &policy {
            RegistrationPolicy::Open => Ok(()),
            RegistrationPolicy::Disabled => Err(IdentityError::RegistrationDisabled),
            RegistrationPolicy::InviteOnly => Err(IdentityError::RegistrationRequiresInvitation),
            RegistrationPolicy::DomainRestricted(allowed) => {
                let at = email
                    .rfind('@')
                    .ok_or_else(|| IdentityError::InvalidInput {
                        reason: "email must contain '@'".to_string(),
                    })?;
                let domain = &email[at + 1..];
                if allowed.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                    Ok(())
                } else {
                    Err(IdentityError::RegistrationDomainNotAllowed {
                        domain: domain.to_string(),
                    })
                }
            }
        }
    }

    pub(crate) fn dummy_hash_for_realm(&self, realm_id: &RealmId) -> String {
        #[allow(clippy::expect_used)]
        // INVARIANT: the cache mutex guards a HashMap only; nothing it calls
        // can panic while the lock is held, so it cannot be poisoned.
        let mut cache = self
            .dummy_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hash) = cache.get(realm_id) {
            return hash.clone();
        }
        let hash = match self.credential_config_for_realm(realm_id) {
            Ok(cfg) => credentials::compute_dummy_hash(&cfg),
            Err(_) => self.dummy_hash.clone(),
        };
        cache.insert(realm_id.clone(), hash.clone());
        hash
    }

    fn dummy_verify_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        let dummy = self.dummy_hash_for_realm(realm_id);
        let _ = credentials::verify_hash(password, &dummy);
    }

    fn serialize_session(session: &Session) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(&session.to_storage_record())
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    fn deserialize_session(bytes: &[u8]) -> Result<Session, IdentityError> {
        crate::identity::types::session::decode_session_record(bytes)
            .map(Session::from_storage_record)
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    fn load_session_raw(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        let key = keys::encode_session_id(session_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(data) => Ok(Some(Self::deserialize_session(&data)?)),
            None => Ok(None),
        }
    }

    fn vet_new_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<usize, IdentityError> {
        self.require_active_realm(realm_id)?;
        validation::validate_password_length(password.as_bytes())?;
        validation::validate_password_floor(password.as_bytes())?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let policy = self.password_policy_for_realm(realm_id)?;
        if let Some(policy) = policy.as_ref() {
            validation::validate_password_against_policy(
                password.as_bytes(),
                policy,
                Some(user.display_name()),
                Some(user.email()),
            )?;
        }

        self.refuse_breached_password(realm_id, password, &user_id.as_uuid().to_string())?;

        let history_depth = policy.as_ref().and_then(|p| p.history_depth).unwrap_or(0);

        if history_depth > 0 {
            let current_key = keys::encode_credential_key(user_id);
            if let Some(bytes) = self
                .storage
                .get(realm_id, &current_key)
                .map_err(Self::storage_err)?
            {
                let current_cred = Self::deserialize_credential(&bytes)?;
                if credentials::verify_hash(password, &current_cred.hash)? {
                    return Err(IdentityError::PasswordReused);
                }
            }

            let hist_key = keys::encode_credential_history_key(user_id);
            let hist_bytes = self
                .storage
                .get(realm_id, &hist_key)
                .map_err(Self::storage_err)?;
            if let Some(bytes) = hist_bytes {
                let history = Self::deserialize_credential_history(&bytes)?;
                for old_cred in &history {
                    if credentials::verify_hash(password, &old_cred.hash)? {
                        return Err(IdentityError::PasswordReused);
                    }
                }
            }
        }

        Ok(history_depth)
    }

    fn store_vetted_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
        history_depth: usize,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();
        let credential_cfg = self.credential_config_for_realm(realm_id)?;
        let cred = credentials::hash_password(password, &credential_cfg, now)?;
        let cred_bytes = Self::serialize_credential(&cred)?;
        let cred_key = keys::encode_credential_key(user_id);

        if history_depth > 0 {
            let old_bytes = self
                .storage
                .get(realm_id, &cred_key)
                .map_err(Self::storage_err)?;
            if let Some(bytes) = old_bytes {
                let old_cred = Self::deserialize_credential(&bytes)?;
                let hist_key = keys::encode_credential_history_key(user_id);
                let hist_bytes = self
                    .storage
                    .get(realm_id, &hist_key)
                    .map_err(Self::storage_err)?;
                let mut history = if let Some(b) = hist_bytes {
                    Self::deserialize_credential_history(&b)?
                } else {
                    Vec::new()
                };
                history.insert(0, old_cred);
                history.truncate(history_depth);
                let new_hist_bytes = Self::serialize_credential_history(&history)?;
                self.storage
                    .put(realm_id, &hist_key, &new_hist_bytes)
                    .map_err(Self::storage_err)?;
            }
        }

        self.storage
            .put(realm_id, &cred_key, &cred_bytes)
            .map_err(Self::storage_err)?;

        self.set_password_reset_watermark(realm_id, user_id, now)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        if let Err(e) = self.revoke_all_user_sessions(realm_id, user_id, None) {
            tracing::warn!(
                user_id = %user_id.as_uuid(),
                error = %e,
                "revoke_all_user_sessions failed on set_password"
            );
        }

        Ok(())
    }

    fn sha256_hex(data: &[u8]) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, data);
        hex_encode(digest.as_ref())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn rotate_grant_family(
        &self,
        realm_id: &RealmId,
        fid: &str,
        refresh_token: &str,
        session_id: &SessionId,
        user_id: &UserId,
        now_secs: i64,
        claims: &TokenClaims,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError> {
        let rotation_lock = self.grant_family_lock(realm_id, fid);
        // INVARIANT: guard held only across the sync rotation window; no .await in scope.
        let rotation_guard = rotation_lock.lock().expect("grant family lock poisoned");

        let family_key = keys::encode_grant_family(fid);
        let family_bytes = self
            .storage
            .get(realm_id, &family_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::TokenRevoked)?;
        let family: StoredGrantFamily =
            serde_json::from_slice(&family_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if self.grant_family_is_revoked(realm_id, &family)? {
            return Err(IdentityError::TokenRevoked);
        }

        if let Some(ref client_id) = family.client_id {
            let Some(client) = self.get_client(realm_id, client_id)? else {
                return Err(IdentityError::TokenRevoked);
            };
            Self::refuse_inactive_client(&client)?;
            if !client.allows_refresh_token() {
                return Err(IdentityError::UnsupportedGrantType);
            }
            Self::require_dpop_for_bound_client(Some(&client), dpop_jkt)?;

            let authenticated = bind_ctx.and_then(|c| c.authenticated_client_id.as_ref());
            if authenticated.is_some_and(|presented| presented != client_id) {
                return Err(IdentityError::InvalidGrant {
                    reason: "the refresh token was issued to another client".to_string(),
                });
            }
            if !client.is_public() && authenticated.is_none() {
                return Err(IdentityError::InvalidClient);
            }
        }

        if !Self::refresh_token_matches_hash(refresh_token, &family.current_refresh_hash) {
            return Err(self.revoke_replayed_family(
                realm_id,
                &family_key,
                family,
                rotation_guard,
                session_id,
            ));
        }

        if let Some(ref required_jkt) = family.bound_jkt {
            if dpop_jkt != Some(required_jkt.as_str()) {
                return Err(IdentityError::DPopBindingMismatch);
            }
        }

        if let Some(jti) = bind_ctx.and_then(|c| c.dpop_jti.as_deref()) {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        {
            let row_lock = self.session_row_lock(realm_id, session_id);
            // INVARIANT: guard held only across the sync load + check; no .await in scope.
            let _row = row_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.refreshable_session_locked(realm_id, session_id)?;
        }

        use crate::identity::oidc::AccessTokenAuthorization;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.require_grant_resource(realm_id, resource, family.resources.first())?;

        let resolved_client = if let Some(ref cid) = family.client_id {
            self.get_client(realm_id, cid)?
        } else {
            None
        };
        let org_id = claims
            .oid
            .as_deref()
            .map(str::parse::<crate::core::OrganizationId>)
            .transpose()
            .map_err(|_| IdentityError::InvalidGrant {
                reason: "the grant names an invalid organization".to_string(),
            })?;
        if let Some(ref org) = org_id {
            if !self.org_context_holds(realm_id, org, user_id)? {
                return Err(IdentityError::InvalidGrant {
                    reason: "the organization of the grant is no longer available".to_string(),
                });
            }
        }
        let grant_scopes = scope_grant::scope_list(claims.scope.as_deref());
        let consent_key = resolved_client.as_ref().map(|c| ConsentKey {
            user_id: user_id.clone(),
            client_id: c.client_id().clone(),
            org_id: org_id.clone(),
            resource: family.resources.first().cloned(),
        });
        if let (Some(client), Some(key)) = (resolved_client.as_ref(), consent_key.as_ref()) {
            self.require_refresh_scopes_defined(realm_id, client, key, &grant_scopes)?;
        }
        let resolved = self.grant_scopes(
            realm_id,
            &scope_grant::ScopeGrant {
                user_id: Some(user_id),
                client: resolved_client.as_ref(),
                requested: &grant_scopes,
                resource: family.resources.first(),
                org_id: org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: family.scope_narrowed,
                issuing: true,
            },
        )?;
        if let (Some(client), Some(key)) = (resolved_client.as_ref(), consent_key.as_ref()) {
            self.require_refresh_disclosure(realm_id, client, key, &resolved.granted_scopes)?;
        }
        let refreshed_scope = claims
            .scope
            .as_ref()
            .map(|_| resolved.granted_scopes.join(" "));
        let sentinel_client = OAuthClient::new(
            ClientId::generate(),
            "session".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);
        let authz_mode = effective_client.access_token_authorization();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &crate::rbac::ResolvedPermissions::default()
        };

        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();
        let (roles, groups, permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            effective_client,
            access_resolved,
            &granted_scopes,
            claims.oid.as_deref(),
            ClaimTarget::AccessToken,
        );
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;

        let client_id_str = family
            .client_id
            .as_ref()
            .map(crate::identity::tokens::issued_client_id)
            .unwrap_or_default();
        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &user_id.to_string(),
            &client_id_str,
            "refresh_token",
            refreshed_scope.as_deref(),
            Some(&session_id.as_uuid().to_string()),
            &roles,
            &groups,
            &permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = family.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }

        let embedded = authz_mode == AccessTokenAuthorization::Embedded;
        let effective_perms: Vec<String> = if embedded { permissions } else { Vec::new() };
        let effective_roles = if embedded { roles } else { Vec::new() };
        let effective_groups = if embedded { groups } else { Vec::new() };

        let org_slug: Option<String> = claims.oid.as_deref().and_then(|oid_str| {
            let org_id = oid_str.parse::<crate::core::OrganizationId>().ok()?;
            match self.get_organization(realm_id, &org_id) {
                Ok(Some(org)) => Some(org.slug().to_string()),
                _ => {
                    tracing::warn!(
                        oid = oid_str,
                        "org unresolved on refresh; org_groups omitted"
                    );
                    None
                }
            }
        });
        let org_groups: Vec<String> = match org_slug {
            Some(slug) if !effective_groups.is_empty() => effective_groups
                .iter()
                .map(|g| format!("/{slug}/{g}"))
                .collect(),
            _ => Vec::new(),
        };

        let signing_key = self.get_signing_key_or_default(realm_id);
        let iat = now_secs;

        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);

        let aud = if family.resources.is_empty() {
            Audience::single(self.config.token.audience.clone())
        } else {
            Audience::with_resource(self.config.token.audience.clone(), &family.resources[0])
        };

        let new_access_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: aud.clone(),
            exp: iat + access_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: refreshed_scope.clone(),
            nonce: None,
            azp: None,
            roles: effective_roles.clone(),
            groups: effective_groups.clone(),
            org_groups,
            permissions: effective_perms.clone(),
            act: None,
            amr: family.amr_values.clone(),
            cnf: dpop_jkt.map(|jkt| crate::identity::tokens::CnfClaim {
                jkt: jkt.to_string(),
            }),
            custom: custom.clone(),
            sv: claims.sv,
        };
        let new_refresh_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + refresh_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "refresh".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: refreshed_scope.clone(),
            nonce: None,
            azp: None,
            roles: effective_roles,
            groups: effective_groups,
            org_groups: Vec::new(),
            permissions: effective_perms,
            act: None,
            amr: Vec::new(),
            cnf: family
                .bound_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            custom,
            sv: None,
        };

        let new_access = signing_key.issue_token(&new_access_claims)?;
        let new_refresh = signing_key.issue_token(&new_refresh_claims)?;

        let mut rotated = family.clone();
        rotated.current_refresh_hash = Self::sha256_hex(new_refresh.as_bytes());
        rotated.expires_at = crate::core::Timestamp::from_micros(
            self.clock.now().as_micros() + refresh_ttl_secs * 1_000_000,
        );
        let updated = serde_json::to_vec(&rotated).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let presented_hash = Self::sha256_hex(refresh_token.as_bytes());
        let commit = self.commit_refresh_rotation(
            realm_id,
            session_id,
            &keys::encode_consumed_refresh(&presented_hash),
            crate::core::Timestamp::from_micros(claims.exp.saturating_mul(1_000_000)),
            (family_key.clone(), updated),
        )?;
        if let refresh_commit::RotationCommit::AlreadyClaimed = commit {
            if self.grant_family_is_revoked(realm_id, &family)? {
                return Err(IdentityError::TokenRevoked);
            }
            return Err(self.revoke_replayed_family(
                realm_id,
                &family_key,
                family,
                rotation_guard,
                session_id,
            ));
        }

        Ok(TokenPair::new(new_access, new_refresh))
    }

    fn revoke_replayed_family(
        &self,
        realm_id: &RealmId,
        family_key: &[u8],
        mut family: StoredGrantFamily,
        rotation_guard: std::sync::MutexGuard<'_, ()>,
        session_id: &SessionId,
    ) -> IdentityError {
        if let Err(e) = self.mark_grant_family_revoked(realm_id, &family) {
            return e;
        }
        family.revoked = true;
        let written = serde_json::to_vec(&family)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
            .and_then(|updated| {
                self.storage
                    .put(realm_id, family_key, &updated)
                    .map_err(Self::storage_err)
            });
        if let Err(e) = written {
            return e;
        }
        drop(rotation_guard);
        if let Err(e) = self.revoke_session(realm_id, session_id) {
            tracing::error!(
                error = %e,
                session_id = %session_id.as_uuid(),
                "refresh-token theft detected, but the session cascade \
                 failed; the session may still be live"
            );
        }
        IdentityError::TokenRevoked
    }

    fn generate_user_code(rng: &ring::rand::SystemRandom) -> Result<String, IdentityError> {
        crate::identity::user_code::generate_user_code_with(rng)
    }

    fn pkce_s256_challenge(verifier: &str) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest.as_ref())
    }

    fn pkce_s256_verifier_matches(verifier: &str, challenge: &str) -> bool {
        crate::core::ct_eq_secret_str(&Self::pkce_s256_challenge(verifier), challenge)
    }

    fn refresh_token_matches_hash(refresh_token: &str, stored_hash: &str) -> bool {
        crate::core::ct_eq_secret_str(&Self::sha256_hex(refresh_token.as_bytes()), stored_hash)
    }

    fn persist_session(&self, realm_id: &RealmId, session: &Session) -> Result<(), IdentityError> {
        self.persist_session_with(realm_id, session, Vec::new())
    }

    fn session_created_index_puts(session: &Session) -> [(Vec<u8>, Vec<u8>); 2] {
        keys::session_created_keys(session.id(), session.created_at()).map(|key| (key, Vec::new()))
    }

    fn persist_session_with(
        &self,
        realm_id: &RealmId,
        session: &Session,
        extra: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), IdentityError> {
        let session_bytes = Self::serialize_session(session)?;
        let id_key = keys::encode_session_id(session.id());
        let live_key = keys::encode_live_session(session.id());
        let mut batch = Vec::with_capacity(2 + extra.len());
        batch.push((id_key, session_bytes));
        if session.is_revoked() {
            batch.extend(extra);
            let [ascending, descending] =
                keys::session_created_keys(session.id(), session.created_at());
            self.storage
                .write_batch(realm_id, &batch, &[live_key, ascending, descending])
                .map_err(Self::storage_err)?;
        } else {
            batch.push((live_key, Vec::new()));
            batch.extend(extra);
            self.storage
                .put_batch(realm_id, &batch)
                .map_err(Self::storage_err)?;
        }
        if session.is_valid(self.clock.now()) {
            self.session_cache_insert(realm_id, session);
        } else {
            self.session_cache_invalidate(realm_id, session.id());
        }
        Ok(())
    }

    fn session_cache_insert(&self, realm_id: &RealmId, session: &Session) {
        let gen_before_read = self.session_cache_gen.load(Ordering::SeqCst);
        let now = self.clock.now();
        match self.load_session_raw(realm_id, session.id()) {
            Ok(Some(stored)) if stored.is_valid(now) && !stored.is_policy_expired(now) => {
                self.session_cache_fill(realm_id, &Arc::new(stored), gen_before_read);
            }
            _ => self.session_cache_invalidate(realm_id, session.id()),
        }
    }

    fn session_cache_fill(&self, realm_id: &RealmId, session: &Arc<Session>, gen_before_read: u64) {
        if self.session_cache.load().len() >= SESSION_CACHE_MAX {
            return;
        }
        let key = (realm_id.clone(), session.id().clone());
        self.session_cache.rcu(|map| {
            let mut m = HashMap::clone(map);
            if self.session_cache_gen.load(Ordering::SeqCst) == gen_before_read {
                m.insert(key.clone(), Arc::clone(session));
            }
            m
        });
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.session_cache_gen.load(Ordering::SeqCst) != gen_before_read {
            self.session_cache_evict(realm_id, session.id());
        }
    }

    fn session_cache_invalidate(&self, realm_id: &RealmId, session_id: &SessionId) {
        self.session_cache_gen.fetch_add(1, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
        self.session_cache_evict(realm_id, session_id);
    }

    fn get_session_arc(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Arc<Session>>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.session_lookup",
                "hearth.session_id" = %session_id,
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        self.require_serving_reads()?;

        let now = self.clock.now();

        let cache_key = (realm_id.clone(), session_id.clone());
        {
            let cache = self.session_cache.load();
            if let Some(s) = cache.get(&cache_key) {
                let arc = Arc::clone(s);
                drop(cache);
                return if !arc.is_valid(now) {
                    self.session_cache_evict(realm_id, session_id);
                    Ok(None)
                } else if arc.is_policy_expired(now) {
                    Ok(None)
                } else {
                    Ok(Some(arc))
                };
            }
        }

        let gen_before_read = self.session_cache_gen.load(Ordering::SeqCst);
        let session = self.load_session_raw(realm_id, session_id)?;
        match session {
            Some(s) if s.is_valid(now) && !s.is_policy_expired(now) => {
                let arc = Arc::new(s);
                self.session_cache_fill(realm_id, &arc, gen_before_read);
                Ok(Some(arc))
            }
            _ => Ok(None),
        }
    }

    fn session_cache_evict(&self, realm_id: &RealmId, session_id: &SessionId) {
        let key = (realm_id.clone(), session_id.clone());
        if !self.session_cache.load().contains_key(&key) {
            return;
        }
        self.session_cache.rcu(|map| {
            let mut m = HashMap::clone(map);
            m.remove(&key);
            m
        });
    }

    fn purge_realm_caches(&self, realm_id: &RealmId) {
        self.session_cache_gen.fetch_add(1, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
        let has_sessions = self
            .session_cache
            .load_full()
            .keys()
            .any(|(r, _)| r == realm_id);
        if has_sessions {
            self.session_cache.rcu(|map| {
                let mut m = HashMap::clone(map);
                m.retain(|(r, _), _| r != realm_id);
                m
            });
        }
        if let Ok(mut mfa) = self.mfa_dek_cache.lock() {
            mfa.remove(realm_id);
        }
        if let Ok(mut dummies) = self.dummy_hashes.lock() {
            dummies.remove(realm_id);
        }
        if let Ok(mut nonce) = self.dpop_nonce_cache.lock() {
            nonce.remove(realm_id);
        }
        self.realm_key_epoch.remove(realm_id);
    }

    fn evict_session_by_policy(
        &self,
        realm_id: &RealmId,
        session: &Session,
        now: crate::core::Timestamp,
    ) -> Result<(), IdentityError> {
        let reason = session.policy_expiry_reason(now).unwrap_or("unknown");
        let mut evicted = session.clone();
        evicted.revoke();
        self.persist_session(realm_id, &evicted)?;
        self.session_cache_invalidate(realm_id, evicted.id());
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if realm.config().session_version.enabled {
                let retention = realm.config().session_version.delta_retention_seconds;
                let _ = self.sv_store.bump(realm_id, evicted.id(), retention);
            }
        }
        let ctx = crate::audit::context::AuditContext {
            actor: crate::audit::context::Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::SessionPolicyEviction {
                user_id: evicted.user_id().as_uuid().to_string(),
                session_id: evicted.id().as_uuid().to_string(),
                reason,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            crate::audit::AuditAction::SessionEvicted,
            "session",
            &evicted.id().as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub fn sweep_expired_sessions(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        let (has_idle, has_abs) = if let Ok(Some(realm)) = self.get_realm(realm_id) {
            (
                realm.config().idle_timeout_secs.is_some(),
                realm.config().absolute_timeout_secs.is_some(),
            )
        } else {
            return Ok(0);
        };
        if !has_idle && !has_abs {
            return Ok(0);
        }
        let now = self.clock.now();
        let mut evicted: u64 = 0;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let live_keys = self.live_session_keys_after(
                realm_id,
                after.as_deref(),
                crate::core::MAX_PAGE_LIMIT as usize,
            )?;
            let Some(last) = live_keys.last() else {
                break;
            };
            after = Some(last.clone());
            for live_key in &live_keys {
                let Some(session) = self.live_session_record(realm_id, live_key)? else {
                    continue;
                };
                if session.is_valid(now)
                    && session.is_policy_expired(now)
                    && self
                        .evict_session_by_policy(realm_id, &session, now)
                        .is_ok()
                {
                    evicted += 1;
                }
            }
        }
        Ok(evicted)
    }

    pub(crate) fn token_cache_hash(token: &str) -> Option<[u8; 32]> {
        let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
        digest.as_ref().try_into().ok()
    }

    fn token_claims_cache_insert(
        &self,
        key: [u8; 32],
        claims: Arc<TokenClaims>,
        gen_at_verify: u64,
    ) {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let gen = &self.token_claims_cache_gen;
        self.token_claims_cache.insert(key, claims, now_secs, || {
            gen.load(Ordering::Acquire) == gen_at_verify
        });
    }

    fn serialize_realm(realm: &Realm) -> Result<Vec<u8>, IdentityError> {
        serde_json::to_vec(realm).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    fn deserialize_realm(bytes: &[u8]) -> Result<Realm, IdentityError> {
        serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    fn get_signing_key_or_default(&self, realm_id: &RealmId) -> Arc<SigningKey> {
        self.get_or_load_realm_signing_key(realm_id)
            .unwrap_or_else(|_| Arc::clone(&self.signing_key))
    }

    fn realm_key_epoch_bump_locked(&self, realm_id: &RealmId) -> (u64, (Vec<u8>, Vec<u8>)) {
        let next_epoch = self
            .read_persisted_key_epoch(realm_id)
            .max(self.realm_key_epoch.get(realm_id).unwrap_or(0))
            .wrapping_add(1);
        (
            next_epoch,
            (
                keys::encode_realm_key_epoch(realm_id),
                next_epoch.to_le_bytes().to_vec(),
            ),
        )
    }

    fn evict_realm_key_caches_locked(&self, realm_id: &RealmId, epoch: u64) {
        self.realm_key_epoch.insert(realm_id.clone(), epoch);

        self.realm_signing_keys.remove(realm_id);
        self.realm_retiring_keys.remove(realm_id);
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        self.flush_token_claims_cache();
    }

    fn system_realm_has_users(&self) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::user_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;
        Ok(!entries.is_empty())
    }

    fn import_user_record(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        let (user, entries) = self.prepare_import(realm_id, request)?;
        self.storage
            .put_batch(realm_id, &entries)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::UserCreated,
            "user",
            &user.id().as_uuid().to_string(),
        )?;

        Ok(user)
    }

    fn prepare_import(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<(User, ImportRows), IdentityError> {
        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name = if request.display_name.trim().is_empty() {
            let synthesized = format!("{} {}", first_name, last_name).trim().to_string();
            if synthesized.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "Display name or first/last name is required".to_string(),
                });
            }
            validation::validate_display_name(&synthesized)?
        } else {
            validation::validate_display_name(&request.display_name)?
        };

        let email_key = keys::encode_user_email(&email);
        if self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let user_id = request.id.clone().unwrap_or_else(UserId::generate);
        let id_key = keys::encode_user_id(&user_id);
        if self
            .storage
            .get(realm_id, &id_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::InvalidInput {
                reason: "a user with this id already exists".to_string(),
            });
        }

        let now = self.clock.now();
        let restored = request.restored.as_ref();
        let mut user = User::new(
            user_id.clone(),
            email.clone(),
            display_name,
            first_name,
            last_name,
            request.status,
            restored.map_or_else(Vec::new, |r| r.required_actions.clone()),
            restored.map_or(now, |r| r.created_at),
            restored.map_or(now, |r| r.updated_at),
        );
        if let Some(r) = restored {
            user.set_email_verified(r.email_verified);
            user.set_email_otp_enabled(r.email_otp_enabled);
        }

        if !request.attributes.is_empty() {
            Self::validate_user_attributes(&request.attributes)?;
            user.set_attributes(request.attributes.clone());
        }

        let user_bytes = Self::serialize_user(&user)?;
        let user_id_bytes = keys::encode_user_id_value(&user_id);

        let mut entries = Vec::with_capacity(10);
        entries.push((email_key, user_id_bytes));
        entries.push((id_key, user_bytes));
        entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);

        if let Some(raw) = &request.credential {
            let algorithm = classify_phc_algorithm(&raw.phc_string).ok_or_else(|| {
                IdentityError::InvalidInput {
                    reason: "unrecognized password hash format".to_string(),
                }
            })?;
            let created_at = raw.created_at_micros.unwrap_or_else(|| now.as_micros());
            let stored = StoredCredential {
                algorithm,
                hash: raw.phc_string.clone(),
                created_at,
                pepper_version: None,
            };
            let cred_bytes = Self::serialize_credential(&stored)?;
            let cred_key = keys::encode_credential_key(&user_id);
            entries.push((cred_key, cred_bytes));
        }

        Ok((user, entries))
    }

    fn import_users_in_chunks(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
        depth: usize,
    ) -> Vec<Result<User, IdentityError>> {
        if keys::is_system_realm(realm_id) {
            return requests
                .iter()
                .map(|_| {
                    Err(IdentityError::SystemRealmProtected {
                        operation: "import_user",
                    })
                })
                .collect();
        }
        let mut results = Vec::with_capacity(requests.len());
        for chunk in requests.chunks(depth.max(1)) {
            self.import_user_chunk(realm_id, chunk, &mut results);
        }
        results
    }

    fn import_user_chunk(
        &self,
        realm_id: &RealmId,
        chunk: &[ImportUserRequest],
        results: &mut Vec<Result<User, IdentityError>>,
    ) {
        let mut slots: Vec<ImportSlot> = Vec::with_capacity(chunk.len());
        for request in chunk {
            let (user, entries) = match self.prepare_import(realm_id, request) {
                Ok(prepared) => prepared,
                Err(e) => {
                    slots.push(ImportSlot::Done(Err(e)));
                    continue;
                }
            };
            let event = CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: user.id().as_uuid().to_string(),
                metadata: None,
            };
            let storage = Arc::clone(&self.storage);
            let realm = realm_id.clone();
            let merged = self.audit.with_pending_append(
                &event,
                Box::new(move |audit_kvs| {
                    let mut combined = entries;
                    combined.extend_from_slice(audit_kvs);
                    storage.enqueue_batch(&realm, &combined)
                }),
            );
            match merged {
                Ok(pending) => slots.push(ImportSlot::Pending(user, pending)),
                Err(_) => {
                    slots = self
                        .settle_imports(slots)
                        .into_iter()
                        .map(ImportSlot::Done)
                        .collect();
                    slots.push(ImportSlot::Done(self.import_user_record(realm_id, request)));
                }
            }
        }
        results.extend(self.settle_imports(slots));
    }

    fn settle_imports(&self, mut slots: Vec<ImportSlot>) -> Vec<Result<User, IdentityError>> {
        if let Some(i) = slots.iter().position(ImportSlot::leads_commit) {
            let settled = self.settle_import(slots.remove(i));
            slots.insert(i, ImportSlot::Done(settled));
        }
        slots
            .into_iter()
            .map(|slot| self.settle_import(slot))
            .collect()
    }

    fn settle_import(&self, slot: ImportSlot) -> Result<User, IdentityError> {
        match slot {
            ImportSlot::Done(result) => result,
            ImportSlot::Pending(user, pending) => {
                let durable = self.storage.await_batch_durable(pending.handle);
                if durable.is_err() {
                    (pending.on_failure)();
                } else {
                    (pending.on_success)();
                }
                durable.map(|()| user).map_err(Self::storage_err)
            }
        }
    }

    fn verify_token_signature_for_realm(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<TokenClaims, IdentityError> {
        self.verify_token_signature_for_realm_detailed(realm_id, token)
            .map(|(claims, _)| claims)
    }

    fn verify_token_signature_for_realm_detailed(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<(TokenClaims, bool), IdentityError> {
        self.sync_realm_key_epoch(realm_id);
        self.sync_control_epoch();
        let realm_key = self.get_or_load_realm_signing_key(realm_id)?;
        match tokens::verify_token_signature(token, realm_key.public_key_bytes()) {
            Ok(claims) => Ok((claims, false)),
            Err(active_err) => {
                let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
                let retiring = self.get_or_load_realm_retiring_keys(realm_id);
                for entry in retiring.iter() {
                    if entry.deadline_secs <= now_secs {
                        continue;
                    }
                    if let Ok(claims) =
                        tokens::verify_token_signature(token, entry.key.public_key_bytes())
                    {
                        return Ok((claims, true));
                    }
                }
                Err(active_err)
            }
        }
    }

    fn get_or_load_realm_retiring_keys(&self, realm_id: &RealmId) -> Arc<Vec<RetiringSigningKey>> {
        if let Some(keys) = self.realm_retiring_keys.get(realm_id) {
            return keys;
        }
        let loaded = Arc::new(self.load_realm_retiring_keys(realm_id));
        self.realm_retiring_keys
            .insert(realm_id.clone(), Arc::clone(&loaded));
        loaded
    }

    fn load_realm_retiring_keys(&self, realm_id: &RealmId) -> Vec<RetiringSigningKey> {
        let sys_realm = keys::system_realm_id();
        let scan_prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let scan_end = keys::prefix_end(&scan_prefix);
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let mut out = Vec::new();
        if let Ok(entries) = self.storage.scan(&sys_realm, &scan_prefix, &scan_end) {
            for entry in entries {
                let Some(deadline_secs) = keys::parse_retiring_key_deadline(&entry.key) else {
                    continue;
                };
                let Ok(plaintext) =
                    crate::identity::key_encryption::unwrap_key_strict(&entry.value, kek)
                else {
                    continue;
                };
                if let Ok(retiring_key) = SigningKey::from_pkcs8(&plaintext) {
                    out.push(RetiringSigningKey {
                        deadline_secs,
                        key: Arc::new(retiring_key),
                    });
                }
            }
        }
        out
    }

    fn plan_system_key_import(
        &self,
        current: &SigningKey,
        archived: &SigningKey,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        if current.key_id() == archived.key_id() {
            return Ok(ImportOutcome::Skipped);
        }
        let pristine = !self.system_realm_has_users()?;
        if !pristine && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.refuse_rotated_away_active_key(
            &keys::system_realm_id(),
            KeyFamily::Ed25519,
            archived.key_id(),
        )?;
        Ok(if pristine {
            ImportOutcome::Created
        } else {
            ImportOutcome::Overwritten
        })
    }

    fn purge_realm_retiring_keys(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
        cutoff_secs: Option<u64>,
    ) -> usize {
        let sys_realm = keys::system_realm_id();
        let scan_prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let scan_end = keys::prefix_end(&scan_prefix);
        let entries = match storage.scan(&sys_realm, &scan_prefix, &scan_end) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::info!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "retiring-key purge: scan failed"
                );
                return 0;
            }
        };
        let mut purged = 0usize;
        for entry in entries {
            if let Some(now_secs) = cutoff_secs {
                let live = keys::parse_retiring_key_deadline(&entry.key)
                    .is_some_and(|deadline| deadline > now_secs);
                if live {
                    continue;
                }
            }
            if let Err(e) = storage.delete(&sys_realm, &entry.key) {
                tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "retiring-key purge: delete failed"
                );
            } else {
                purged += 1;
            }
        }
        purged
    }

    fn flush_token_claims_cache(&self) {
        self.token_claims_cache_gen.fetch_add(1, Ordering::AcqRel);
        self.token_claims_cache.clear();
    }

    fn token_claims_cache_generation(&self) -> u64 {
        self.token_claims_cache_gen.load(Ordering::Acquire)
    }

    fn parse_session_id_claim(claims: &TokenClaims) -> Result<Option<SessionId>, IdentityError> {
        if claims.sid == "none" {
            return Ok(None);
        }

        claims
            .sid
            .parse::<SessionId>()
            .map(Some)
            .map_err(|_| IdentityError::InvalidToken)
    }

    fn parse_user_id_claim(claims: &TokenClaims) -> Result<UserId, IdentityError> {
        match crate::core::TokenSubject::parse(&claims.sub) {
            Some(crate::core::TokenSubject::User(user_id)) => Ok(user_id),
            _ => Err(IdentityError::InvalidToken),
        }
    }
}

impl EmbeddedIdentityEngine {
    fn bump_control_epoch(&self) {
        self.publish_control(None);
    }

    fn publish_control(&self, op: Option<control::ControlOp>) {
        let _in_flight = self.control.begin_local_bump();
        let epoch = self.persist_control_epoch_bump();
        self.control.apply(op, epoch);
        if epoch.is_none() {
            self.control.owe_bump();
        }
    }

    fn persist_control_epoch_bump(&self) -> Option<u64> {
        let sys_realm = keys::system_realm_id();
        let key = keys::encode_control_epoch();
        match self.storage.increment_u64(&sys_realm, &key) {
            Ok(next) => Some(next),
            Err(err) => {
                crate::metrics::metrics()
                    .control_epoch_bump_failures_total
                    .inc();
                tracing::error!(
                    error = %err,
                    "could not persist the control epoch bump: other nodes will not reload \
                     for this control until the retried bump succeeds \
                     (hearth_control_epoch_bumps_owed)"
                );
                None
            }
        }
    }

    fn sync_epochs_debounced(&self, realm_id: &RealmId) {
        let now = self.clock.now().as_micros();
        if Self::claim_window(&self.epoch_sync_after, now) {
            self.sync_control_epoch();
        }
        if self.claim_realm_window(realm_id, now) {
            self.sync_realm_key_epoch(realm_id);
        }
    }

    fn claim_window(due_at: &AtomicI64, now: i64) -> bool {
        let due = due_at.load(Ordering::Acquire);
        now >= due
            && due_at
                .compare_exchange(
                    due,
                    now.saturating_add(EPOCH_SYNC_INTERVAL_MICROS),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    fn claim_realm_window(&self, realm_id: &RealmId, now: i64) -> bool {
        Self::claim_window(&self.realm_epoch_due[realm_epoch_window(realm_id)], now)
    }

    fn sync_control_epoch(&self) {
        let sys_realm = keys::system_realm_id();
        let key = keys::encode_control_epoch();
        match self.storage.get(&sys_realm, &key) {
            Ok(raw) => match crate::storage::decode_u64_counter(raw.as_deref()) {
                Ok(persisted) => self.control.signal(persisted),
                Err(err) => tracing::warn!(error = %err, "the control epoch row is corrupted"),
            },
            Err(err) => tracing::warn!(error = %err, "could not read the control epoch"),
        }
    }

    fn read_persisted_key_epoch(&self, realm_id: &RealmId) -> u64 {
        let sys_realm = keys::system_realm_id();
        let epoch_key = keys::encode_realm_key_epoch(realm_id);
        match self.storage.get(&sys_realm, &epoch_key) {
            Ok(Some(bytes)) => <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_le_bytes)
                .unwrap_or(0),
            Ok(None) => 0,
            Err(err) => {
                tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %err,
                    "could not read the realm signing-key epoch; \
                     keeping the cached key for this call"
                );
                self.realm_key_epoch.get(realm_id).unwrap_or(0)
            }
        }
    }

    fn sync_realm_key_epoch(&self, realm_id: &RealmId) {
        let persisted = self.read_persisted_key_epoch(realm_id);
        self.observe_realm_key_epoch(realm_id, persisted);
    }

    fn observe_realm_key_epoch(&self, realm_id: &RealmId, persisted: u64) {
        let local = self.realm_key_epoch.get(realm_id).unwrap_or(0);
        if persisted <= local {
            return;
        }
        self.realm_key_epoch.insert(realm_id.clone(), persisted);
        self.realm_signing_keys.remove(realm_id);
        self.realm_retiring_keys.remove(realm_id);
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        self.flush_token_claims_cache();
        tracing::info!(
            realm = %realm_id.as_uuid(),
            epoch = persisted,
            "signing key rotated on another node; local key caches invalidated"
        );
    }

    fn get_or_load_realm_signing_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Arc<SigningKey>, IdentityError> {
        if let Some(key) = self.realm_signing_keys.get(realm_id) {
            return Ok(key);
        }

        let epoch_before = self.realm_key_epoch.get(realm_id).unwrap_or(0);

        let sys_realm = keys::system_realm_id();
        let key_storage_key = keys::encode_realm_signing_key(realm_id);
        let raw = self
            .storage
            .get(&sys_realm, &key_storage_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::RealmNotFound)?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;

        let signing_key = Arc::new(SigningKey::from_pkcs8(&key_bytes)?);

        self.realm_signing_keys
            .insert(realm_id.clone(), Arc::clone(&signing_key));
        if self.realm_key_epoch.get(realm_id).unwrap_or(0) != epoch_before {
            self.realm_signing_keys.remove(realm_id);
        }

        Ok(signing_key)
    }
}

impl EmbeddedIdentityEngine {
    fn bulk_revoke_sessions(&self, realm_id: &RealmId) {
        let mut after: Option<Vec<u8>> = None;
        loop {
            let Ok(live_keys) = self.live_session_keys_after(
                realm_id,
                after.as_deref(),
                crate::core::MAX_PAGE_LIMIT as usize,
            ) else {
                return;
            };
            let Some(last) = live_keys.last() else {
                return;
            };
            after = Some(last.clone());
            for live_key in &live_keys {
                let Ok(Some(mut session)) = self.live_session_record(realm_id, live_key) else {
                    continue;
                };
                let session_id = session.id().clone();
                session.revoke();
                let _ = self.persist_session(realm_id, &session);
                self.session_cache_invalidate(realm_id, &session_id);
            }
        }
    }

    fn live_session_keys_after(
        &self,
        realm_id: &RealmId,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        self.prefix_keys_after(realm_id, &keys::live_session_scan_prefix(), after, limit)
    }

    pub(crate) fn session_page_walk(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
        walk_max: usize,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError> {
        use crate::identity::search::{SessionPageCursor, SortDir};

        let limit = limit.clamp(1, crate::core::MAX_PAGE_LIMIT) as usize;
        let total = self
            .storage
            .count_prefix(realm_id, &keys::live_session_scan_prefix(), 0)
            .map_err(Self::storage_err)?;
        let other = match dir {
            SortDir::Asc => SortDir::Desc,
            SortDir::Desc => SortDir::Asc,
        };
        let (cursor_id, backward) = match cursor {
            SessionPageCursor::First => (None, false),
            SessionPageCursor::After(id) => (Some(id), false),
            SessionPageCursor::Before(id) => (Some(id), true),
        };
        let cursor_session = match cursor_id {
            Some(id) => self.load_session_raw(realm_id, id)?,
            None => None,
        };
        let (walk_dir, backward) = if backward && cursor_session.is_some() {
            (other, true)
        } else {
            (dir, false)
        };
        let start_after = cursor_session
            .as_ref()
            .map(|s| keys::encode_session_created(s.id(), s.created_at(), walk_dir));

        let mut walk = self.walk_created_index(
            realm_id,
            walk_dir,
            start_after.as_deref(),
            status,
            limit,
            walk_max,
        )?;
        let cursor_id = cursor_session.map(|s| s.id().clone());
        let (prev, next) = if backward {
            walk.sessions.reverse();
            let prev = if walk.more { walk.last_walked } else { None };
            (prev, walk.first_walked.or(cursor_id))
        } else {
            let prev = cursor_id.map(|c| walk.first_walked.unwrap_or(c));
            let next = if walk.more { walk.last_walked } else { None };
            (prev, next)
        };
        Ok(crate::identity::search::SessionCursorPage {
            sessions: walk.sessions,
            prev,
            next,
            total,
        })
    }

    fn walk_created_index(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        after: Option<&[u8]>,
        status: crate::identity::search::SessionStatusFilter,
        limit: usize,
        walk_max: usize,
    ) -> Result<CreatedIndexWalk, IdentityError> {
        use crate::identity::search::SessionStatusFilter;

        let now = self.clock.now().as_micros();
        let prefix = keys::session_created_scan_prefix(dir);
        let walk_max = walk_max.max(1);
        let mut walk = CreatedIndexWalk::default();
        let mut walked = 0usize;
        let mut after = after.map(<[u8]>::to_vec);
        'walk: loop {
            let want = (walk_max - walked).min(crate::core::MAX_PAGE_LIMIT as usize) + 1;
            let batch = self.prefix_keys_after(realm_id, &prefix, after.as_deref(), want)?;
            let short = batch.len() < want;
            for key in batch {
                if walked >= walk_max || walk.sessions.len() >= limit {
                    walk.more = true;
                    break 'walk;
                }
                walked += 1;
                if let Some(id) = keys::session_id_of_created_key(&key, dir) {
                    if walk.first_walked.is_none() {
                        walk.first_walked = Some(id.clone());
                    }
                    if let Some(session) = self.load_session_raw(realm_id, &id)? {
                        let active = session.expires_at().as_micros() > now;
                        let keep = !session.is_revoked()
                            && match status {
                                SessionStatusFilter::Active => active,
                                SessionStatusFilter::Expired => !active,
                                SessionStatusFilter::All => true,
                            };
                        if keep {
                            walk.sessions.push(session);
                        }
                    }
                    walk.last_walked = Some(id);
                }
                after = Some(key);
            }
            if short {
                break;
            }
        }
        Ok(walk)
    }

    fn prefix_keys_after(
        &self,
        realm_id: &RealmId,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        let end = keys::prefix_end(prefix);
        let start = after.map_or_else(
            || prefix.to_vec(),
            |key| {
                let mut next = key.to_vec();
                next.push(0);
                next
            },
        );
        let mut found = Vec::with_capacity(limit.min(crate::core::MAX_PAGE_LIMIT as usize + 1));
        self.storage
            .visit_keys(realm_id, &start, &end, &mut |key| {
                found.push(key.to_vec());
                if found.len() >= limit {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .map_err(Self::storage_err)?;
        Ok(found)
    }

    fn live_session_record(
        &self,
        realm_id: &RealmId,
        live_key: &[u8],
    ) -> Result<Option<Session>, IdentityError> {
        let Some(record_key) = keys::session_record_key_of_live(live_key) else {
            return Ok(None);
        };
        let Some(bytes) = self
            .storage
            .get(realm_id, &record_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let session = Self::deserialize_session(&bytes)?;
        Ok((!session.is_revoked()).then_some(session))
    }

    fn realm_issuer_url(&self, realm_id: &RealmId) -> String {
        let base = &self.config.oidc.issuer;
        match self.get_realm(realm_id) {
            Ok(Some(realm)) => format!("{base}/realms/{}", realm.name()),
            _ => base.clone(),
        }
    }

    fn require_active_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        match realm.status() {
            RealmStatus::Active => {}
            RealmStatus::DeletingInProgress => return Err(IdentityError::RealmSuspended),
            _ => return Err(IdentityError::RealmSuspended),
        }
        Ok(())
    }

    fn check_resource_quota(
        &self,
        realm_id: &RealmId,
        resource: &'static str,
        prefix: &[u8],
        limit: u64,
    ) -> Result<(), IdentityError> {
        if limit == 0 {
            return Err(IdentityError::QuotaExceeded {
                resource,
                limit,
                current: 0,
            });
        }
        let current = self
            .storage
            .count_prefix(realm_id, prefix, limit)
            .unwrap_or(limit);
        if current >= limit {
            return Err(IdentityError::QuotaExceeded {
                resource,
                limit,
                current,
            });
        }
        Ok(())
    }

    fn build_discovery_document(&self, issuer: &str) -> OidcDiscoveryDocument {
        let client_assertion_algs = || {
            client_jwks::CLIENT_ASSERTION_ALGS
                .iter()
                .map(|alg| (*alg).to_string())
                .collect::<Vec<_>>()
        };
        OidcDiscoveryDocument {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            response_types_supported: vec!["code".to_string()],
            response_modes_supported: vec!["query".to_string(), "fragment".to_string()],
            subject_types_supported: vec!["public".to_string()],
            id_token_signing_alg_values_supported:
                crate::identity::oidc::IdTokenSigningAlg::SUPPORTED
                    .iter()
                    .map(|alg| alg.as_str().to_string())
                    .collect(),
            scopes_supported: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            claims_supported: vec![
                "sub".to_string(),
                "iss".to_string(),
                "aud".to_string(),
                "exp".to_string(),
                "iat".to_string(),
                "nonce".to_string(),
                "email".to_string(),
                "email_verified".to_string(),
                "name".to_string(),
            ],
            token_endpoint_auth_methods_supported: vec![
                "none".to_string(),
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
                "client_credentials".to_string(),
                "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ],
            registration_endpoint: Some(format!("{issuer}/register")),
            device_authorization_endpoint: Some(format!("{issuer}/device_authorization")),
            revocation_endpoint: Some(format!("{issuer}/revoke")),
            introspection_endpoint: Some(format!("{issuer}/introspect")),
            revocation_endpoint_auth_methods_supported: vec![
                "none".to_string(),
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            introspection_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
            ],
            token_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            revocation_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            introspection_endpoint_auth_signing_alg_values_supported: client_assertion_algs(),
            resource_indicators_supported: true,
            authorization_response_iss_parameter_supported: true,
            end_session_endpoint: Some(format!("{issuer}/end_session")),
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
            pushed_authorization_request_endpoint: Some(format!("{issuer}/as/par")),
            dpop_signing_alg_values_supported: vec!["ES256".to_string(), "EdDSA".to_string()],
            request_object_signing_alg_values_supported: vec![
                "RS256".to_string(),
                "PS256".to_string(),
                "ES256".to_string(),
                "EdDSA".to_string(),
            ],
            request_parameter_supported: true,
            request_uri_parameter_supported: false,
        }
    }

    fn verify_client_credentials_token(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        if self.is_token_jti_revoked(realm_id, claims) || self.is_client_cut_off(realm_id, claims) {
            return Err(IdentityError::InvalidToken);
        }
        Ok(())
    }

    fn is_client_cut_off(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        use std::fmt::Write as _;
        let Some(client_uuid) = claims.sub.strip_prefix("client_") else {
            return false;
        };
        let mut key = StackKeyBuf::new();
        if write!(
            key,
            "{}:{CLIENT_TOKEN_CUTOFF_PREFIX}{client_uuid}",
            realm_id.as_uuid()
        )
        .is_ok()
        {
            if let Some(k) = key.as_str() {
                return self
                    .revoked_jti_cache
                    .get(k)
                    .is_some_and(|cutoff| claims.exp <= cutoff);
            }
        }
        let heap_key = format!(
            "{}:{CLIENT_TOKEN_CUTOFF_PREFIX}{client_uuid}",
            realm_id.as_uuid()
        );
        self.revoked_jti_cache
            .get(heap_key.as_str())
            .is_some_and(|cutoff| claims.exp <= cutoff)
    }

    fn is_audience_cut_off(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        match &claims.aud {
            crate::identity::tokens::Audience::Single(aud) => {
                self.is_audience_value_cut_off(realm_id, aud, claims.exp)
            }
            crate::identity::tokens::Audience::Multi(list) => list
                .iter()
                .any(|aud| self.is_audience_value_cut_off(realm_id, aud, claims.exp)),
        }
    }

    fn is_audience_value_cut_off(&self, realm_id: &RealmId, aud: &str, exp: i64) -> bool {
        use std::fmt::Write as _;
        if aud == self.config.token.audience {
            return false;
        }
        let mut hex = [0u8; AUDIENCE_CUTOFF_HASH_HEX_LEN];
        audience_cutoff_hash_hex(aud, &mut hex);
        let Ok(hex) = std::str::from_utf8(&hex) else {
            return true;
        };
        let mut key = StackKeyBuf::new();
        match write!(
            key,
            "{}:{AUDIENCE_TOKEN_CUTOFF_PREFIX}{hex}",
            realm_id.as_uuid()
        ) {
            Ok(()) => key.as_str().map_or(true, |k| {
                self.revoked_jti_cache
                    .get(k)
                    .is_some_and(|cutoff| exp <= cutoff)
            }),
            Err(_) => true,
        }
    }

    fn is_token_jti_revoked(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        let Some(ref jti) = claims.jti else {
            return false;
        };
        use std::fmt::Write as _;
        let mut key = StackKeyBuf::new();
        if write!(key, "{}:{}", realm_id.as_uuid(), jti).is_ok() {
            if let Some(k) = key.as_str() {
                return self.revoked_jti_cache.contains_key(k);
            }
        }
        let heap_key = format!("{}:{}", realm_id.as_uuid(), jti);
        self.revoked_jti_cache.contains_key(heap_key.as_str())
    }

    fn emit_login_failed_audit(&self, realm_id: &RealmId, user_id: &UserId, attempt_count: u32) {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let user_id_str = user_id.as_uuid().to_string();

        let failed_ctx = AuditContext {
            actor: Actor::Anonymous,
            metadata: Some(AuditMetadata::of(&audit_metadata::LoginAttempts {
                attempt_count,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&failed_ctx),
            AuditAction::LoginFailed,
            "credential",
            &user_id_str,
        )
        .unwrap_or_else(AuditGap::already_failing);

        if attempt_count >= max_attempts {
            let locked_ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(AuditMetadata::of(&audit_metadata::LoginLockout {
                    attempt_count,
                    lockout_duration_micros: lockout_micros,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&locked_ctx),
                AuditAction::LoginLocked,
                "credential",
                &user_id_str,
            )
            .unwrap_or_else(AuditGap::already_failing);
        }
    }

    fn emit_mfa_failed_audit(&self, realm_id: &RealmId, user_id: &UserId, factor: &str) {
        let ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::MfaFailure {
                stage: "mfa",
                factor,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::LoginFailed,
            "credential",
            &user_id.as_uuid().to_string(),
        )
        .unwrap_or_else(AuditGap::already_failing);
    }

    fn jwt_bearer_jti_lock(&self, realm_id: &RealmId) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.jti_locks, &realm_id.as_uuid().to_string())
    }

    fn token_redemption_lock(&self, token_hash: &str) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.token_redemption_locks, token_hash)
    }

    fn code_exchange_lock(&self, code_hash: &str) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.code_exchange_locks, code_hash)
    }

    fn session_row_lock(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), session_id.as_uuid());
        advisory_lock::AdvisoryLock::acquire(&self.session_row_locks, &key)
    }

    fn grant_family_lock(&self, realm_id: &RealmId, fid: &str) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), fid);
        advisory_lock::AdvisoryLock::acquire(&self.grant_family_locks, &key)
    }

    fn mfa_state_lock_key(realm_id: &RealmId, user_id: &UserId) -> String {
        format!("mfa-state:{}:{}", realm_id.as_uuid(), user_id.as_uuid())
    }

    fn pending_otp_lock_key(realm_id: &RealmId, channel: &str, nonce: &str) -> String {
        format!("otp:{}:{channel}:{nonce}", realm_id.as_uuid())
    }

    fn otp_redemption_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .otp_redemption_locks
            .lock()
            .expect("otp_redemption_locks poisoned");
        if map.len() > Self::OTP_LOCK_MAP_PRUNE_THRESHOLD {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    fn approval_request_lock(&self, request_id: &str) -> advisory_lock::AdvisoryLock<'_> {
        advisory_lock::AdvisoryLock::acquire(&self.approval_locks, request_id)
    }

    fn txn_advisory_lock(
        &self,
        realm_id: &RealmId,
        txn_id: &str,
    ) -> advisory_lock::AdvisoryLock<'_> {
        let key = format!("{}:{}", realm_id.as_uuid(), txn_id);
        advisory_lock::AdvisoryLock::acquire(&self.txn_locks, &key)
    }

    fn check_and_consume_jwt_bearer_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        assertion_exp: i64,
    ) -> Result<(), IdentityError> {
        let jti_key = keys::encode_jwt_bearer_jti(jti);
        let lock = self.jwt_bearer_jti_lock(realm_id);
        let _guard = lock.lock().expect("jwt bearer jti lock poisoned");

        if self
            .storage
            .put_if_absent(realm_id, &jti_key, &assertion_exp.to_be_bytes())
            .map_err(Self::storage_err)?
        {
            return Ok(());
        }
        if let Some(stored) = self
            .storage
            .get(realm_id, &jti_key)
            .map_err(Self::storage_err)?
        {
            let bytes: [u8; 8] =
                stored
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::Internal {
                        reason: format!("JTI entry has unexpected length {}", stored.len()),
                    })?;
            let stored_exp = i64::from_be_bytes(bytes);
            let now_secs = self.clock.now().as_micros() / 1_000_000;
            if now_secs <= stored_exp.saturating_add(CLOCK_SKEW_SECS) {
                return Err(IdentityError::JwtBearerAssertionInvalid {
                    reason: "assertion jti has already been used (replay)".to_string(),
                });
            }
        }
        self.storage
            .put(realm_id, &jti_key, &assertion_exp.to_be_bytes())
            .map_err(Self::storage_err)?;
        Ok(())
    }
}

impl EmbeddedIdentityEngine {
    fn estimate_cascade_count(&self, realm_id: &RealmId) -> usize {
        self.storage
            .scan(realm_id, &[], &[0xFF; 256])
            .map(|entries| entries.len())
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_lines)]
    fn sweep_realm_key_space(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        chunk_size: usize,
    ) -> Result<usize, crate::storage::StorageError> {
        let entries = storage.scan(realm_id, &[], &[0xFF; 256])?;
        let mut deleted = 0usize;
        for chunk in entries.chunks(chunk_size.max(1)) {
            for entry in chunk {
                storage.delete(realm_id, &entry.key)?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    fn run_realm_cascade(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
        existing_realm: Option<&Realm>,
        chunk_size: usize,
        now_micros: i64,
        slug_cooldown_secs: u64,
    ) -> Result<bool, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let mut cascade_work_done = false;

        if let Some(realm) = existing_realm {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &keys::encode_realm_id(realm_id))
                .map_err(Self::storage_err)?;
            let _ = storage.delete(&sys_realm, &keys::encode_realm_name(realm.name()));
        }

        if Self::sweep_realm_key_space(storage.as_ref(), realm_id, chunk_size)
            .map_err(Self::storage_err)?
            > 0
        {
            cascade_work_done = true;
        }

        let anchor_key = crate::audit::keys::chain_anchor_key(realm_id);
        if storage
            .get(&sys_realm, &anchor_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &anchor_key)
                .map_err(Self::storage_err)?;
        }

        let saml_key_storage_key = keys::encode_realm_saml_key(realm_id);
        if storage
            .get(&sys_realm, &saml_key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &saml_key_storage_key)
                .map_err(Self::storage_err)?;
        }

        let key_storage_key = keys::encode_realm_signing_key(realm_id);
        if storage
            .get(&sys_realm, &key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &key_storage_key)
                .map_err(Self::storage_err)?;
        }

        let epoch_storage_key = keys::encode_realm_key_epoch(realm_id);
        if storage
            .get(&sys_realm, &epoch_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &epoch_storage_key)
                .map_err(Self::storage_err)?;
        }

        if Self::purge_realm_retiring_keys(storage, realm_id, None) > 0 {
            cascade_work_done = true;
        }

        let rsa_key_storage_key = keys::encode_realm_id_token_rsa_key(realm_id);
        if storage
            .get(&sys_realm, &rsa_key_storage_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            cascade_work_done = true;
            storage
                .delete(&sys_realm, &rsa_key_storage_key)
                .map_err(Self::storage_err)?;
        }
        if Self::purge_realm_id_token_rsa_retiring_keys(storage, realm_id, None) > 0 {
            cascade_work_done = true;
        }

        if let Some(realm) = existing_realm {
            let cooldown_micros = slug_cooldown_secs as i64 * 1_000_000;
            let reservation = StoredSlugReservation {
                slug: realm.name().to_string(),
                expires_at_micros: now_micros + cooldown_micros,
            };
            if let Ok(bytes) = serde_json::to_vec(&reservation) {
                let res_key = keys::encode_realm_slug_reservation(realm.name());
                let _ = storage.put(&sys_realm, &res_key, &bytes);
            }
        }

        Ok(cascade_work_done)
    }

    fn realm_requires_user_verification(&self, realm_id: &RealmId) -> bool {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|realm| realm.config().webauthn_user_verification.clone())
            .is_some_and(|policy| policy.eq_ignore_ascii_case("required"))
    }
}

impl EmbeddedIdentityEngine {
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn complete_webauthn_registration_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
        require_uv: bool,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "webauthn")?;
        let client_data: ClientDataChallenge =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnRegistrationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data.challenge.as_deref().ok_or_else(|| {
            IdentityError::WebAuthnRegistrationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
            }
        })?;

        let pending = self
            .webauthn_challenges
            .redeem(challenge_b64, realm_id, CeremonyType::Registration)
            .map_err(|e| IdentityError::WebAuthnRegistrationFailed {
                reason: e.reason().to_string(),
            })?;

        if pending.user_id.as_ref() != Some(user_id) {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "challenge was issued to another user".to_string(),
            });
        }

        let now = self.clock.now().as_micros();
        if now - pending.created_at > 5 * 60 * 1_000_000 {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "challenge expired".to_string(),
            });
        }

        let attestation_policy = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|r| r.config().webauthn_attestation.clone());

        if require_uv && !webauthn::registration_user_verified(attestation_object)? {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "realm policy requires user verification; the authenticator proved user \
                         presence only"
                    .to_string(),
            });
        }

        let (mut info, mut stored) = webauthn::complete_registration(
            &pending,
            client_data_json,
            attestation_object,
            origin,
            now,
            attestation_policy.as_ref(),
            client_extensions,
        )?;

        info = WebAuthnCredentialInfo {
            credential_id: info.credential_id().to_vec(),
            algorithm: info.algorithm(),
            discoverable,
            name: None,
        };
        stored.discoverable = discoverable;

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(info.credential_id());
        let key = keys::encode_webauthn_credential(user_id, &cred_id_b64);
        let bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        if discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            let user_uuid_bytes = user_id.as_uuid().to_string().into_bytes();
            self.storage
                .put(realm_id, &disc_key, &user_uuid_bytes)
                .map_err(Self::storage_err)?;
        }

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(info)
    }

    #[allow(clippy::too_many_lines)]
    fn update_user_impl(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;

        let mut user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let before = user.clone();

        let old_email = user.email().to_string();
        let mut email_changed = false;

        if let Some(ref new_email) = request.email {
            let normalized = validation::validate_email(new_email)?;

            if normalized != old_email {
                let new_email_key = keys::encode_user_email(&normalized);
                let existing = self
                    .storage
                    .get(realm_id, &new_email_key)
                    .map_err(Self::storage_err)?;
                if existing.is_some() {
                    return Err(IdentityError::DuplicateEmail);
                }

                let old_email_key = keys::encode_user_email(&old_email);
                self.storage
                    .delete(realm_id, &old_email_key)
                    .map_err(Self::storage_err)?;

                let user_id_bytes = keys::encode_user_id_value(user_id);
                self.storage
                    .put(realm_id, &new_email_key, &user_id_bytes)
                    .map_err(Self::storage_err)?;

                user.set_email(normalized);
                user.set_email_verified(false);
                email_changed = true;
            }
        }

        if let Some(ref new_name) = request.display_name {
            let normalized = validation::validate_display_name(new_name)?;
            user.set_display_name(normalized);
        }

        if let Some(ref new_first) = request.first_name {
            let normalized = validation::validate_name_part(new_first, "First name")?;
            user.set_first_name(normalized);
        }

        if let Some(ref new_last) = request.last_name {
            let normalized = validation::validate_name_part(new_last, "Last name")?;
            user.set_last_name(normalized);
        }

        let status_disabled = if let Some(new_status) = request.status {
            user.set_status(new_status);
            new_status == crate::identity::types::UserStatus::Disabled
        } else {
            false
        };

        if let Some(attributes) = &request.attributes {
            let user_attr_defs = self
                .get_realm(realm_id)?
                .and_then(|r| r.config().attribute_definitions.clone())
                .map(|d| d.users);
            validation::validate_attributes(attributes, user_attr_defs.as_deref())?;
            user.set_attributes(attributes.clone());
        }

        if let Some(actions) = request.required_actions.clone() {
            user.set_required_actions(actions);
        }

        if let Some(enabled) = request.email_otp_enabled {
            user.set_email_otp_enabled(enabled);
        }

        user.set_updated_at(self.clock.now());

        let user_bytes = Self::serialize_user(&user)?;
        let id_key = keys::encode_user_id(user_id);
        self.write_user_record(realm_id, Some(&before), &user, (id_key, user_bytes))?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::UserUpdated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        if email_changed {
            if let Err(e) = self.revoke_all_user_sessions(realm_id, user_id, None) {
                tracing::warn!(
                    user_id = %user_id.as_uuid(),
                    error = %e,
                    "revoke_all_user_sessions failed on email change"
                );
            }
        }

        if status_disabled {
            let _revoked = self
                .revoke_all_user_sessions(realm_id, user_id, None)
                .map_err(|e| {
                    tracing::error!(
                        user_id = %user_id.as_uuid(),
                        error = %e,
                        "revoke_all_user_sessions failed on user disable; \
                         reporting the disable as failed"
                    );
                    e
                })?;
        }

        Ok(user)
    }

    #[allow(clippy::too_many_lines)]
    fn delete_user_impl(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<(), IdentityError> {
        let Some(user) = self.get_user(realm_id, user_id)? else {
            let mut found_any = self.cascade_user_rows(realm_id, user_id)?;
            found_any |= self.delete_ra_generation(realm_id, user_id)?;
            if found_any {
                self.sweep_orphaned_email_index(realm_id, user_id)?;
            }
            return Err(IdentityError::UserNotFound);
        };

        self.cascade_user_rows(realm_id, user_id)?;

        let now_micros = self.clock.now().as_micros();
        let reservation = StoredEmailReservation {
            reserved_at_micros: now_micros,
        };
        let reserved_bytes =
            serde_json::to_vec(&reservation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let (index_puts, index_deletes) =
            crate::identity::user_index::index_writes(Some(&user), None);
        self.storage
            .write_batch(
                realm_id,
                &std::iter::once((keys::encode_email_reserved(user.email()), reserved_bytes))
                    .chain(index_puts)
                    .collect::<Vec<_>>(),
                &[
                    keys::encode_user_id(user_id),
                    keys::encode_user_email(user.email()),
                    keys::encode_ra_generation(user_id),
                ]
                .into_iter()
                .chain(index_deletes)
                .collect::<Vec<_>>(),
            )
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::UserDeleted,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn cascade_user_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let mut found_any = self.cascade_user_credentials(realm_id, user_id)?;
        found_any |= self.cascade_user_sessions_and_memberships(realm_id, user_id)?;
        found_any |= self.cascade_user_links(realm_id, user_id)?;
        Ok(found_any)
    }

    fn cascade_user_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let mut found_any = false;

        let cred_key = keys::encode_credential_key(user_id);
        if self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            found_any = true;
        }
        self.storage
            .delete(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        for key in [
            keys::encode_credential_history_key(user_id),
            keys::encode_password_reset_watermark(user_id),
        ] {
            if self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                found_any = true;
            }
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
        }

        let mfa_key = keys::encode_mfa_totp_key(user_id);
        self.storage
            .delete(realm_id, &mfa_key)
            .map_err(Self::storage_err)?;

        let webauthn_prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let webauthn_end = keys::prefix_end(&webauthn_prefix);
        let webauthn_entries = self
            .storage
            .scan(realm_id, &webauthn_prefix, &webauthn_end)
            .map_err(Self::storage_err)?;

        found_any |= !webauthn_entries.is_empty();
        for entry in &webauthn_entries {
            if let Ok(stored) = serde_json::from_slice::<StoredWebAuthnCredential>(&entry.value) {
                if stored.discoverable {
                    let disc_key = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
                    self.storage
                        .delete(realm_id, &disc_key)
                        .map_err(Self::storage_err)?;
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        Ok(found_any)
    }

    fn cascade_user_sessions_and_memberships(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let mut found_any = false;

        let session_prefix = keys::encode_user_sessions_prefix(user_id);
        let session_end = keys::prefix_end(&session_prefix);
        let session_entries = self
            .storage
            .scan(realm_id, &session_prefix, &session_end)
            .map_err(Self::storage_err)?;

        found_any |= !session_entries.is_empty();
        for entry in &session_entries {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(session_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(session_uuid_str) {
                    let session_id = SessionId::new(uuid);
                    let mut doomed = vec![
                        keys::encode_session_id(&session_id),
                        keys::encode_live_session(&session_id),
                    ];
                    if let Some(session) = self.load_session_raw(realm_id, &session_id)? {
                        doomed.extend(keys::session_created_keys(
                            &session_id,
                            session.created_at(),
                        ));
                    }
                    self.storage
                        .write_batch(realm_id, &[], &doomed)
                        .map_err(Self::storage_err)?;
                    self.session_cache_invalidate(realm_id, &session_id);
                }
            }

            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        if !session_entries.is_empty() {
            self.bump_control_epoch();
        }

        let org_membership_prefix = keys::membership_by_user_prefix(user_id);
        let org_membership_end = keys::prefix_end(&org_membership_prefix);
        let org_memberships = self
            .storage
            .scan(realm_id, &org_membership_prefix, &org_membership_end)
            .map_err(Self::storage_err)?;

        found_any |= !org_memberships.is_empty();
        for entry in &org_memberships {
            if let Ok(membership) = serde_json::from_slice::<OrganizationMembership>(&entry.value) {
                let fwd_key = keys::encode_membership_by_org(membership.org_id(), user_id);
                self.storage
                    .delete(realm_id, &fwd_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let consent_prefix = keys::encode_consent_prefix_for_user(user_id);
        let consent_end = keys::prefix_end(&consent_prefix);
        let consent_entries = self
            .storage
            .scan(realm_id, &consent_prefix, &consent_end)
            .map_err(Self::storage_err)?;
        found_any |= !consent_entries.is_empty();
        for entry in &consent_entries {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        Ok(found_any)
    }

    fn cascade_user_links(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let mut found_any = false;

        let fed_fwd_prefix = keys::encode_federation_ext_fwd_prefix_for_user(user_id);
        let fed_fwd_end = keys::prefix_end(&fed_fwd_prefix);
        let fed_fwd_entries = self
            .storage
            .scan(realm_id, &fed_fwd_prefix, &fed_fwd_end)
            .map_err(Self::storage_err)?;
        found_any |= !fed_fwd_entries.is_empty();
        for entry in &fed_fwd_entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            if let Some(idp_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(idp_uuid) = uuid::Uuid::parse_str(idp_uuid_str) {
                    let idp_id = crate::core::IdpId::new(idp_uuid);
                    let external_sub = std::str::from_utf8(&entry.value).unwrap_or("");
                    if !external_sub.is_empty() {
                        let reverse_key = keys::encode_federation_ext_key(&idp_id, external_sub);
                        self.storage
                            .delete(realm_id, &reverse_key)
                            .map_err(Self::storage_err)?;
                    }
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let scim_fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        if let Some(ext_bytes) = self
            .storage
            .get(realm_id, &scim_fwd_key)
            .map_err(Self::storage_err)?
        {
            found_any = true;
            if let Ok(ext_str) = std::str::from_utf8(&ext_bytes) {
                let reverse_key = keys::encode_scim_ext_user_key(ext_str);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &scim_fwd_key)
                .map_err(Self::storage_err)?;
        }

        self.rbac
            .purge_user_from_realm(realm_id, user_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_user: {e}"),
            })?;

        {
            let owner = AgentOwner::User(user_id.clone());
            let prefix = keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str());
            let end = keys::prefix_end(&prefix);
            if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
                found_any |= !entries.is_empty();
                for entry in &entries {
                    if let Ok(key_str) = std::str::from_utf8(&entry.key) {
                        if let Some(uuid_str) = key_str.rsplit(':').next() {
                            if let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) {
                                let aid = AgentId::new(uuid);
                                let _ = <Self as IdentityEngine>::delete_agent(
                                    self, realm_id, &aid, None,
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(found_any)
    }

    fn sweep_orphaned_email_index(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let prefix = keys::user_email_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let raw = keys::encode_user_id_value(user_id);
        let legacy = user_id.as_uuid().to_string();
        for entry in &entries {
            let matches =
                entry.value == raw || std::str::from_utf8(&entry.value).is_ok_and(|v| v == legacy);
            if matches {
                self.storage
                    .delete(realm_id, &entry.key)
                    .map_err(Self::storage_err)?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn build_imported_client(
        &self,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        let client_name = validation::validate_client_name(&request.client_name)?;

        let has_client_credentials = request
            .grant_types
            .contains(&"client_credentials".to_string());
        let has_device_code = request
            .grant_types
            .contains(&"urn:ietf:params:oauth:grant-type:device_code".to_string());
        let has_jwt_bearer = request
            .grant_types
            .contains(&"urn:ietf:params:oauth:grant-type:jwt-bearer".to_string());
        if request.redirect_uris.is_empty()
            && !has_client_credentials
            && !has_device_code
            && !has_jwt_bearer
        {
            return Err(IdentityError::InvalidInput {
                reason: "at least one redirect URI is required".to_string(),
            });
        }
        for uri in &request.redirect_uris {
            if uri.trim().is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "redirect URIs must not be empty".to_string(),
                });
            }
            validation::validate_redirect_uri(uri)?;
        }

        let client_id = request.id.clone().unwrap_or_else(ClientId::generate);

        let created_at = request.created_at.unwrap_or_else(|| self.clock.now());
        let grant_types = if request.grant_types.is_empty() {
            crate::identity::oidc::default_grant_types()
        } else {
            request.grant_types.clone()
        };

        let secret_hash = match (&request.client_secret, &request.client_secret_hash) {
            (Some(_), Some(_)) => {
                return Err(IdentityError::InvalidInput {
                    reason: "client_secret and client_secret_hash are mutually exclusive"
                        .to_string(),
                });
            }
            (Some(secret), None) => Some(credentials::hash_raw_secret(
                secret.as_bytes(),
                &self.config.credential,
            )?),
            (None, Some(hash)) => {
                credentials::validate_stored_client_secret_hash(hash)?;
                Some(hash.clone())
            }
            (None, None) => None,
        };
        let mut client = if let Some(secret_hash) = secret_hash {
            OAuthClient::new_confidential(
                client_id,
                client_name,
                request.redirect_uris.clone(),
                created_at,
                secret_hash,
                grant_types,
            )
        } else {
            let mut c = OAuthClient::new(
                client_id,
                client_name,
                request.redirect_uris.clone(),
                created_at,
            );
            c.set_grant_types(grant_types);
            c
        };
        client.set_slug(
            request
                .slug
                .clone()
                .unwrap_or_else(|| client.client_name().to_lowercase().replace(' ', "-")),
        );
        client.set_trust_level(request.trust_level);
        client.set_require_consent(
            request
                .require_consent
                .unwrap_or(request.trust_level == crate::identity::ClientTrustLevel::ThirdParty),
        );
        client.set_declared_scopes(request.declared_scopes.clone());
        client.set_consent_spans_orgs(request.consent_spans_orgs);
        client.set_client_logo_url(request.client_logo_url.clone());
        client.set_status(request.status);
        if let Some(uri) = &request.backchannel_logout_uri {
            validation::validate_logout_uri("backchannel_logout_uri", uri, false)?;
        }
        client.set_backchannel_logout_uri(request.backchannel_logout_uri.clone());
        if let Some(uri) = &request.frontchannel_logout_uri {
            validation::validate_logout_uri("frontchannel_logout_uri", uri, true)?;
        }
        client.set_frontchannel_logout_uri(request.frontchannel_logout_uri.clone());
        client.set_post_logout_redirect_uris(request.post_logout_redirect_uris.clone());
        client.set_cors_origins(request.cors_origins.clone());
        client.set_access_token_authorization(request.access_token_authorization);
        client.set_mfa_required(request.mfa_required.into());
        if let Some(key) = request.assertion_public_key.as_deref() {
            Self::check_assertion_public_key(key)?;
        }
        client.set_assertion_public_key(request.assertion_public_key.clone());
        if let Some(jwks) = request.jwks.as_deref() {
            Self::check_client_jwks(jwks)?;
        }
        client.set_jwks(request.jwks.clone());
        if request
            .jwks_uri
            .as_deref()
            .is_some_and(|u| u.trim().is_empty())
        {
            return Err(IdentityError::InvalidInput {
                reason: "jwks_uri must not be empty".to_string(),
            });
        }
        client.set_jwks_uri(request.jwks_uri.clone());
        client.set_dpop_bound_access_tokens(request.dpop_bound_access_tokens);
        client.set_id_token_signed_response_alg(Self::parse_client_id_token_alg(
            request.id_token_signed_response_alg.as_deref(),
        )?);
        client.set_require_pkce(request.require_pkce.unwrap_or(true));
        Self::check_require_pkce(&client)?;
        Ok(client)
    }
}

fn realm_status_label(status: RealmStatus) -> &'static str {
    match status {
        RealmStatus::Active => "active",
        RealmStatus::Suspended => "suspended",
        RealmStatus::Archived => "archived",
        RealmStatus::DeletingInProgress => "deleting_in_progress",
    }
}

impl EmbeddedIdentityEngine {
    fn create_organization_impl(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
        scim_provisioned: bool,
    ) -> Result<Organization, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_organization",
            });
        }
        self.require_active_realm(realm_id)?;
        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_orgs {
                    let prefix = keys::org_id_scan_prefix();
                    self.check_resource_quota(realm_id, "orgs", &prefix, max)?;
                }
            }
        }
        let slug = validation::validate_slug(&request.slug)?;
        let name = validation::validate_display_name(&request.name)?;

        let slug_lower = slug.to_ascii_lowercase();
        if self.config.reserved_slugs.iter().any(|r| r == &slug_lower) {
            return Err(IdentityError::ReservedSlug { slug: slug.clone() });
        }

        let _slug_guard = self.org_write_lock.lock().expect("org write lock");
        let slug_key = keys::encode_org_slug(&slug);
        if self
            .storage
            .get(realm_id, &slug_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateOrgSlug);
        }

        let reservation_key = keys::encode_org_slug_reservation(realm_id, &slug);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reservation_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(reservation) = serde_json::from_slice::<StoredSlugReservation>(&bytes) {
                let now_micros = self.clock.now().as_micros();
                if now_micros < reservation.expires_at_micros {
                    return Err(IdentityError::SlugInCooldown { slug: slug.clone() });
                }
                let _ = self.storage.delete(realm_id, &reservation_key);
            }
        }

        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let org_attr_defs = realm
            .config()
            .attribute_definitions
            .as_ref()
            .map(|d| d.organizations.as_slice());
        validation::validate_attributes(&request.attributes, org_attr_defs)?;

        let now = self.clock.now();
        let org_id = OrganizationId::generate();
        let description = request.description.clone().unwrap_or_default();
        let config = request.config.clone().unwrap_or_default();

        let mut org = Organization::new(
            org_id.clone(),
            name,
            slug.clone(),
            description,
            OrganizationStatus::Active,
            config,
            now,
            now,
        );
        org.set_attributes(request.attributes.clone());
        if scim_provisioned {
            org.mark_scim_provisioned();
        }

        let id_key = keys::encode_org_id(&org_id);
        let org_bytes = serde_json::to_vec(&org).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put_batch(
                realm_id,
                &[
                    (id_key, org_bytes),
                    (slug_key, org_id.as_uuid().as_bytes().to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgCreated,
            "org",
            &org_id.as_uuid().to_string(),
        )?;

        Ok(org)
    }

    #[allow(clippy::too_many_lines)]
    fn update_realm_impl(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
        operation: &'static str,
        audit_ctx: Option<&AuditContext>,
        precondition: impl FnOnce(&Realm) -> Result<(), IdentityError>,
    ) -> Result<(RealmStatus, Realm), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        if matches!(request.name.as_deref(), Some(n) if n == keys::SYSTEM_REALM_NAME) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        if let Some(ref new_name) = request.name {
            super::validation::validate_realm_name(new_name)?;
        }
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let mut realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        if realm.status() == RealmStatus::DeletingInProgress {
            return Err(IdentityError::RealmSuspended);
        }
        precondition(&realm)?;
        let previous_status = realm.status();
        let previous_mfa = crate::identity::realm_requires_mfa(realm.config());

        let now = self.clock.now();
        let old_name = realm.name().to_string();

        if let Some(ref config) = request.config {
            if let Some(ref wh) = config.pre_token_webhook {
                wh.validate()
                    .map_err(|reason| IdentityError::InvalidInput { reason })?;
            }
            if let Some(ref wh) = config.approval_webhook {
                wh.validate()
                    .map_err(|reason| IdentityError::InvalidInput { reason })?;
            }
            self.check_realm_argon2_floor(config)?;
        }

        if let Some(ref name) = request.name {
            realm.set_name(name.clone());
        }
        if let Some(status) = request.status {
            realm.set_status(status);
        }
        if let Some(ref config) = request.config {
            realm.set_config(config.clone());
        }
        realm.set_updated_at(now);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);
        let realm_bytes = Self::serialize_realm(&realm)?;

        if realm.name() == old_name {
            self.storage
                .put(&sys_realm, &realm_key, &realm_bytes)
                .map_err(Self::storage_err)?;
        } else {
            let old_name_key = keys::encode_realm_name(&old_name);
            let new_name_key = keys::encode_realm_name(realm.name());
            let name_value = realm_id.as_uuid().as_bytes().to_vec();
            self.storage
                .put_batch(
                    &sys_realm,
                    &[(realm_key, realm_bytes), (new_name_key, name_value)],
                )
                .map_err(Self::storage_err)?;
            let _ = self.storage.delete(&sys_realm, &old_name_key);
        }

        if request.status.is_some() {
            let id = realm_id.clone();
            let status = realm.status();
            self.publish_control(Some(control::ControlOp::SetRealmStatus(id, status)));
        }

        let attributed = audit_ctx.map(|ctx| {
            let mut metadata = ctx
                .metadata
                .clone()
                .unwrap_or_else(|| AuditMetadata::of(&audit_metadata::NoFields {}));
            if let Some(status) = request.status {
                metadata = metadata.with(&audit_metadata::RealmStatusChange {
                    previous_status: realm_status_label(previous_status),
                    status: realm_status_label(status),
                });
            }
            AuditContext {
                actor: ctx.actor.clone(),
                metadata: Some(metadata),
            }
        });
        self.record_audit(
            realm_id,
            attributed.as_ref(),
            AuditAction::RealmUpdated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;
        self.audit_realm_mfa_change(realm_id, audit_ctx, previous_mfa, &realm)?;

        if matches!(
            request.status,
            Some(RealmStatus::Suspended | RealmStatus::Archived | RealmStatus::DeletingInProgress)
        ) {
            self.bulk_revoke_sessions(realm_id);
        }

        Ok((previous_status, realm))
    }
}

impl EmbeddedIdentityEngine {
    fn resolve_agent_max_depth(
        &self,
        realm_id: &RealmId,
        actor_sub: &str,
    ) -> Result<Option<u8>, IdentityError> {
        let raw = actor_sub
            .strip_prefix("agent:agt_")
            .or_else(|| actor_sub.strip_prefix("agt_"))
            .unwrap_or(actor_sub);
        let Ok(uuid) = uuid::Uuid::parse_str(raw) else {
            return Ok(None);
        };
        let agent_id = crate::core::AgentId::new(uuid);
        let Some(agent) = self.get_agent(realm_id, &agent_id)? else {
            return Ok(None);
        };
        if !matches!(agent.status(), AgentStatus::Active) {
            return Ok(None);
        }
        Ok(Some(agent.max_delegation_depth()))
    }

    fn agent_sub_is_not_active(
        &self,
        realm_id: &RealmId,
        sub: &str,
    ) -> Result<bool, IdentityError> {
        let explicit_agent = sub.starts_with("agent:agt_") || sub.starts_with("agt_");
        let raw = sub
            .strip_prefix("agent:agt_")
            .or_else(|| sub.strip_prefix("agt_"))
            .unwrap_or(sub);
        let Ok(uuid) = uuid::Uuid::parse_str(raw) else {
            return Ok(false);
        };
        let agent_id = crate::core::AgentId::new(uuid);
        match self.get_agent(realm_id, &agent_id)? {
            Some(agent) => Ok(!matches!(agent.status(), AgentStatus::Active)),
            None => Ok(explicit_agent),
        }
    }

    fn actor_depth_ceiling(
        &self,
        realm_id: &RealmId,
        actor_sub: &str,
    ) -> Result<u8, IdentityError> {
        let ceiling = self.config.max_act_chain_depth;
        Ok(self
            .resolve_agent_max_depth(realm_id, actor_sub)?
            .map_or(ceiling, |depth| depth.min(ceiling)))
    }

    fn check_delegation_depth(&self, depth: u8) -> Result<(), IdentityError> {
        let ceiling = self.config.max_act_chain_depth;
        if depth == 0 || depth > ceiling {
            return Err(IdentityError::InvalidInput {
                reason: format!(
                    "max_delegation_depth must be 1–{ceiling} \
                     (security.max_act_chain_depth), got {depth}"
                ),
            });
        }
        Ok(())
    }

    fn chain_depth_ceiling(
        &self,
        realm_id: &RealmId,
        existing_act: Option<&crate::identity::tokens::ActClaim>,
        actor_ceiling: u8,
    ) -> Result<u8, IdentityError> {
        let mut ceiling = actor_ceiling;
        let mut cur = existing_act;
        while let Some(act) = cur {
            if let Some(depth) = self.resolve_agent_max_depth(realm_id, &act.sub)? {
                ceiling = ceiling.min(depth);
            }
            cur = act.act.as_deref();
        }
        Ok(ceiling)
    }
}

impl EmbeddedIdentityEngine {}

fn classify_phc_algorithm(phc: &str) -> Option<crate::identity::credentials::PasswordAlgorithm> {
    use crate::identity::credentials::PasswordAlgorithm;
    if phc.starts_with("$argon2id$") {
        Some(PasswordAlgorithm::Argon2id)
    } else if phc.starts_with("$2a$") || phc.starts_with("$2b$") || phc.starts_with("$2y$") {
        Some(PasswordAlgorithm::Bcrypt)
    } else if phc.starts_with("$scrypt$") {
        Some(PasswordAlgorithm::Scrypt)
    } else if phc.starts_with("$pbkdf2-sha256$") {
        Some(PasswordAlgorithm::Pbkdf2Sha256)
    } else {
        None
    }
}

impl EmbeddedIdentityEngine {
    fn drop_federated_links_on_verification(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        for (idp_id, external_sub) in self.list_external_identities_for_user(realm_id, user_id)? {
            let reverse_key = keys::encode_federation_ext_key(&idp_id, &external_sub);
            self.storage
                .delete(realm_id, &reverse_key)
                .map_err(Self::storage_err)?;
            self.storage
                .delete(
                    realm_id,
                    &keys::encode_federation_ext_fwd_key(user_id, &idp_id),
                )
                .map_err(Self::storage_err)?;
            let ctx = AuditContext {
                actor: Actor::System,
                metadata: Some(AuditMetadata::of(&audit_metadata::UserReason {
                    user_id: user_id.as_uuid().to_string(),
                    reason: "email_verified_outside_federated_login_browser",
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::FederationAccountUnlinked,
                "federation",
                &idp_id.as_uuid().to_string(),
            )?;
            tracing::info!(
                "email verification: federated link removed from a pending account verified \
                 outside the federated login's browser"
            );
        }
        Ok(())
    }
}

impl EmbeddedIdentityEngine {
    pub(crate) fn create_derived_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        mfa_proof: crate::identity::MfaProof,
    ) -> Result<Session, IdentityError> {
        self.create_session_gated(
            realm_id,
            user_id,
            &SessionContext {
                mfa_proof,
                ..SessionContext::default()
            },
            true,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn create_session_gated(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
        derived: bool,
    ) -> Result<Session, IdentityError> {
        self.require_active_realm(realm_id)?;

        self.check_realm_network_policy(realm_id, context.ip_address.as_deref())?;

        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_sessions {
                    let prefix = keys::session_id_scan_prefix();
                    self.check_resource_quota(realm_id, "sessions", &prefix, max)?;
                }
            }
        }

        if !derived {
            if !context.mfa_proof.satisfies_mfa_required()
                && self.effective_mfa_requirement(realm_id, user_id, None)?
            {
                return Err(IdentityError::MfaRequired);
            }

            if !context.mfa_proof.satisfies_webauthn_required() {
                if let Ok(Some(realm)) = self.get_realm(realm_id) {
                    if realm.config().webauthn_required.unwrap_or(false) {
                        return Err(IdentityError::MfaRequired);
                    }
                }
            }
        }

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        match user.status() {
            UserStatus::Active => {}
            UserStatus::PendingVerification => return Err(IdentityError::UserNotVerified),
            UserStatus::Disabled => return Err(IdentityError::Unauthorized),
        }

        if !derived {
            match context.mfa_proof {
                crate::identity::MfaProof::Proved | crate::identity::MfaProof::ProvedWebAuthn => {}
                crate::identity::MfaProof::None => {
                    if self.held_second_factors(realm_id, user_id)?.any() {
                        return Err(IdentityError::MfaRequired);
                    }
                }
                crate::identity::MfaProof::EmailOtp => {
                    if self
                        .held_second_factors(realm_id, user_id)?
                        .any_besides_email_otp()
                    {
                        return Err(IdentityError::MfaRequired);
                    }
                }
                crate::identity::MfaProof::PasskeyPossession => {
                    if self
                        .held_second_factors(realm_id, user_id)?
                        .any_besides_webauthn()
                    {
                        return Err(IdentityError::MfaRequired);
                    }
                }
            }
        }

        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if let Some(limit) = realm.config().max_concurrent_sessions {
                let policy = realm.config().session_over_limit_policy.clone();
                let lock_key = format!("{}:{}", realm_id.as_uuid(), user_id.as_uuid());

                let user_lock =
                    advisory_lock::AdvisoryLock::acquire(&self.session_limit_locks, &lock_key);
                let _guard = user_lock
                    .lock()
                    .expect("session_limit_locks user lock poisoned");

                let now = self.clock.now();
                let page = self.list_sessions_by_user(
                    realm_id,
                    user_id,
                    &crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT),
                )?;
                let mut live: Vec<_> = page.items.into_iter().filter(|s| s.is_valid(now)).collect();
                let active = live.len() as u32;

                if active >= limit {
                    let (evicted, required) = match &policy {
                        SessionLimitPolicy::RejectNew => {
                            let ctx = AuditContext {
                                actor: Actor::User(user_id.clone()),
                                metadata: Some(AuditMetadata::of(
                                    &audit_metadata::SessionLimitReached {
                                        user_id: user_id.as_uuid().to_string(),
                                        evicted: 0,
                                        policy: "reject_new",
                                        limit,
                                    },
                                )),
                            };
                            self.record_audit(
                                realm_id,
                                Some(&ctx),
                                AuditAction::SessionLimitEnforced,
                                "session",
                                &user_id.as_uuid().to_string(),
                            )?;
                            return Err(IdentityError::SessionLimitExceeded { limit, active });
                        }
                        SessionLimitPolicy::EvictOldest => {
                            let to_evict = (active + 1 - limit) as usize;
                            live.sort_by_key(|s| s.created_at());
                            let mut evicted = 0u32;
                            for s in live.iter().take(to_evict) {
                                match self.revoke_session(realm_id, s.id()) {
                                    Ok(()) => evicted += 1,
                                    Err(e) => tracing::error!(
                                        error = %e,
                                        session_id = %s.id().as_uuid(),
                                        user_id = %user_id.as_uuid(),
                                        "session-limit eviction failed; the new \
                                         session will be refused rather than \
                                         admitted over the limit"
                                    ),
                                }
                            }
                            (evicted, u32::try_from(to_evict).unwrap_or(u32::MAX))
                        }
                    };

                    let ctx = AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: Some(AuditMetadata::of(&audit_metadata::SessionLimitReached {
                            user_id: user_id.as_uuid().to_string(),
                            evicted,
                            policy: "evict_oldest",
                            limit,
                        })),
                    };
                    self.record_audit(
                        realm_id,
                        Some(&ctx),
                        AuditAction::SessionLimitEnforced,
                        "session",
                        &user_id.as_uuid().to_string(),
                    )?;

                    if evicted < required {
                        return Err(IdentityError::SessionLimitExceeded { limit, active });
                    }
                }
            }
        }

        let (idle_timeout_secs, absolute_timeout_secs, realm_session_ttl_micros) =
            if let Ok(Some(realm)) = self.get_realm(realm_id) {
                (
                    realm.config().idle_timeout_secs,
                    realm.config().absolute_timeout_secs,
                    realm.config().session_ttl_micros,
                )
            } else {
                (None, None, None)
            };

        let session_id = SessionId::new(crate::core::random_secret_uuid());
        let now = self.clock.now();
        let ttl_micros = realm_session_ttl_micros
            .filter(|t| *t > 0)
            .unwrap_or(self.config.session.ttl_micros);
        let expires_at = now.add_micros(ttl_micros);
        let session = Session::new(
            session_id.clone(),
            user_id.clone(),
            now,
            expires_at,
            context,
            idle_timeout_secs,
            absolute_timeout_secs,
        );

        let session_bytes = Self::serialize_session(&session)?;
        let id_key = keys::encode_session_id(session.id());
        let user_session_key = keys::encode_user_session(user_id, &session_id);
        let mut session_kvs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (id_key, session_bytes),
            (keys::encode_live_session(&session_id), Vec::new()),
            (user_session_key, Vec::new()),
        ];
        session_kvs.extend(Self::session_created_index_puts(&session));

        let session_audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::ClientOrigin {
                ip: context.ip_address.as_deref(),
                ua: context.user_agent_raw.as_deref(),
            })),
        };
        let audit_request = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: Actor::User(user_id.clone()).label(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: session_id.as_uuid().to_string(),
            metadata: session_audit_ctx.metadata.clone(),
        };

        let storage_for_enqueue = Arc::clone(&self.storage);
        let realm_id_for_enqueue = realm_id.clone();
        let merged = self.audit.with_pending_append(
            &audit_request,
            Box::new(move |audit_kvs| {
                let mut combined = session_kvs;
                combined.extend_from_slice(audit_kvs);
                storage_for_enqueue.enqueue_batch(&realm_id_for_enqueue, &combined)
            }),
        );

        match merged {
            Ok(pending) => {
                let dur = self.storage.await_batch_durable(pending.handle);
                if dur.is_err() {
                    (pending.on_failure)();
                } else {
                    (pending.on_success)();
                    if session.is_valid(self.clock.now()) {
                        self.session_cache_insert(realm_id, &session);
                    } else {
                        self.session_cache_invalidate(realm_id, session.id());
                    }
                }
                dur.map_err(Self::storage_err)?;
            }
            Err(crate::audit::AuditError::MergedAppendNotSupported) => {
                let user_session_key = keys::encode_user_session(user_id, &session_id);
                let mut index = vec![(user_session_key, Vec::new())];
                index.extend(Self::session_created_index_puts(&session));
                self.persist_session_with(realm_id, &session, index)?;
                self.record_audit(
                    realm_id,
                    Some(&session_audit_ctx),
                    AuditAction::SessionCreated,
                    "session",
                    &session_id.as_uuid().to_string(),
                )?;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "audit pre-enqueue failed for SessionCreated (LogOnly); \
                     falling back to session-only write"
                );
                let user_session_key = keys::encode_user_session(user_id, &session_id);
                let mut index = vec![(user_session_key, Vec::new())];
                index.extend(Self::session_created_index_puts(&session));
                self.persist_session_with(realm_id, &session, index)?;
                let _ = self.audit.append(&audit_request);
            }
        }

        Ok(session)
    }
}

impl EmbeddedIdentityEngine {
    pub(crate) fn ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<u64, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_ra_generation(user_id))
            .map_err(Self::storage_err)?;
        Ok(bytes
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_le_bytes))
    }

    pub(crate) fn bump_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let lock = self.token_redemption_lock(&format!(
            "ra-gen:{}:{}",
            realm_id.as_uuid(),
            user_id.as_uuid()
        ));
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.get_user(realm_id, user_id)?.is_none() {
            return Ok(());
        }
        let next = self.ra_generation(realm_id, user_id)?.wrapping_add(1);
        self.storage
            .put(
                realm_id,
                &keys::encode_ra_generation(user_id),
                &next.to_le_bytes(),
            )
            .map_err(Self::storage_err)
    }

    fn delete_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let lock = self.token_redemption_lock(&format!(
            "ra-gen:{}:{}",
            realm_id.as_uuid(),
            user_id.as_uuid()
        ));
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = keys::encode_ra_generation(user_id);
        let existed = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if existed {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
        }
        Ok(existed)
    }

    pub(crate) fn get_session_sv(&self, realm_id: &RealmId, session_id: &SessionId) -> u64 {
        self.sv_store.get_version(realm_id, session_id).unwrap_or(1)
    }

    pub(crate) fn bump_user_sv_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        retention_secs: u64,
    ) -> Result<usize, IdentityError> {
        self.sv_store
            .bump_user_sessions(realm_id, user_id, retention_secs)
    }

    pub(crate) fn sv_retention_secs(&self, realm_id: &RealmId) -> u64 {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.delta_retention_seconds)
            .unwrap_or(3600)
    }
}

impl crate::rbac::SvBumper for EmbeddedIdentityEngine {
    fn bump_user_sessions(&self, realm_id: &RealmId, user_id: &UserId) {
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return;
        }
        let retention = self.sv_retention_secs(realm_id);
        if let Err(e) = self.bump_user_sv_inner(realm_id, user_id, retention) {
            tracing::warn!(
                realm = %realm_id,
                user = %user_id.as_uuid(),
                error = %e,
                "sv bump_user_sessions failed (rbac trigger)"
            );
        }
    }
}

#[cfg(test)]
mod tests;
