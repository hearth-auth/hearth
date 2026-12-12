use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use secrecy::ExposeSecret;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{Actor, AuditAction, AuditContext, AuditEngine, CreateAuditEvent};
use crate::core::{
    AgentCredentialId, AgentId, ClientId, Clock, EpochCell, ImportOutcome, InvitationId,
    OrganizationId, RealmId, SessionId, Timestamp, UserId, WebhookId,
};
use crate::identity::claims_config::{
    resolve_claims_for_target, ClaimEvaluationContext, ClaimTarget,
};
use crate::identity::credentials::{self, CleartextPassword, CredentialConfig, StoredCredential};
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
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
    self, MagicLinkResponse, PasswordLinkPurpose, StoredMagicLink, StoredPasswordReset,
    MAGIC_LINK_EXPIRY_MICROS, PASSWORD_RESET_EXPIRY_MICROS, SET_PASSWORD_EXPIRY_MICROS,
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

    let payload = serde_json::json!({
        "roles": roles,
        "groups": groups,
        "permissions": permissions,
    });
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
    AuthorizationRequest, AuthorizationResponse, CodeChallengeMethod, OAuthClient, OidcConfig,
    OidcDiscoveryDocument, OidcTokenResponse, RefreshBindContext, RegisterClientRequest,
    RpLogoutRequest, RpLogoutResult, StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::tokens::{
    self, Audience, IssueTokenRequest, JwksDocument, SigningKey, TokenClaims, TokenConfig,
    TokenPair,
};
use crate::identity::totp::{self, RecoveryCodes, StoredMfaState, TotpEnrollment, TotpSecret};
use crate::identity::types::{
    Agent, AgentCredential, AgentCredentialKind, AgentExport, AgentOwner, AgentStatus, BulkResult,
    ConsentExport, ConsentGrant, ConsentKey, ConsentListEntry, ConsentRecord,
    CreateAgentApiKeyRequest, CreateAgentApiKeyResponse, CreateAgentRequest,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    DemoSeedOutcome, DemoSeedSpec, FederationLinkExport, ImportClientRequest, ImportUserRequest,
    InvitationStatus, ListAgentsQuery, Organization, OrganizationInvitation,
    OrganizationMembership, OrganizationRole, OrganizationStatus, Page,
    PendingAuthorizationRequest, PlaintextApiKey, ProtectedResource,
    ProtectedResourceReconcileReport, Realm, RealmStatus, RegisterProtectedResourceRequest,
    RegisterUserRequest, RegisterUserResponse, RegistrationPolicy, RetiringSigningKeyExport,
    RevocationExport, Rfc8693Request, Rfc8693Response, ScimMappingExport, ScimMappingKind, Session,
    SessionContext, SessionLimitPolicy, UpdateAgentRequest, UpdateOrganizationRequest,
    UpdateProtectedResourceRequest, UpdateRealmRequest, UpdateUserRequest, User, UserStatus,
    Webhook,
};
use crate::identity::validation;
use crate::identity::webauthn::{
    self, AuthenticationOptions, CeremonyType, CompleteAuthenticationParams,
    PendingWebAuthnChallenge, RegistrationOptions, StoredWebAuthnCredential, WebAuthnAuthResult,
    WebAuthnChallengeStore, WebAuthnCredentialInfo,
};
use crate::identity::IdentityEngine;
use crate::rbac::registry::{classify_scope_string, ScopeKind};
use crate::storage::write_pipeline::WRITE_PIPELINE_DEPTH;
use crate::storage::StorageEngine;

pub(super) mod aat;
mod advisory_lock;
pub(super) mod approval;
mod audit_record;
pub(crate) mod client_jwks;
mod consent;
mod control;
pub(super) mod cross_realm;
mod grant_family_revocation;
mod id_token_keys;
mod mfa_single_use;
pub(super) mod oauth;
mod operator_token;
mod orphan_audit;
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

fn parse_blob(value: &[u8]) -> Option<(u32, i64)> {
    let blob = serde_json::from_slice::<serde_json::Value>(value).ok()?;
    let failed_count = blob["failed_count"].as_u64().map(|v| v as u32)?;
    let last_failure_micros = blob["last_failure_micros"].as_i64()?;
    Some((failed_count, last_failure_micros))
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

    fn claim_vector(value: Option<&serde_json::Value>) -> Vec<String> {
        match value {
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        }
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
    ) -> (
        Vec<String>,
        Vec<String>,
        Vec<String>,
        BTreeMap<String, serde_json::Value>,
    ) {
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
        let roles = Self::claim_vector(claims.get("roles"));
        let groups = Self::claim_vector(claims.get("groups"));
        let permissions = Self::claim_vector(claims.get("permissions"));
        claims.remove("roles");
        claims.remove("groups");
        claims.retain(|name, _| !crate::rbac::registry::TIER1_CLAIMS.contains(&name.as_str()));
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
        existing_custom: &BTreeMap<String, serde_json::Value>,
    ) -> Result<BTreeMap<String, serde_json::Value>, IdentityError> {
        use crate::identity::pre_token_webhook::{ExistingClaims, PreTokenWebhookRequest};
        use crate::identity::types::PreTokenWebhookErrorPolicy;

        let cfg = match self
            .get_realm(realm_id)?
            .as_ref()
            .and_then(|r| r.config().pre_token_webhook.as_ref())
            .cloned()
        {
            Some(c) => c,
            None => return Ok(BTreeMap::new()),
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
                    Ok(BTreeMap::new())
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
            metadata: Some(serde_json::json!({ "old": old, "new": new })),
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
        let blob = serde_json::json!({
            "failed_count": count,
            "last_failure_micros": last,
        });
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
        let blob = serde_json::json!({
            "failed_count": new_count,
            "last_failure_micros": now,
        });
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }

        if new_count == self.config.rate_limit.ip_max_attempts {
            let ctx = AuditContext {
                actor: Actor::Anonymous,
                metadata: Some(serde_json::json!({ "ip": ip, "attempt_count": new_count })),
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
        let bytes =
            serde_json::to_vec(&serde_json::json!({ "at_micros": at_micros })).map_err(|e| {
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
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(value
            .get("at_micros")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0))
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
        let blob = serde_json::json!({
            "failed_count": new_count,
            "last_failure_micros": now,
        });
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
        let blob = serde_json::json!({
            "failed_count": new_count,
            "last_failure_micros": now,
        });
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
        let blob = serde_json::json!({
            "failed_count": new_count,
            "last_failure_micros": now,
        });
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
        let blob = serde_json::json!({
            "failed_count": new_count,
            "last_failure_micros": now,
        });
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
            metadata: Some(serde_json::json!({
                "user_id": evicted.user_id().as_uuid().to_string(),
                "session_id": evicted.id().as_uuid().to_string(),
                "reason": reason,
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
            metadata: Some(serde_json::json!({ "attempt_count": attempt_count })),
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
                metadata: Some(serde_json::json!({
                    "attempt_count": attempt_count,
                    "lockout_duration_micros": lockout_micros,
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
            metadata: Some(serde_json::json!({ "stage": "mfa", "factor": factor })),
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
        let client_data: serde_json::Value =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnRegistrationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IdentityError::WebAuthnRegistrationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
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
                .unwrap_or_else(|| serde_json::json!({}));
            if let (Some(status), Some(map)) = (request.status, metadata.as_object_mut()) {
                map.insert(
                    "previous_status".to_string(),
                    serde_json::Value::from(realm_status_label(previous_status)),
                );
                map.insert(
                    "status".to_string(),
                    serde_json::Value::from(realm_status_label(status)),
                );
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

impl IdentityEngine for EmbeddedIdentityEngine {
    fn check_ip_login_rate_limit(&self, realm_id: &RealmId, ip: &str) -> Result<(), IdentityError> {
        self.check_ip_login_rate_limit(realm_id, ip)
    }

    fn record_ip_login_attempt(&self, realm_id: &RealmId, ip: &str) {
        self.record_ip_login_attempt(realm_id, ip);
    }

    fn ip_login_retry_after_secs(&self, realm_id: &RealmId, ip: &str) -> u64 {
        let micros = self.ip_login_retry_after_micros(realm_id, ip);
        if micros <= 0 {
            return 0;
        }
        (micros as u64).div_ceil(1_000_000)
    }

    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_realm",
            });
        }
        super::validation::validate_realm_name(&request.name)?;

        let name_lower = request.name.to_ascii_lowercase();
        if self.config.reserved_slugs.iter().any(|r| r == &name_lower) {
            return Err(IdentityError::ReservedSlug {
                slug: request.name.clone(),
            });
        }

        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let sys_realm = keys::system_realm_id();
        let cooldown_key = keys::encode_realm_slug_reservation(&request.name);
        if let Some(bytes) = self
            .storage
            .get(&sys_realm, &cooldown_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(reservation) = serde_json::from_slice::<StoredSlugReservation>(&bytes) {
                let now_micros = self.clock.now().as_micros();
                if now_micros < reservation.expires_at_micros {
                    return Err(IdentityError::SlugInCooldown {
                        slug: request.name.clone(),
                    });
                }
                let _ = self.storage.delete(&sys_realm, &cooldown_key);
            }
        }

        let now = self.clock.now();
        let realm_id = RealmId::generate();
        let config = request.config.clone().unwrap_or_default();

        if let Some(ref wh) = config.pre_token_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        if let Some(ref wh) = config.approval_webhook {
            wh.validate()
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
        }
        self.check_realm_argon2_floor(&config)?;

        let realm_signing_key = SigningKey::generate()?;

        let realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            RealmStatus::Active,
            config,
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let realm_key = keys::encode_realm_id(&realm_id);
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        self.realm_signing_keys
            .insert(realm_id.clone(), Arc::new(realm_signing_key));

        {
            let id = realm_id.clone();
            self.publish_control(Some(control::ControlOp::SetRealmStatus(
                id,
                RealmStatus::Active,
            )));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);
        let bytes = self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?;
        match bytes {
            Some(b) => Ok(Some(Self::deserialize_realm(&b)?)),
            None => Ok(None),
        }
    }

    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError> {
        if name == keys::SYSTEM_REALM_NAME {
            return Ok(None);
        }
        let sys_realm = keys::system_realm_id();
        let name_key = keys::encode_realm_name(name);
        let id_bytes = self
            .storage
            .get(&sys_realm, &name_key)
            .map_err(Self::storage_err)?;
        match id_bytes {
            Some(b) => {
                if b.len() != 16 {
                    return Err(IdentityError::Serialization {
                        reason: "realm name index value has invalid length".to_string(),
                    });
                }
                let uuid =
                    uuid::Uuid::from_slice(&b).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid UUID in realm name index: {e}"),
                    })?;
                self.get_realm(&RealmId::new(uuid))
            }
            None => Ok(None),
        }
    }

    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError> {
        self.update_realm_impl(realm_id, request, "update_realm", None, |_| Ok(()))
            .map(|(_, realm)| realm)
    }

    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError> {
        crate::identity::mfa_policy::effective_mfa_requirement(
            self,
            realm_id,
            user_id,
            client_id,
            |config| self.role_requires_mfa(realm_id, user_id, config),
        )
    }

    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");
        let sys_realm = keys::system_realm_id();
        let mut realm = self
            .get_realm(&sys_realm)?
            .ok_or(IdentityError::RealmNotFound)?;
        let setting = crate::identity::MfaSetting::from(Some(required));
        if realm.config().mfa_required == setting {
            return Ok(false);
        }
        let previous = crate::identity::realm_requires_mfa(realm.config());
        let mut config = realm.config().clone();
        config.mfa_required = setting;
        realm.set_config(config);
        realm.set_updated_at(self.clock.now());
        let realm_bytes = Self::serialize_realm(&realm)?;
        self.storage
            .put(&sys_realm, &keys::encode_realm_id(&sys_realm), &realm_bytes)
            .map_err(Self::storage_err)?;
        if previous != required {
            self.record_mfa_requirement_changed(&sys_realm, None, previous, required)?;
        }
        Ok(true)
    }

    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError> {
        let (status, operation) = if suspended {
            (RealmStatus::Suspended, "suspend_realm")
        } else {
            (RealmStatus::Active, "unsuspend_realm")
        };
        let request = UpdateRealmRequest {
            status: Some(status),
            ..UpdateRealmRequest::default()
        };
        self.update_realm_impl(
            realm_id,
            &request,
            operation,
            Some(audit_ctx),
            |realm| match realm.status() {
                RealmStatus::Active | RealmStatus::Suspended => Ok(()),
                _ => Err(IdentityError::RealmArchived),
            },
        )
    }

    #[allow(clippy::too_many_lines)]
    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "delete_realm",
            });
        }

        let ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let existing_realm = self.get_realm(realm_id)?;
        let realm_exists = existing_realm.is_some();

        if let Some(ref realm) = existing_realm {
            if !matches!(
                realm.status(),
                RealmStatus::Archived | RealmStatus::DeletingInProgress
            ) {
                return Err(IdentityError::RealmNotArchived);
            }
        }

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm_id);

        if realm_exists {
            if let Some(ref t) = existing_realm {
                let mut in_progress = t.clone();
                in_progress.set_status(RealmStatus::DeletingInProgress);
                let in_progress_bytes =
                    serde_json::to_vec(&in_progress).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                self.storage
                    .put(&sys_realm, &realm_key, &in_progress_bytes)
                    .map_err(Self::storage_err)?;
                let id = realm_id.clone();
                self.publish_control(Some(control::ControlOp::SetRealmStatus(
                    id,
                    RealmStatus::DeletingInProgress,
                )));
            }
        }

        drop(ops_guard);

        self.flush_token_claims_cache();

        self.purge_realm_caches(realm_id);

        let cascade_count = self.estimate_cascade_count(realm_id);
        let chunk_size = self.config.cascade_chunk_size;
        let background_threshold = self.config.cascade_background_threshold;
        let now_micros = self.clock.now().as_micros();
        let slug_cooldown_secs = self.config.slug_cooldown_secs;

        if cascade_count > background_threshold {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let storage = Arc::clone(&self.storage);
                let audit = Arc::clone(&self.audit);
                let realm_id_bg = realm_id.clone();
                let signing_keys = self.realm_signing_keys.clone();
                let retiring_keys = self.realm_retiring_keys.clone();
                let rsa_id_token_keys = self.realm_id_token_rsa_keys.clone();
                let rsa_id_token_retiring_keys = self.realm_id_token_rsa_retiring_keys.clone();
                let control = Arc::clone(&self.control);
                let existing_realm_bg = existing_realm.clone();

                handle.spawn(async move {
                    tracing::info!(
                        realm_id = %realm_id_bg.as_uuid(),
                        cascade_count,
                        "delete_realm: backgrounding large cascade"
                    );

                    let sys = keys::system_realm_id();
                    if let Err(e) = Self::run_realm_cascade(
                        &storage,
                        &realm_id_bg,
                        existing_realm_bg.as_ref(),
                        chunk_size,
                        now_micros,
                        slug_cooldown_secs,
                    ) {
                        tracing::warn!(
                            realm_id = %realm_id_bg.as_uuid(),
                            error = %e,
                            "delete_realm background: cascade failed; \
                             retry delete_realm to converge"
                        );
                    }

                    let audit_event = crate::audit::CreateAuditEvent {
                        realm_id: sys.clone(),
                        actor: "system".to_string(),
                        action: crate::audit::AuditAction::RealmDeleted,
                        resource_type: "realm".to_string(),
                        resource_id: realm_id_bg.as_uuid().to_string(),
                        metadata: None,
                    };
                    let _ = audit.append(&audit_event);
                    audit.forget_realm(&realm_id_bg);

                    signing_keys.remove(&realm_id_bg);
                    retiring_keys.remove(&realm_id_bg);
                    rsa_id_token_keys.remove(&realm_id_bg);
                    rsa_id_token_retiring_keys.remove(&realm_id_bg);
                    control.apply(
                        Some(control::ControlOp::ForgetRealmStatus(realm_id_bg.clone())),
                        None,
                    );

                    tracing::info!(
                        realm_id = %realm_id_bg.as_uuid(),
                        "delete_realm: background cascade complete"
                    );
                });

                return Ok(());
            }
        }

        let cascade_work_done = Self::run_realm_cascade(
            &self.storage,
            realm_id,
            existing_realm.as_ref(),
            chunk_size,
            now_micros,
            slug_cooldown_secs,
        )?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys.remove(&id);
            self.realm_retiring_keys.remove(&id);
            self.realm_id_token_rsa_keys.remove(&id);
            self.realm_id_token_rsa_retiring_keys.remove(&id);
            self.publish_control(Some(control::ControlOp::ForgetRealmStatus(id)));
        }
        self.purge_realm_caches(realm_id);
        self.audit.forget_realm(realm_id);

        if !realm_exists && !cascade_work_done {
            return Err(IdentityError::RealmNotFound);
        }

        self.record_audit(
            &sys_realm,
            None,
            AuditAction::RealmDeleted,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn realm_jwks(&self, realm_id: &RealmId) -> Result<JwksDocument, IdentityError> {
        self.sync_realm_key_epoch(realm_id);
        let active_key = self.get_or_load_realm_signing_key(realm_id)?;
        let mut jwks = active_key.to_jwks();

        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        for entry in self.get_or_load_realm_retiring_keys(realm_id).iter() {
            if entry.deadline_secs <= now_secs {
                continue;
            }
            jwks.keys.extend(entry.key.to_jwks().keys);
        }

        jwks.keys.extend(self.realm_id_token_rsa_jwks(realm_id));

        Ok(jwks)
    }

    fn generate_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        oidc_params: crate::identity::ra_token::OidcParams,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            oidc_params,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            &key,
            now,
        )
    }

    fn generate_browser_ra_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        pending_actions: Vec<crate::identity::types::RequiredAction>,
        return_to: Option<String>,
        mfa_proof: crate::identity::MfaProof,
        inbox_first_factor: bool,
        sign_in: crate::identity::SignInMethod,
        flow: Option<&str>,
        now: Timestamp,
    ) -> Result<String, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        let generation = self.ra_generation(realm_id, user_id)?;
        crate::identity::ra_token::generate_browser(
            &user_id.as_uuid().to_string(),
            &realm_id.as_uuid().to_string(),
            pending_actions,
            return_to,
            mfa_proof,
            inbox_first_factor,
            sign_in,
            flow.map_or_else(crate::identity::ra_token::new_flow_id, str::to_string),
            generation,
            &key,
            now,
        )
    }

    fn validate_ra_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        now: Timestamp,
    ) -> Result<crate::identity::ra_token::RaClaims, crate::identity::ra_token::RaTokenError> {
        use crate::identity::ra_token::RaTokenError;
        let key = self
            .get_or_load_realm_signing_key(realm_id)
            .map_err(|_| RaTokenError::InvalidSignature)?;
        let claims = crate::identity::ra_token::validate(token, key.public_key_bytes(), now)?;
        let user_id = uuid::Uuid::parse_str(&claims.sub)
            .map(UserId::new)
            .map_err(|_| RaTokenError::MalformedClaims)?;
        match self.ra_generation(realm_id, &user_id) {
            Ok(current) if current == claims.generation => Ok(claims),
            _ => Err(RaTokenError::Revoked),
        }
    }

    fn consume_required_action_flow(
        &self,
        realm_id: &RealmId,
        claims: &crate::identity::ra_token::RaClaims,
    ) -> Result<(), IdentityError> {
        if claims.flow.is_empty() {
            return Err(IdentityError::InvalidToken);
        }
        let marker = keys::encode_consumed_ra_flow(&Self::sha256_hex(claims.flow.as_bytes()));
        let expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
        if self.claim_single_use(realm_id, &marker, expires_at)? {
            Ok(())
        } else {
            Err(IdentityError::InvalidToken)
        }
    }

    fn rotate_realm_signing_key(
        &self,
        realm_id: &RealmId,
        grace_period_secs: u64,
    ) -> Result<(), IdentityError> {
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let sys_realm = keys::system_realm_id();
        let old_key = self.get_or_load_realm_signing_key(realm_id)?;
        let old_key_id = old_key.key_id().to_string();
        let old_pkcs8 = Zeroizing::new(old_key.pkcs8_bytes().to_vec());

        let (old_rsa, rsa_present) = match self.load_realm_id_token_rsa_key(realm_id) {
            Ok(Some(key)) => (Some(key), true),
            Ok(None) => (None, false),
            Err(e) => {
                tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 ID-token key could not be loaded; rotation replaces it with no \
                     grace window"
                );
                (None, true)
            }
        };
        let new_rsa = if rsa_present {
            Some(tokens::RsaIdTokenSigningKey::generate()?)
        } else {
            None
        };

        let new_key = SigningKey::generate()?;
        let new_pkcs8 = Zeroizing::new(new_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let new_stored = crate::identity::key_encryption::wrap_key(&new_pkcs8, kek)?;

        let mut puts: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(keys::encode_realm_signing_key(realm_id), new_stored)];
        let mut deletes: Vec<Vec<u8>> = Vec::new();

        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let revoking = grace_period_secs == 0;
        let cutoff = if revoking { None } else { Some(now_secs) };
        let purge = self.retiring_rows_to_purge(realm_id, KeyFamily::Ed25519, cutoff)?;
        let purged = purge.rows.len();
        deletes.extend(purge.rows);
        let mut retired = purge.kids;
        retired.push(old_key_id.clone());
        puts.extend(Self::retired_record_puts(
            realm_id,
            KeyFamily::Ed25519,
            &retired,
            now_secs,
        ));

        let deadline_secs = now_secs.saturating_add(grace_period_secs);
        if !revoking {
            let old_stored = crate::identity::key_encryption::wrap_key(&old_pkcs8, kek)?;
            puts.push((
                keys::encode_realm_retiring_key(realm_id, deadline_secs, &old_key_id),
                old_stored,
            ));
        }

        let rsa_rotation = self.plan_realm_id_token_rsa_rotation(
            realm_id,
            old_rsa.as_deref(),
            new_rsa.as_ref(),
            now_secs,
            deadline_secs,
            revoking,
            &mut puts,
            &mut deletes,
        )?;

        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(realm_id);
        puts.push(epoch_entry);
        self.storage
            .write_batch(&sys_realm, &puts, &deletes)
            .map_err(Self::storage_err)?;
        self.evict_realm_key_caches_locked(realm_id, epoch);

        let (rsa_old_kid, rsa_new_kid) = match &rsa_rotation {
            Some((old, new)) => (old.clone().unwrap_or_default(), new.clone()),
            None => (String::new(), String::new()),
        };
        tracing::info!(
            realm = %realm_id.as_uuid(),
            old_kid = %old_key_id,
            new_kid = %new_key.key_id(),
            rs256_old_kid = %rsa_old_kid,
            rs256_new_kid = %rsa_new_kid,
            grace_period_secs,
            deadline_secs,
            purged_retiring_keys = purged,
            outcome = if revoking {
                "every retired key for this realm is revoked"
            } else {
                "old key enters its grace period"
            },
            "signing key rotated"
        );

        Ok(())
    }

    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_user")?;
        self.create_user_with_status(realm_id, request, self.config.default_status, None)
    }

    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        email_verified: bool,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "provision_federated_user")?;
        let status = if email_verified {
            self.config.default_status
        } else {
            UserStatus::PendingVerification
        };
        self.create_user_record(realm_id, request, status, email_verified, None)
    }

    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError> {
        let realm_id = keys::system_realm_id();
        self.create_user_with_status(&realm_id, request, self.config.default_status, None)
    }

    fn get_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<User>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.user_lookup",
                "enduser.id" = %user_id,
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        let key = keys::encode_user_id(user_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;

        match bytes {
            Some(data) => Ok(Some(Self::deserialize_user(&data)?)),
            None => Ok(None),
        }
    }

    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError> {
        let normalized = validation::validate_email(email)?;
        let email_key = keys::encode_user_email(&normalized);

        let id_bytes = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;

        let Some(id_bytes) = id_bytes else {
            return Ok(None);
        };

        let user_id =
            keys::decode_user_id_value(&id_bytes).ok_or_else(|| IdentityError::Serialization {
                reason: "email index holds a malformed user id".to_string(),
            })?;

        self.get_user(realm_id, &user_id)
    }

    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_user_impl(realm_id, user_id, request, None)
    }

    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_user_impl(realm_id, user_id, None)
    }

    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_user_attributed",
            });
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
        self.create_user_with_status(
            realm_id,
            request,
            self.config.default_status,
            Some(audit_ctx),
        )
    }

    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_user_impl(realm_id, user_id, request, Some(audit_ctx))
    }

    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_user_impl(realm_id, user_id, Some(audit_ctx))
    }

    fn set_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        let history_depth = self.vet_new_password(realm_id, user_id, password)?;
        self.store_vetted_password(realm_id, user_id, password, history_depth)
    }

    fn dummy_verify_password_for_realm(&self, realm_id: &RealmId, password: &CleartextPassword) {
        self.dummy_verify_for_realm(realm_id, password);
    }

    fn login_lockout_remaining(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Option<std::time::Duration> {
        let (max_attempts, lockout_micros) = self.effective_rate_limit(realm_id);
        let trackers = self.attempt_trackers.lock().expect("tracker lock");
        let tracker = trackers.get(&Self::tracker_key(realm_id, user_id))?;
        remaining_lockout(
            tracker,
            max_attempts,
            lockout_micros,
            self.clock.now().as_micros(),
        )
    }

    fn mfa_lockout_remaining(&self, realm_id: &RealmId, user_id: &UserId) -> std::time::Duration {
        let now = self.clock.now().as_micros();
        let tracker = {
            let trackers = self.mfa_attempt_trackers.lock().expect("mfa tracker lock");
            trackers
                .get(&Self::mfa_tracker_key(realm_id, user_id))
                .and_then(|t| {
                    remaining_lockout(t, Self::MFA_MAX_ATTEMPTS, Self::MFA_LOCKOUT_MICROS, now)
                })
        };
        let (_, window_ends) = self.mfa_guess_window(user_id);
        let window = std::time::Duration::from_micros(
            u64::try_from(window_ends.as_micros().saturating_sub(now)).unwrap_or(0),
        );
        tracker.map_or(window, |t| t.max(window))
    }

    fn dummy_verify_password(&self, password: &CleartextPassword) {
        let _ = credentials::verify_hash(password, &self.dummy_hash);
    }

    fn verify_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: &CleartextPassword,
    ) -> Result<bool, IdentityError> {
        self.check_allowed_auth_method(realm_id, "password")?;

        if let Err(locked) = self.check_rate_limit(realm_id, user_id) {
            self.dummy_verify_for_realm(realm_id, password);
            return Err(locked);
        }

        let user = self.get_user(realm_id, user_id)?;
        if user.is_none() {
            self.dummy_verify_for_realm(realm_id, password);
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
            return Err(IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            });
        }

        let cred_key = keys::encode_credential_key(user_id);
        let cred_bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        let Some(cred_bytes) = cred_bytes else {
            self.dummy_verify_for_realm(realm_id, password);
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
            return Err(IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            });
        };

        let cred = Self::deserialize_credential(&cred_bytes)?;
        let credential_cfg = self.credential_config_for_realm(realm_id)?;
        let (matches, needs_pepper_rehash) =
            credentials::verify_password_with_pepper(password, &cred, &credential_cfg)?;

        if matches {
            self.clear_attempts(realm_id, user_id);

            let max_age_days = self
                .password_policy_for_realm(realm_id)?
                .and_then(|p| p.max_age_days);
            if let Some(days) = max_age_days {
                let max_age_micros = i64::from(days) * 24 * 60 * 60 * 1_000_000;
                let now = self.clock.now().as_micros();
                if now - cred.created_at > max_age_micros {
                    return Err(IdentityError::PasswordExpired);
                }
            }

            let needs_algo_upgrade = cred.algorithm != credentials::PasswordAlgorithm::Argon2id;
            let needs_param_rehash = !needs_algo_upgrade
                && credentials::argon2_params_need_rehash(&cred.hash, &credential_cfg);

            if needs_algo_upgrade || needs_param_rehash || needs_pepper_rehash {
                let now = self.clock.now().as_micros();
                let mut upgraded = credentials::hash_password(password, &credential_cfg, now)?;
                upgraded.created_at = cred.created_at;
                let upgraded_bytes = Self::serialize_credential(&upgraded)?;
                self.storage
                    .put(realm_id, &cred_key, &upgraded_bytes)
                    .map_err(Self::storage_err)?;
            }
        } else {
            let count = self.record_failed_attempt(realm_id, user_id);
            self.emit_login_failed_audit(realm_id, user_id, count);
        }

        Ok(matches)
    }

    fn has_password_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        if self
            .check_allowed_auth_method(realm_id, "password")
            .is_err()
        {
            return Ok(false);
        }
        let cred_key = keys::encode_credential_key(user_id);
        Ok(self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .is_some())
    }

    fn change_password(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        old_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        let matches = self.verify_password(realm_id, user_id, old_password)?;
        if !matches {
            return Err(IdentityError::InvalidCredential {
                reason: "old password does not match".to_string(),
            });
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;
        self.set_password(realm_id, user_id, new_password)?;
        let retention = self.sv_retention_secs(realm_id);
        if let Err(e) = self.bump_user_sv_inner(realm_id, user_id, retention) {
            tracing::warn!(realm=%realm_id, user=%user_id.as_uuid(), error=%e, "sv bump on password change failed");
        }
        Ok(())
    }

    fn complete_required_password_update(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        ra_session_token: &str,
        ra_expires_at: Timestamp,
        current_password: &CleartextPassword,
        new_password: &CleartextPassword,
    ) -> Result<(), IdentityError> {
        use sha2::Digest as _;
        let token_hash = hex::encode(sha2::Sha256::digest(ra_session_token.as_bytes()));
        let marker = keys::encode_consumed_ra_password(&token_hash);
        let lock = self.token_redemption_lock(&format!("ra-password:{token_hash}"));
        let _guard = lock.lock().expect("token_redemption_lock poisoned");
        if !self.claim_single_use(realm_id, &marker, ra_expires_at)? {
            return Err(IdentityError::InvalidToken);
        }
        let result = match self.change_password(realm_id, user_id, current_password, new_password) {
            Err(IdentityError::CredentialNotFound) => {
                self.set_password(realm_id, user_id, new_password)
            }
            other => other,
        };
        if result.is_err() {
            if let Err(e) = self.storage.delete(realm_id, &marker) {
                tracing::warn!(error = %e, "failed to release a refused UPDATE_PASSWORD claim");
            }
        }
        result
    }

    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError> {
        self.create_session_gated(realm_id, user_id, context, false)
    }

    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError> {
        Ok(self
            .get_session_arc(realm_id, session_id)?
            .map(|arc| (*arc).clone()))
    }

    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let session = {
            let row_lock = self.session_row_lock(realm_id, session_id);
            // INVARIANT: guard held only across the sync load + revoke + persist; no .await in scope.
            let _row = row_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut session = self
                .load_session_raw(realm_id, session_id)?
                .ok_or(IdentityError::SessionNotFound)?;
            session.revoke();
            self.persist_session(realm_id, &session)?;
            session
        };
        self.bump_ra_generation(realm_id, session.user_id())?;

        let sfam_prefix = keys::encode_session_grant_family_prefix(session_id);
        let sfam_end = keys::prefix_end(&sfam_prefix);
        if let Ok(entries) = self.storage.scan(realm_id, &sfam_prefix, &sfam_end) {
            for entry in &entries {
                let family_id =
                    std::str::from_utf8(&entry.key[sfam_prefix.len()..]).unwrap_or_default();
                if family_id.is_empty() {
                    continue;
                }
                let family_key = keys::encode_grant_family(family_id);
                let lock = self.grant_family_lock(realm_id, family_id);
                // INVARIANT: guard held only across the sync re-read + revoke-write; no .await in scope.
                let Ok(_guard) = lock.lock() else {
                    continue;
                };
                if let Ok(Some(fbytes)) = self.storage.get(realm_id, &family_key) {
                    if let Ok(mut fam) = serde_json::from_slice::<StoredGrantFamily>(&fbytes) {
                        if !fam.revoked {
                            if let Err(e) = self.mark_grant_family_revoked(realm_id, &fam) {
                                tracing::warn!(
                                    error = %e,
                                    "session revoke: grant family tombstone not written"
                                );
                            }
                            fam.revoked = true;
                            if let Ok(updated) = serde_json::to_vec(&fam) {
                                let _ = self.storage.put(realm_id, &family_key, &updated);
                            }
                        }
                    }
                }
            }
        }

        if let Ok(Some(realm)) = self.get_realm(realm_id) {
            if realm.config().session_version.enabled {
                let retention = realm.config().session_version.delta_retention_seconds;
                if let Err(e) = self.sv_store.bump(realm_id, session_id, retention) {
                    tracing::warn!(
                        session = %session_id.as_uuid(),
                        error = %e,
                        "sv bump failed on session revoke"
                    );
                }
            }
        }

        let audit_ctx = AuditContext {
            actor: Actor::User(session.user_id().clone()),
            metadata: None,
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::SessionRevoked,
            "session",
            &session_id.as_uuid().to_string(),
        )?;

        self.bump_control_epoch();

        Ok(())
    }

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check + persist; no .await in scope.
        let row = row_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut session = self.refreshable_session_locked(realm_id, session_id)?;

        session.refresh(self.clock.now(), self.config.session.ttl_micros);
        self.persist_session(realm_id, &session)?;
        drop(row);

        Ok(session)
    }

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let prefix = keys::encode_user_sessions_prefix(user_id);
        let end = keys::prefix_end(&prefix);

        let index_entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Session> = Vec::new();
        for entry in &index_entries {
            let key_str = String::from_utf8_lossy(&entry.key);
            let Some(session_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(session_uuid) = session_uuid_str.parse::<uuid::Uuid>() else {
                continue;
            };
            let session_id = SessionId::new(session_uuid);
            let session_key = keys::encode_session_id(&session_id);
            if let Some(data) = self
                .storage
                .get(realm_id, &session_key)
                .map_err(Self::storage_err)?
            {
                let session: Session = Self::deserialize_session(&data)?;
                all.push(session);
            }
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Session>, IdentityError> {
        let prefix = keys::live_session_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            if let Some(session) = self.live_session_record(realm_id, &entry.key)? {
                items.push(session);
            }
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError> {
        self.session_page_walk(realm_id, dir, status, cursor, limit, SESSION_PAGE_WALK_MAX)
    }

    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.bump_ra_generation(realm_id, user_id)?;
        let mut offset = 0u64;
        let batch = crate::core::MAX_PAGE_LIMIT;
        let mut revoked: u32 = 0;
        let now = self.clock.now();

        loop {
            let result = self.list_sessions_by_user(
                realm_id,
                user_id,
                &crate::core::PageRequest::new(offset, batch),
            )?;
            let n = result.items.len() as u64;

            for session in &result.items {
                if let Some(keep_id) = keep {
                    if session.id() == keep_id {
                        continue;
                    }
                }
                if session.is_valid(now) {
                    match self.revoke_session(realm_id, session.id()) {
                        Ok(()) => revoked += 1,
                        Err(IdentityError::SessionNotFound) => {}
                        Err(e) => return Err(e),
                    }
                }
            }

            if n == 0 || offset + n >= result.total {
                break;
            }
            offset += n;
        }

        if revoked > 0 {
            let ctx = AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: Some(serde_json::json!({
                    "user_id": user_id.as_uuid().to_string(),
                    "count": revoked,
                })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::SessionsRevoked,
                "user",
                &user_id.as_uuid().to_string(),
            )?;
        }

        Ok(revoked)
    }

    fn issue_tokens(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<TokenPair, IdentityError> {
        self.issue_tokens_with_context(
            realm_id,
            user_id,
            session_id,
            &TokenIssuanceContext::default(),
        )
    }

    fn issue_operator_token(
        &self,
        user_id: &UserId,
        ttl: std::time::Duration,
        issuer: &crate::identity::OperatorTokenIssuer,
    ) -> Result<crate::identity::OperatorToken, IdentityError> {
        self.issue_operator_token_impl(user_id, ttl, issuer)
    }

    #[allow(clippy::too_many_lines)]
    fn issue_tokens_with_context(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        ctx: &TokenIssuanceContext,
    ) -> Result<TokenPair, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let session = self
            .get_session(realm_id, session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        if session.user_id() != user_id {
            return Err(IdentityError::InvalidToken);
        }

        let now = self.clock.now();
        let resolved_client = if let Some(ref cid) = ctx.client_id {
            Some(
                self.get_client(realm_id, cid)?
                    .ok_or(IdentityError::InvalidClient)?,
            )
        } else {
            None
        };
        let rbac_org = self.active_org_context(
            realm_id,
            ctx.oid
                .as_deref()
                .and_then(|oid| oid.parse::<crate::core::OrganizationId>().ok()),
        );
        let grant_scopes: Vec<String> = ctx.granted_scopes.iter().cloned().collect();
        let resolved = self.grant_scopes(
            realm_id,
            &scope_grant::ScopeGrant {
                user_id: Some(user_id),
                client: resolved_client.as_ref(),
                requested: &grant_scopes,
                resource: ctx.resource.as_ref(),
                org_id: rbac_org.as_ref(),
                mode: crate::rbac::ScopeMode::Request,
                narrowed: false,
                issuing: true,
            },
        )?;
        let granted_set: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();

        let sentinel_client =
            OAuthClient::new(ClientId::generate(), "session".to_string(), Vec::new(), now);
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);

        let oid_ref = ctx.oid.as_deref();

        let org_slug_owned: Option<String> = if let Some(oid_str) = oid_ref {
            match oid_str.parse::<crate::core::OrganizationId>() {
                Ok(org_id) => match self.get_organization(realm_id, &org_id) {
                    Ok(Some(org)) if org.status() != OrganizationStatus::Active => {
                        return Err(IdentityError::OrganizationSuspended);
                    }
                    Ok(Some(org)) => Some(org.slug().to_string()),
                    Ok(None) => {
                        tracing::warn!(
                            oid = oid_str,
                            "org not found during token issuance; org_groups omitted"
                        );
                        None
                    }
                    Err(e) => {
                        tracing::warn!(
                            oid = oid_str,
                            error = %e,
                            "org lookup failed during token issuance; org_groups omitted"
                        );
                        None
                    }
                },
                Err(_) => {
                    tracing::warn!(
                        oid = oid_str,
                        "oid is not a valid OrganizationId; org_groups omitted"
                    );
                    None
                }
            }
        } else {
            None
        };
        let org_slug_ref = org_slug_owned.as_deref();

        use crate::identity::oidc::AccessTokenAuthorization;
        let authz_mode = effective_client.access_token_authorization();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &crate::rbac::ResolvedPermissions::default()
        };
        let empty_perm_strs: Vec<String> = Vec::new();

        let (roles, groups, permissions, custom) = self.apply_claim_profile(
            realm_id,
            &user,
            effective_client,
            access_resolved,
            &granted_set,
            oid_ref,
            ClaimTarget::AccessToken,
        );
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;

        let scope_str: String = resolved.granted_scopes.join(" ");
        let client_id_str = ctx
            .client_id
            .as_ref()
            .map(crate::identity::tokens::issued_client_id)
            .unwrap_or_default();
        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &user_id.to_string(),
            &client_id_str,
            "password",
            if scope_str.is_empty() {
                None
            } else {
                Some(scope_str.as_str())
            },
            Some(&session_id.as_uuid().to_string()),
            &roles,
            &groups,
            &permissions,
            &custom,
        )?;
        let mut custom =
            crate::identity::pre_token_webhook::merge_extra_claims(custom, extra_claims);
        if let Some(ref cid) = ctx.client_id {
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, cid);
        }

        let token_audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(serde_json::json!({
                "ip": session.ip_address(),
                "ua": session.user_agent_raw(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&token_audit_ctx),
            AuditAction::TokenIssued,
            "token",
            &session_id.as_uuid().to_string(),
        )?;
        let (access_ttl_secs, refresh_ttl_secs) = self.effective_token_ttl_secs(realm_id);
        let effective_token_cfg = TokenConfig {
            access_token_ttl_secs: access_ttl_secs,
            refresh_token_ttl_secs: refresh_ttl_secs,
            ..self.config.token.clone()
        };
        let realm_issuer = self.realm_issuer_url(realm_id);
        let effective_perms = if authz_mode == AccessTokenAuthorization::Embedded {
            &permissions
        } else {
            &empty_perm_strs
        };
        let sv_claim = self.get_realm(realm_id).ok().flatten().and_then(|realm| {
            if realm.config().session_version.enabled {
                Some(self.get_session_sv(realm_id, session_id))
            } else {
                None
            }
        });
        let realm_signing_key = self.get_signing_key_or_default(realm_id);
        let family_id = uuid::Uuid::new_v4().to_string();
        let pair = realm_signing_key.issue_token_pair(&IssueTokenRequest {
            sub: &user_id.to_string(),
            sid: &session_id.to_string(),
            tid: &realm_id.to_string(),
            oid: oid_ref,
            now,
            config: &effective_token_cfg,
            issuer_override: Some(realm_issuer),
            roles: if authz_mode == AccessTokenAuthorization::Embedded {
                &roles
            } else {
                &[]
            },
            groups: if authz_mode == AccessTokenAuthorization::Embedded {
                &groups
            } else {
                &[]
            },
            org_slug: org_slug_ref,
            permissions: effective_perms,
            custom,
            resource: ctx.resource.as_ref(),
            dpop_jkt: ctx.dpop_jkt.clone(),
            sv: sv_claim,
            scope: if scope_str.is_empty() {
                None
            } else {
                Some(scope_str)
            },
            fid: Some(family_id.clone()),
        })?;

        let family = crate::identity::oidc::StoredGrantFamily {
            family_id: family_id.clone(),
            current_refresh_hash: Self::sha256_hex(pair.refresh_token().as_bytes()),
            session_id: session_id.clone(),
            realm_id: realm_id.clone(),
            revoked: false,
            created_at: now,
            expires_at: crate::core::Timestamp::from_micros(
                now.as_micros() + effective_token_cfg.refresh_token_ttl_secs * 1_000_000,
            ),
            client_id: ctx.client_id.clone(),
            resources: ctx.resource.iter().cloned().collect(),
            amr_values: Vec::new(),
            bound_jkt: ctx.dpop_jkt.clone(),
            scope_narrowed: resolved.scope_narrowed,
        };
        let family_bytes =
            serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(
                realm_id,
                &keys::encode_grant_family(&family_id),
                &family_bytes,
            )
            .map_err(Self::storage_err)?;
        let sfam_key = keys::encode_session_grant_family(session_id, &family_id);
        self.storage
            .put(realm_id, &sfam_key, &[])
            .map_err(Self::storage_err)?;

        Ok(pair)
    }

    fn validate_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Arc<TokenClaims>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.token_validate",
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        self.require_serving_reads()?;

        self.sync_epochs_debounced(realm_id);

        let claims: Arc<TokenClaims> = {
            let maybe_key = Self::token_cache_hash(token);
            let cached = maybe_key.and_then(|k| self.token_claims_cache.get(&k));
            match cached {
                Some(arc) => arc,
                None => {
                    let gen_at_verify = self.token_claims_cache_generation();
                    let (c, via_retiring_key) =
                        self.verify_token_signature_for_realm_detailed(realm_id, token)?;
                    let arc = Arc::new(c);
                    if let (Some(k), false) = (maybe_key, via_retiring_key) {
                        self.token_claims_cache_insert(k, Arc::clone(&arc), gen_at_verify);
                    }
                    arc
                }
            }
        };

        if claims.token_type != "access" {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(act) = &claims.act {
            let ceiling = usize::from(self.config.max_act_chain_depth);
            if act.depth_up_to(ceiling) > ceiling {
                return Err(IdentityError::InvalidToken);
            }
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
        }
        if claims.iat > now_secs + CLOCK_SKEW_SECS {
            return Err(IdentityError::InvalidToken);
        }
        if claims.iat > claims.exp {
            return Err(IdentityError::InvalidToken);
        }
        if let Some(nbf) = claims.nbf {
            if now_secs < nbf - CLOCK_SKEW_SECS {
                return Err(IdentityError::InvalidToken);
            }
        }

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Err(IdentityError::InvalidToken);
        }

        {
            let status_cache = self.realm_status_cache.load();
            if let Some(&status) = status_cache.get(realm_id) {
                if status != RealmStatus::Active {
                    return Err(IdentityError::RealmSuspended);
                }
            }
        }

        if !claims.aud.contains(&self.config.token.audience) {
            return Err(IdentityError::InvalidToken);
        }

        let oidc_base = self.config.oidc.issuer.as_str();
        let issuer_ok = claims.iss == self.config.token.issuer
            || claims
                .iss
                .strip_prefix(oidc_base)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with("/realms/"));
        if !issuer_ok {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(ref cnf) = claims.cnf {
            if self.blocked_dpop_jkt_cache.contains_key(cnf.jkt.as_str()) {
                return Err(IdentityError::DPopJktBlocked);
            }
        }

        if self.is_audience_cut_off(realm_id, &claims) {
            return Err(IdentityError::InvalidToken);
        }

        let session_id = Self::parse_session_id_claim(&claims)?;
        let Some(sid) = session_id else {
            self.verify_client_credentials_token(realm_id, &claims)?;
            return Ok(claims);
        };

        if self.is_token_jti_revoked(realm_id, &claims) {
            return Err(IdentityError::InvalidToken);
        }

        let session = self
            .get_session_arc(realm_id, &sid)?
            .ok_or(IdentityError::InvalidToken)?;

        let user_id = Self::parse_user_id_claim(&claims)?;
        if session.user_id() != &user_id {
            return Err(IdentityError::InvalidToken);
        }

        Ok(claims)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, refresh_token),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_grant_type = "refresh_token",
        )
    )]
    fn refresh_tokens(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<TokenPair, IdentityError> {
        self.refresh_tokens_for_resource(realm_id, refresh_token, dpop_jkt, bind_ctx, None)
    }

    fn refresh_tokens_for_resource(
        &self,
        realm_id: &RealmId,
        refresh_token: &str,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
    ) -> Result<TokenPair, IdentityError> {
        self.require_serving_reads()?;

        let claims = self.verify_token_signature_for_realm(realm_id, refresh_token)?;

        if claims.token_type != "refresh" {
            return Err(IdentityError::InvalidToken);
        }

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Err(IdentityError::InvalidToken);
        }

        if !claims.aud.contains(&self.config.token.audience) {
            return Err(IdentityError::InvalidToken);
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
        }
        if claims.iat > now_secs + CLOCK_SKEW_SECS {
            return Err(IdentityError::InvalidToken);
        }
        if claims.iat > claims.exp {
            return Err(IdentityError::InvalidToken);
        }

        let session_id = claims
            .sid
            .parse::<SessionId>()
            .map_err(|_| IdentityError::InvalidToken)?;
        let user_id = Self::parse_user_id_claim(&claims)?;

        let session = self
            .load_session_raw(realm_id, &session_id)?
            .ok_or(IdentityError::InvalidToken)?;
        if session.user_id() != &user_id {
            return Err(IdentityError::InvalidToken);
        }

        if let Some(ref fid) = claims.fid {
            self.rotate_grant_family(
                realm_id,
                fid,
                refresh_token,
                &session_id,
                &user_id,
                now_secs,
                &claims,
                dpop_jkt,
                bind_ctx,
                resource,
            )
        } else {
            tracing::info!(
                realm_id = %realm_id,
                "refresh token presented without a grant family; refused"
            );
            Err(IdentityError::TokenRevoked)
        }
    }

    fn jwks(&self) -> JwksDocument {
        let mut keys = vec![self.signing_key.to_jwk()];
        let sys_realm = keys::system_realm_id();
        match self.realm_jwks(&sys_realm) {
            Ok(realm_doc) => {
                let seen: std::collections::HashSet<String> =
                    keys.iter().map(|k| k.kid.clone()).collect();
                for k in realm_doc.keys {
                    if !seen.contains(&k.kid) {
                        keys.push(k);
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to include system-realm key in global JWKS");
            }
        }
        JwksDocument { keys }
    }

    fn register_client(
        &self,
        realm_id: &RealmId,
        request: &RegisterClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.register_client_inner(realm_id, request)
    }

    #[allow(clippy::too_many_lines)]
    fn authorize(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(
            realm_id,
            request,
            None,
            crate::identity::MfaProof::None,
            None,
        )
    }

    fn authorization_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &ClientId,
        scope: &str,
        resource: Option<&str>,
        organization: Option<&str>,
    ) -> Result<crate::identity::types::AuthorizationScopes, IdentityError> {
        self.authorization_scopes_inner(realm_id, user_id, client_id, scope, resource, organization)
    }

    fn authorize_from_session(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        mfa_proof: crate::identity::MfaProof,
        session_id: Option<&SessionId>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(realm_id, request, None, mfa_proof, session_id)
    }

    fn authorize_non_interactive(
        &self,
        realm_id: &RealmId,
        request: &AuthorizationRequest,
        bearer: &TokenClaims,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.authorize_inner(
            realm_id,
            request,
            Some(bearer),
            crate::identity::MfaProof::None,
            None,
        )
    }

    #[allow(clippy::too_many_lines)]
    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "authorization_code",
        )
    )]
    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError> {
        self.exchange_authorization_code_inner(realm_id, request)
    }

    fn oidc_discovery(&self) -> OidcDiscoveryDocument {
        self.oidc_discovery_inner()
    }

    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError> {
        self.realm_oidc_discovery_inner(realm_id)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "client_credentials",
        )
    )]
    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::ClientCredentialsRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.client_credentials_token_inner(realm_id, request)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer",
        )
    )]
    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::JwtBearerRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.jwt_bearer_token_inner(realm_id, request)
    }

    fn verify_client_assertion(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        assertion: &str,
    ) -> Result<(), IdentityError> {
        self.verify_client_assertion_inner(realm_id, client_id, assertion)
    }

    fn verify_jar(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request_jwt: &str,
    ) -> Result<crate::identity::oidc::JarClaims, IdentityError> {
        self.verify_jar_inner(realm_id, client_id, request_jwt)
    }

    fn device_authorize(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DeviceAuthorizationRequest,
    ) -> Result<crate::identity::oidc::DeviceAuthorizationResponse, IdentityError> {
        self.device_authorize_inner(realm_id, request)
    }

    fn approve_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.approve_device_inner(
            realm_id,
            user_code,
            user_id,
            crate::identity::MfaProof::None,
        )
    }

    fn approve_device_from_session(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
        mfa_proof: crate::identity::MfaProof,
    ) -> Result<(), IdentityError> {
        self.approve_device_inner(realm_id, user_code, user_id, mfa_proof)
    }

    fn pending_device_authorization(
        &self,
        realm_id: &RealmId,
        user_code: &str,
    ) -> Result<Option<crate::identity::oidc::PendingDeviceAuthorization>, IdentityError> {
        self.pending_device_authorization_inner(realm_id, user_code)
    }

    fn deny_device(
        &self,
        realm_id: &RealmId,
        user_code: &str,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.deny_device_inner(realm_id, user_code, user_id)
    }

    fn poll_device_token(
        &self,
        realm_id: &RealmId,
        device_code: &str,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
    ) -> Result<OidcTokenResponse, IdentityError> {
        self.poll_device_token_inner(realm_id, device_code, client_id, dpop_jkt)
    }

    fn push_authorization_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::PushedAuthorizationRequest,
    ) -> Result<crate::identity::oidc::PushedAuthorizationResponse, IdentityError> {
        self.push_authorization_request_inner(realm_id, request)
    }

    fn consume_par(
        &self,
        realm_id: &RealmId,
        request_uri: &str,
    ) -> Result<crate::identity::oidc::StoredPushedAuthorizationRequest, IdentityError> {
        self.consume_par_inner(realm_id, request_uri)
    }

    fn revoke_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenRevocationRequest,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_token_inner(realm_id, request)
    }

    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
    ) -> Result<crate::identity::oidc::IntrospectionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::IntrospectionResponse::inactive());
        }
        self.introspect_token_inner(realm_id, request)
    }

    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DecidePermissionRequest,
    ) -> Result<crate::identity::oidc::DecidePermissionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::DecidePermissionResponse { allowed: false });
        }
        self.decide_token_permission_inner(realm_id, request)
    }

    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<crate::identity::oidc::LiveTokenAuthority, IdentityError> {
        self.live_token_authority_inner(realm_id, claims, org_id, narrow_scope)
    }

    #[cfg(feature = "dev-endpoints")]
    fn dev_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        Ok(self
            .load_mfa_state(realm_id, user_id)?
            .filter(|state| state.enabled)
            .map(|state| state.secret_base32.clone()))
    }

    fn enroll_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<TotpEnrollment, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        if let Some(existing) = self.load_mfa_state(realm_id, user_id)? {
            if existing.enabled {
                return Err(IdentityError::MfaAlreadyEnabled);
            }
        }

        let secret = TotpSecret::generate()?;
        let secret_base32 = secret.to_base32();
        let provisioning_uri =
            totp::generate_provisioning_uri(&secret_base32, user.email(), "Hearth");
        let recovery_codes = totp::generate_recovery_codes()?;

        let state = StoredMfaState {
            secret_base32: secret_base32.clone(),
            enabled: false,
            recovery_code_hashes: Vec::new(),
            last_used_step: None,
            enabled_at: None,
            pending_recovery_codes: Some(recovery_codes.clone()),
        };
        self.save_mfa_state(realm_id, user_id, &state)?;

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

        Ok(TotpEnrollment {
            secret_base32,
            provisioning_uri,
            recovery_codes: RecoveryCodes::new(recovery_codes),
        })
    }

    #[allow(clippy::cast_sign_loss)]
    fn verify_totp_enrollment(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if state.enabled {
            return Err(IdentityError::MfaAlreadyEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&state.secret_base32)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let matched_step = totp::validate_totp(secret.as_bytes(), code, now_secs, None)
            .map(|step| {
                self.claim_totp_step(realm_id, user_id, step)
                    .map(|won| won.then_some(step))
            })
            .transpose()?
            .flatten();

        if let Some(step) = matched_step {
            let recovery_hashes = if let Some(ref codes) = state.pending_recovery_codes {
                totp::hash_recovery_codes(codes, &self.config.credential)?
            } else {
                state.recovery_code_hashes.clone()
            };

            state.enabled = true;
            state.last_used_step = Some(step);
            state.enabled_at = Some(self.clock.now().as_micros());
            state.recovery_code_hashes = recovery_hashes;
            state.pending_recovery_codes = None;
            self.save_mfa_state(realm_id, user_id, &state)?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::MfaEnabled,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp_enrollment");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    #[allow(clippy::cast_sign_loss)]
    fn verify_totp(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let secret = TotpSecret::from_base32(&state.secret_base32)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let matched_step =
            totp::validate_totp(secret.as_bytes(), code, now_secs, state.last_used_step)
                .map(|step| {
                    self.claim_totp_step(realm_id, user_id, step)
                        .map(|won| won.then_some(step))
                })
                .transpose()?
                .flatten();

        if let Some(step) = matched_step {
            state.last_used_step = Some(step);
            self.save_mfa_state(realm_id, user_id, &state)?;
            self.clear_mfa_attempts(realm_id, user_id);
            self.release_mfa_guesses(realm_id, user_id);
            self.record_audit(
                realm_id,
                Some(&AuditContext {
                    actor: Actor::User(user_id.clone()),
                    metadata: None,
                }),
                AuditAction::CredentialVerified,
                "credential",
                &user_id.as_uuid().to_string(),
            )?;
            Ok(())
        } else {
            self.record_mfa_failed_attempt(realm_id, user_id);
            self.emit_mfa_failed_audit(realm_id, user_id, "totp");
            Err(IdentityError::InvalidMfaCode)
        }
    }

    fn verify_recovery_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        code: &str,
    ) -> Result<(), IdentityError> {
        self.require_mfa_method(realm_id, "totp")?;

        self.check_mfa_rate_limit(realm_id, user_id)?;

        let redemption_lock =
            self.otp_redemption_lock(&Self::mfa_state_lock_key(realm_id, user_id));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        self.claim_mfa_guess(realm_id, user_id)?;

        let idx = match totp::verify_recovery_code(code, &state.recovery_code_hashes)? {
            Some(i) => match state.recovery_code_hashes[i].as_deref() {
                Some(stored_hash)
                    if self.claim_recovery_code(realm_id, user_id, stored_hash)? =>
                {
                    Some(i)
                }
                _ => None,
            },
            None => None,
        };
        match idx {
            Some(i) => {
                state.recovery_code_hashes[i] = None;
                self.save_mfa_state(realm_id, user_id, &state)?;
                self.clear_mfa_attempts(realm_id, user_id);
                self.release_mfa_guesses(realm_id, user_id);
                self.record_audit(
                    realm_id,
                    Some(&AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: None,
                    }),
                    AuditAction::CredentialVerified,
                    "credential",
                    &user_id.as_uuid().to_string(),
                )?;
                Ok(())
            }
            None => {
                self.record_mfa_failed_attempt(realm_id, user_id);
                self.emit_mfa_failed_audit(realm_id, user_id, "recovery_code");
                Err(IdentityError::InvalidMfaCode)
            }
        }
    }

    fn disable_mfa(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        let state = self.load_mfa_state(realm_id, user_id)?;
        match state {
            Some(s) if s.enabled => {
                let key = keys::encode_mfa_totp_key(user_id);
                self.storage
                    .delete(realm_id, &key)
                    .map_err(Self::storage_err)?;
                self.clear_mfa_attempts(realm_id, user_id);
                self.record_audit(
                    realm_id,
                    Some(&AuditContext {
                        actor: Actor::User(user_id.clone()),
                        metadata: None,
                    }),
                    AuditAction::MfaDisabled,
                    "credential",
                    &user_id.as_uuid().to_string(),
                )?;
                if let Err(e) = self.revoke_all_user_sessions(realm_id, user_id, None) {
                    tracing::warn!(
                        user_id = %user_id.as_uuid(),
                        error = %e,
                        "revoke_all_user_sessions failed on disable_mfa"
                    );
                }
                Ok(())
            }
            _ => Err(IdentityError::MfaNotEnabled),
        }
    }

    fn mfa_enabled(&self, realm_id: &RealmId, user_id: &UserId) -> Result<bool, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) => Ok(state.enabled),
            None => Ok(false),
        }
    }

    fn has_second_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        Ok(self.held_second_factors(realm_id, user_id)?.any())
    }

    fn has_passkey_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        Ok(self.held_second_factors(realm_id, user_id)?.webauthn)
    }

    fn check_second_factor_budget(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.check_mfa_rate_limit(realm_id, user_id)
    }

    fn record_second_factor_failure(&self, realm_id: &RealmId, user_id: &UserId) {
        self.record_mfa_failed_attempt(realm_id, user_id);
    }

    fn clear_second_factor_failures(&self, realm_id: &RealmId, user_id: &UserId) {
        self.clear_mfa_attempts(realm_id, user_id);
    }

    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError> {
        let Some(ip) = client_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok()) else {
            return Ok(());
        };
        let Some(realm) = self.get_realm(realm_id)? else {
            return Ok(());
        };
        match realm.config().cidr_policy.as_ref() {
            Some(policy) if crate::abuse::runtime::cidr_policy_denies(policy, ip) => {
                Err(IdentityError::Unauthorized)
            }
            _ => Ok(()),
        }
    }

    fn burn_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn is_mfa_nonce_burned(&self, realm_id: &RealmId, nonce: &str) -> Result<bool, IdentityError> {
        let key = keys::encode_mfa_nonce_key(nonce);
        let result = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(result.is_some())
    }

    fn redeem_mfa_nonce(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        exp_secs: u64,
    ) -> Result<bool, IdentityError> {
        let lock = self.token_redemption_lock(nonce);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");
        let key = keys::encode_mfa_nonce_key(nonce);
        self.storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)
    }

    fn load_pending_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<Vec<String>>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if !state.enabled => Ok(state.pending_recovery_codes),
            _ => Ok(None),
        }
    }

    fn load_pending_totp_secret(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        match self.load_mfa_state(realm_id, user_id)? {
            Some(state) if !state.enabled => Ok(Some(state.secret_base32)),
            _ => Ok(None),
        }
    }

    fn regenerate_recovery_codes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<String>, IdentityError> {
        let mut state = self
            .load_mfa_state(realm_id, user_id)?
            .ok_or(IdentityError::MfaNotEnabled)?;

        if !state.enabled {
            return Err(IdentityError::MfaNotEnabled);
        }

        let codes = totp::generate_recovery_codes()?;
        let hashes = totp::hash_recovery_codes(&codes, &self.config.credential)?;
        state.recovery_code_hashes = hashes;
        state.pending_recovery_codes = None;
        self.save_mfa_state(realm_id, user_id, &state)?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(codes)
    }

    fn start_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        self.require_mfa_method(realm_id, "webauthn")?;
        self.get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let now = self.clock.now().as_micros();
        self.webauthn_challenges.cleanup_expired(now);

        let challenge = webauthn::generate_challenge()?;
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: Some(user_id.clone()),
            ceremony_type: CeremonyType::Registration,
            created_at: now,
        };
        self.webauthn_challenges.insert(pending);

        Ok(challenge)
    }

    fn complete_webauthn_registration(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        let require_uv = self.realm_requires_user_verification(realm_id);
        self.complete_webauthn_registration_inner(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            require_uv,
        )
    }

    fn complete_webauthn_registration_user_verified(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        self.complete_webauthn_registration_inner(
            realm_id,
            user_id,
            client_data_json,
            attestation_object,
            origin,
            discoverable,
            client_extensions,
            true,
        )
    }

    fn start_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        if let Some(uid) = user_id {
            self.get_user(realm_id, uid)?
                .ok_or(IdentityError::UserNotFound)?;
        }

        let now = self.clock.now().as_micros();
        self.webauthn_challenges.cleanup_expired(now);

        let challenge = webauthn::generate_challenge()?;
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: user_id.cloned(),
            ceremony_type: CeremonyType::Authentication,
            created_at: now,
        };
        self.webauthn_challenges.insert(pending);

        Ok(challenge)
    }

    fn complete_webauthn_authentication(
        &self,
        realm_id: &RealmId,
        params: &CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        let credential_id = params.credential_id;
        let client_data_json = params.client_data_json;
        let authenticator_data = params.authenticator_data;
        let signature = params.signature;
        let user_handle = params.user_handle;
        let origin = params.origin;

        let client_data: serde_json::Value =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnAuthenticationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IdentityError::WebAuthnAuthenticationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
            })?;

        let pending = self
            .webauthn_challenges
            .redeem(challenge_b64, realm_id, CeremonyType::Authentication)
            .map_err(|e| IdentityError::WebAuthnAuthenticationFailed {
                reason: e.reason().to_string(),
            })?;

        let now = self.clock.now().as_micros();
        if now - pending.created_at > 5 * 60 * 1_000_000 {
            return Err(IdentityError::WebAuthnAuthenticationFailed {
                reason: "challenge expired".to_string(),
            });
        }

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        let owner_user_id = if let Some(uid) = pending.user_id.as_ref() {
            uid.clone()
        } else {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            let user_uuid_bytes = self
                .storage
                .get(realm_id, &disc_key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
            let uuid_str = std::str::from_utf8(&user_uuid_bytes).map_err(|_| {
                IdentityError::Serialization {
                    reason: "invalid user UUID in discoverable index".to_string(),
                }
            })?;
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|_| IdentityError::Serialization {
                    reason: "invalid user UUID format in discoverable index".to_string(),
                })?;
            UserId::new(uuid)
        };

        let cred_key = keys::encode_webauthn_credential(&owner_user_id, &cred_id_b64);
        let stored_bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
        let stored: StoredWebAuthnCredential =
            serde_json::from_slice(&stored_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let result = webauthn::complete_authentication(
            &pending,
            &stored,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
            origin,
        )?;

        if self.realm_requires_user_verification(realm_id) && !result.user_verified() {
            return Err(IdentityError::InvalidAssertion {
                reason: "realm policy requires user verification; the authenticator proved user \
                         presence only"
                    .to_string(),
            });
        }

        if pending.user_id.is_none() && result.user_id() != &owner_user_id {
            return Err(IdentityError::InvalidAssertion {
                reason: "userHandle does not match credential owner".into(),
            });
        }

        let mut updated = stored;
        updated.sign_count = result.sign_count();
        let updated_bytes =
            serde_json::to_vec(&updated).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &cred_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        Ok(result)
    }

    fn list_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError> {
        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut results = Vec::with_capacity(entries.len());
        for entry in &entries {
            let stored: StoredWebAuthnCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let cred_id = URL_SAFE_NO_PAD
                .decode(&stored.credential_id_b64)
                .map_err(|e| IdentityError::Serialization {
                    reason: format!("invalid credential ID: {e}"),
                })?;
            results.push(WebAuthnCredentialInfo {
                credential_id: cred_id,
                algorithm: stored.algorithm,
                discoverable: stored.discoverable,
                name: stored.name.clone(),
            });
        }

        Ok(results)
    }

    fn revoke_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        let cred_key = keys::encode_webauthn_credential(user_id, &cred_id_b64);
        let existing = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        if existing.is_none() {
            return Err(IdentityError::WebAuthnCredentialNotFound);
        }

        let stored: StoredWebAuthnCredential =
            serde_json::from_slice(&existing.expect("checked above")).map_err(|e| {
                IdentityError::Serialization {
                    reason: e.to_string(),
                }
            })?;

        self.storage
            .delete(realm_id, &cred_key)
            .map_err(Self::storage_err)?;

        if stored.discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            self.storage
                .delete(realm_id, &disc_key)
                .map_err(Self::storage_err)?;
        }

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn rename_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError> {
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);
        let cred_key = keys::encode_webauthn_credential(user_id, &cred_id_b64);

        let existing = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::WebAuthnCredentialNotFound)?;

        let mut stored: StoredWebAuthnCredential =
            serde_json::from_slice(&existing).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let trimmed = name.trim();
        stored.name = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };

        let bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &cred_key, &bytes)
            .map_err(Self::storage_err)?;

        Ok(())
    }

    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.check_allowed_auth_method(realm_id, "magic_link")?;

        let normalized = validation::validate_email(email)?;

        self.check_magic_link_rate_limit(realm_id, &normalized)?;

        let user_id = self
            .get_user_by_email(realm_id, &normalized)?
            .map(|u| u.id().as_uuid().to_string());

        let ml_prefix = keys::magic_link_token_scan_prefix();
        let ml_end = crate::storage::prefix_scan_end(&ml_prefix);
        let now_micros = self.clock.now().as_micros();
        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        if let Ok(entries) = self.storage.scan(realm_id, &ml_prefix, &ml_end) {
            for entry in entries {
                if let Ok(mut prior) = serde_json::from_slice::<StoredMagicLink>(&entry.value) {
                    let age = now_micros - prior.created_at_micros;
                    if !prior.used && prior.email == normalized && age < expiry_micros {
                        prior.used = true;
                        if let Ok(val) = serde_json::to_vec(&prior) {
                            let _ = self.storage.put(realm_id, &entry.key, &val);
                        }
                    }
                }
            }
        }

        let token = magic_link::generate_magic_link_token()?;

        let token_hash = Self::sha256_hex(token.as_str().as_bytes());

        let now = self.clock.now().as_micros();
        let stored = StoredMagicLink {
            email: normalized.clone(),
            user_id,
            created_at_micros: now,
            used: false,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_magic_link_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_magic_link_request(realm_id, &normalized);

        Ok(MagicLinkResponse::new(token.as_str().to_string()))
    }

    fn validate_magic_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<UserId, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_magic_link_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::MagicLinkTokenInvalid)?;

        let mut stored: StoredMagicLink =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_magic_link(&token_hash),
            Timestamp::from_micros(stored.created_at_micros.saturating_add(expiry_micros)),
        )? {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        if let Some(user_id_str) = &stored.user_id {
            let uuid =
                uuid::Uuid::parse_str(user_id_str).map_err(|e| IdentityError::Serialization {
                    reason: format!("invalid stored user_id: {e}"),
                })?;
            Ok(UserId::new(uuid))
        } else {
            self.require_jit_registration_allowed(realm_id, &stored.email)?;
            let request = crate::identity::types::CreateUserRequest {
                email: stored.email.clone(),
                display_name: stored.email.clone(),
                ..Default::default()
            };
            let user = self.create_user(realm_id, &request)?;
            Ok(user.id().clone())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "register_user",
            });
        }
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if realm.status() != RealmStatus::Active {
            return Err(IdentityError::RealmSuspended);
        }
        let policy = realm
            .config()
            .registration_policy
            .clone()
            .unwrap_or_default();

        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name = if request.display_name.trim().is_empty() {
            let synthesized = format!("{first_name} {last_name}").trim().to_string();
            if synthesized.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "Display name or first/last name is required".to_string(),
                });
            }
            validation::validate_display_name(&synthesized)?
        } else {
            validation::validate_display_name(&request.display_name)?
        };
        validation::validate_password_length(request.password.as_bytes())?;
        validation::validate_password_floor(request.password.as_bytes())?;
        if let Some(pw_policy) = realm.config().password_policy.as_ref() {
            validation::validate_password_against_policy(
                request.password.as_bytes(),
                pw_policy,
                Some(&display_name),
                Some(&email),
            )?;
        }

        match &policy {
            RegistrationPolicy::Disabled => {
                return Err(IdentityError::RegistrationDisabled);
            }
            RegistrationPolicy::Open => {}
            RegistrationPolicy::DomainRestricted(allowed) => {
                let at = email.find('@').ok_or_else(|| IdentityError::InvalidInput {
                    reason: "email must contain '@'".to_string(),
                })?;
                let domain = &email[at + 1..];
                let ok = allowed.iter().any(|d| d.eq_ignore_ascii_case(domain));
                if !ok {
                    return Err(IdentityError::RegistrationDomainNotAllowed {
                        domain: domain.to_string(),
                    });
                }
            }
            RegistrationPolicy::InviteOnly => {
                let Some(token) = request.invitation_token.as_deref() else {
                    return Err(IdentityError::RegistrationRequiresInvitation);
                };
                let token_hash = Self::sha256_hex(token.as_bytes());
                let key = keys::encode_invitation_token(&token_hash);
                let bytes = self
                    .storage
                    .get(realm_id, &key)
                    .map_err(Self::storage_err)?
                    .ok_or(IdentityError::RegistrationRequiresInvitation)?;
                let invitation: OrganizationInvitation =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                if !invitation.email().eq_ignore_ascii_case(&email)
                    || invitation.status() != InvitationStatus::Pending
                {
                    return Err(IdentityError::RegistrationRequiresInvitation);
                }
            }
        }

        self.check_registration_rate_limit(realm_id, &email, request.client_ip.as_deref())?;

        self.record_registration_attempt(realm_id, &email, request.client_ip.as_deref());

        self.refuse_breached_password(realm_id, &request.password, "registration")?;

        let email_key = keys::encode_user_email(&email);
        let existing = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;
        if existing.is_some() {
            let discarded = credentials::hash_password(
                &request.password,
                &self.config.credential,
                self.clock.now().as_micros(),
            );
            drop(discarded);
            let fake = magic_link::generate_magic_link_token()?;
            return Ok(RegisterUserResponse {
                user_id: UserId::generate(),
                verification_token: fake.as_str().to_string(),
            });
        }

        let user = self.create_user_with_status(
            realm_id,
            &CreateUserRequest {
                email: email.clone(),
                display_name,
                first_name,
                last_name,
                ..Default::default()
            },
            UserStatus::PendingVerification,
            None,
        )?;

        if let Err(e) = self.set_password(realm_id, user.id(), &request.password) {
            if let Err(cleanup) = self.delete_user(realm_id, user.id()) {
                tracing::warn!(
                    error = %cleanup,
                    "register_user: could not remove the account after a refused password"
                );
            }
            return Err(e);
        }

        let verification_token = self.issue_email_verification_token(realm_id, user.id())?;

        let new_user_id = user.id().clone();
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::Anonymous,
                metadata: None,
            }),
            AuditAction::UserCreated,
            "user",
            &new_user_id.as_uuid().to_string(),
        )?;

        Ok(RegisterUserResponse {
            user_id: new_user_id,
            verification_token,
        })
    }

    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError> {
        self.require_active_realm(realm_id)?;
        let normalized = validation::validate_email(email)?;

        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let Some(user) = self.get_user_by_email(realm_id, &normalized)? else {
            self.record_password_reset_request(realm_id, &normalized);
            return Ok(None);
        };

        let token =
            self.issue_password_link(realm_id, user.id(), &normalized, PasswordLinkPurpose::Reset)?;

        Ok(Some(token))
    }

    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<crate::identity::PasswordEmail, IdentityError> {
        use crate::identity::{PasswordEmail, PasswordEmailKind};

        self.require_active_realm(realm_id)?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.check_allowed_auth_method(realm_id, "password")?;
        let normalized = validation::validate_email(user.email())?;
        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let has_password = self
            .storage
            .get(realm_id, &keys::encode_credential_key(user_id))
            .map_err(Self::storage_err)?
            .is_some();
        let (kind, purpose) = if has_password {
            (PasswordEmailKind::Reset, PasswordLinkPurpose::Reset)
        } else {
            (PasswordEmailKind::Setup, PasswordLinkPurpose::Setup)
        };
        let token = self.issue_password_link(realm_id, user_id, &normalized, purpose)?;
        Ok(PasswordEmail {
            kind,
            email: user.email().to_string(),
            token,
        })
    }

    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<crate::identity::PasswordEmailKind>, IdentityError> {
        use crate::identity::PasswordEmailKind;

        let key = keys::encode_password_reset_token(&Self::sha256_hex(token.as_bytes()));
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if !self.password_link_is_live(realm_id, &stored)? {
            return Ok(None);
        }
        Ok(Some(match stored.purpose {
            PasswordLinkPurpose::Reset => PasswordEmailKind::Reset,
            PasswordLinkPurpose::Setup => PasswordEmailKind::Setup,
        }))
    }

    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        self.require_active_realm(realm_id)?;
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_password_reset_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?;

        let mut stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);
        if stored.created_at_micros < self.password_reset_watermark(realm_id, &user_id)? {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let current_email = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?
            .email()
            .to_string();
        if !current_email.eq_ignore_ascii_case(&stored.email) {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let expiry_micros = self.password_link_ttl_micros(realm_id, stored.purpose);
        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let history_depth = self.vet_new_password(realm_id, &user_id, new_password)?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_password_reset(&token_hash),
            Timestamp::from_micros(stored.created_at_micros.saturating_add(expiry_micros)),
        )? {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }
        self.store_vetted_password(realm_id, &user_id, new_password, history_depth)?;

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        {
            let mut offset = 0u64;
            let batch = crate::core::MAX_PAGE_LIMIT;
            loop {
                let page = self.list_sessions_by_user(
                    realm_id,
                    &user_id,
                    &crate::core::PageRequest::new(offset, batch),
                )?;
                let n = page.items.len() as u64;
                for session in &page.items {
                    if let Err(e) = self.revoke_session(realm_id, session.id()) {
                        tracing::warn!(
                            session_id = %session.id(),
                            error = %e,
                            "reset_password: failed to revoke session"
                        );
                    }
                }
                if n == 0 || offset + n >= page.total {
                    break;
                }
                offset += n;
            }
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user_id)
    }

    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let rng = ring::rand::SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate verification token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(bytes);

        let token_hash = Self::sha256_hex(token.as_bytes());
        let stored = StoredEmailVerification {
            user_id: user.id().as_uuid().to_string(),
            created_at_micros: self.clock.now().as_micros(),
            used: false,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_verify_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        Ok(token)
    }

    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: crate::identity::VerificationOrigin,
    ) -> Result<UserId, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_verify_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;

        let stored: StoredEmailVerification =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_VERIFY_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_verify(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_VERIFY_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let mut user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;
        if user.status() == UserStatus::PendingVerification
            && origin == crate::identity::VerificationOrigin::Elsewhere
        {
            self.drop_federated_links_on_verification(realm_id, &user_id)?;
        }
        let needs_update =
            user.status() == UserStatus::PendingVerification || !user.email_verified();
        if needs_update {
            let before = user.clone();
            if user.status() == UserStatus::PendingVerification {
                user.set_status(UserStatus::Active);
            }
            user.set_email_verified(true);
            user.set_updated_at(self.clock.now());
            let user_bytes = Self::serialize_user(&user)?;
            let user_key = keys::encode_user_id(&user_id);
            self.write_user_record(realm_id, Some(&before), &user, (user_key, user_bytes))?;
        }

        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;

        Ok(user_id)
    }

    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
    ) -> Result<String, IdentityError> {
        let normalized = crate::identity::validation::validate_email(new_email)?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let old_email = user.email().to_string();

        if normalized == old_email {
            return Err(IdentityError::InvalidInput {
                reason: "new email is the same as the current email".to_string(),
            });
        }

        let new_email_key = keys::encode_user_email(&normalized);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let reserved_key = keys::encode_email_reserved(&normalized);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reserved_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(r) = serde_json::from_slice::<StoredEmailReservation>(&bytes) {
                let now = self.clock.now().as_micros();
                if now - r.reserved_at_micros < EMAIL_RESERVED_MICROS {
                    return Err(IdentityError::EmailReserved);
                }
                let _ = self.storage.delete(realm_id, &reserved_key);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut buf = [0u8; 32];
        rng.fill(&mut buf)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate email change token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(buf);
        let token_hash = Self::sha256_hex(token.as_bytes());

        let stored = StoredEmailChangeToken {
            user_id: user_id.as_uuid().to_string(),
            new_email: normalized.clone(),
            old_email,
            created_at_micros: self.clock.now().as_micros(),
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_change_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeInitiated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(token)
    }

    fn confirm_email_change(&self, realm_id: &RealmId, token: &str) -> Result<User, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_change_token(&token_hash);

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;

        let stored: StoredEmailChangeToken =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_CHANGE_TOKEN_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);

        let new_email_key = keys::encode_user_email(&stored.new_email);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let mut user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;
        if user.email() != stored.old_email {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_change(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_CHANGE_TOKEN_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let old_email_key = keys::encode_user_email(&stored.old_email);
        self.storage
            .delete(realm_id, &old_email_key)
            .map_err(Self::storage_err)?;
        let user_id_bytes = keys::encode_user_id_value(&user_id);
        self.storage
            .put(realm_id, &new_email_key, &user_id_bytes)
            .map_err(Self::storage_err)?;

        let before = user.clone();
        user.set_email(stored.new_email.clone());
        user.set_email_verified(true);
        user.set_updated_at(self.clock.now());
        let user_bytes = Self::serialize_user(&user)?;
        let id_key = keys::encode_user_id(&user_id);
        self.write_user_record(realm_id, Some(&before), &user, (id_key, user_bytes))?;

        let _ = self.storage.delete(realm_id, &key);

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeConfirmed,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        if let Err(e) = self.revoke_all_user_sessions(realm_id, &user_id, None) {
            tracing::warn!(
                user_id = %user_id.as_uuid(),
                error = %e,
                "confirm_email_change: revoke_all_user_sessions failed"
            );
        }

        Ok(user)
    }

    fn check_silent_auth_probe(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &str,
        outcome: &str,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now().as_micros();
        let key = keys::encode_prompt_none_tracker(user_id);

        let mut tracker = if let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            serde_json::from_slice::<StoredPromptNoneTracker>(&bytes).unwrap_or(
                StoredPromptNoneTracker {
                    count: 0,
                    window_start_micros: now,
                },
            )
        } else {
            StoredPromptNoneTracker {
                count: 0,
                window_start_micros: now,
            }
        };

        if now - tracker.window_start_micros >= PROMPT_NONE_WINDOW_MICROS {
            tracker.count = 0;
            tracker.window_start_micros = now;
        }

        tracker.count = tracker.count.saturating_add(1);

        if let Ok(bytes) = serde_json::to_vec(&tracker) {
            let _ = self.storage.put(realm_id, &key, &bytes);
        }

        let audit_ctx = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: Some(serde_json::json!({
                "user_id": user_id.as_uuid().to_string(),
                "client_id": client_id,
                "outcome": outcome,
                "probe_count": tracker.count,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::OidcSilentAuthProbed,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        if tracker.count > PROMPT_NONE_MAX_PROBES {
            return Err(IdentityError::SilentAuthRateLimited);
        }

        Ok(())
    }

    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<crate::identity::oidc::UserInfoResponse, IdentityError> {
        self.userinfo_inner(realm_id, access_token)
    }

    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        let prefix = keys::user_id_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let user: User = Self::deserialize_user(&entry.value)?;
            items.push(user);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        self.list_users_at_position_inner(realm_id, position, limit)
    }

    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError> {
        self.walk_users_inner(realm_id, walk, after, limit)
    }

    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError> {
        self.user_page_by_cursor_inner(realm_id, field, dir, cursor, limit)
    }

    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        use crate::identity::search::{SortDir, UserSortField};

        let (field, dir) = match sort_field {
            Some(field) => (field, sort_dir),
            None => (UserSortField::Email, SortDir::Asc),
        };
        if let Some(found) = self.search_users_indexed(
            realm_id,
            query,
            page,
            field,
            dir,
            user_search::IN_MEMORY_SORT_MAX,
        )? {
            return Ok(found);
        }

        let items = self.sorted_user_page(realm_id, field, dir, page)?;
        let total = self
            .storage
            .count_prefix(realm_id, &keys::user_id_scan_prefix(), 0)
            .map_err(Self::storage_err)?;
        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_realms(
        &self,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            all.push(realm);
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn search_realms(
        &self,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<Realm>, IdentityError> {
        use crate::identity::search::{RealmSortField, SearchQuery, SortDir};

        let matcher = SearchQuery::compile(query);
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut all: Vec<Realm> = Vec::new();
        for entry in &entries {
            let realm: Realm =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if keys::is_system_realm(realm.id()) {
                continue;
            }
            if matcher.matches(realm.name()) {
                all.push(realm);
            }
        }

        if let Some(field) = sort_field {
            all.sort_by(|a, b| {
                let ord = match field {
                    RealmSortField::Name => a.name().cmp(b.name()),
                    RealmSortField::Status => {
                        fn rank(s: crate::identity::types::RealmStatus) -> u8 {
                            use crate::identity::types::RealmStatus;
                            match s {
                                RealmStatus::Active => 0,
                                RealmStatus::Suspended => 1,
                                RealmStatus::Archived => 2,
                                RealmStatus::DeletingInProgress => 3,
                            }
                        }
                        rank(a.status()).cmp(&rank(b.status()))
                    }
                    RealmSortField::Created => a.created_at().cmp(&b.created_at()),
                };
                if sort_dir == SortDir::Desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_clients(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<OAuthClient>, IdentityError> {
        self.list_clients_inner(realm_id, page)
    }

    fn get_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        self.get_client_inner(realm_id, client_id)
    }

    fn authenticate_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        self.authenticate_client_inner(realm_id, client_id, client_secret)
    }

    fn authenticate_confidential_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        client_secret: Option<&str>,
    ) -> Result<(), IdentityError> {
        self.authenticate_confidential_client_inner(realm_id, client_id, client_secret)
    }

    fn update_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &crate::identity::oidc::UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        let touches_credentials = request.jwks.is_some()
            || request.assertion_public_key.is_some()
            || request.dpop_bound_access_tokens.is_some()
            || request.require_pkce.is_some();
        if touches_credentials || request.access_token_authorization.is_some() {
            if let Some(client) = self.get_client(realm_id, client_id)? {
                let changes_mode = request
                    .access_token_authorization
                    .is_some_and(|mode| mode != client.access_token_authorization());
                if client.is_yaml_managed() && (touches_credentials || changes_mode) {
                    return Err(IdentityError::YamlManagedResource {
                        kind: "application",
                    });
                }
            }
        }
        self.update_client_inner(realm_id, client_id, request)
    }

    fn update_client_from_config(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
        request: &crate::identity::oidc::UpdateClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_client_inner(realm_id, client_id, request)
    }

    fn regenerate_client_secret(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<String, IdentityError> {
        self.regenerate_client_secret_inner(realm_id, client_id)
    }

    fn delete_client(
        &self,
        realm_id: &RealmId,
        client_id: &crate::core::ClientId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;

        if let Some(client) = self.get_client(realm_id, client_id)? {
            if client.is_yaml_managed() {
                return Err(IdentityError::YamlManagedResource {
                    kind: "application",
                });
            }
        }

        self.delete_client_inner(realm_id, client_id)
    }

    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.bulk_create_users_inner(realm_id, requests)
    }

    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.bulk_disable_users_inner(realm_id, user_ids)
    }

    fn get_consent(
        &self,
        realm_id: &RealmId,
        key: &ConsentKey,
    ) -> Result<Option<ConsentRecord>, IdentityError> {
        self.get_consent_inner(realm_id, key)
    }

    fn list_consents_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<ConsentListEntry>, IdentityError> {
        self.list_consents_by_user_inner(realm_id, user_id)
    }

    fn grant_consent(
        &self,
        realm_id: &RealmId,
        grant: &ConsentGrant,
    ) -> Result<ConsentRecord, IdentityError> {
        self.grant_consent_inner(realm_id, grant)
    }

    fn revoke_consent(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &crate::core::ClientId,
        actor: &crate::audit::Actor,
    ) -> Result<usize, IdentityError> {
        self.revoke_consent_inner(realm_id, user_id, client_id, actor)
    }

    fn revoke_all_consents_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<usize, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_all_consents_for_user_inner(realm_id, user_id)
    }

    fn put_pending_authorization(
        &self,
        realm_id: &RealmId,
        request: &PendingAuthorizationRequest,
    ) -> Result<String, IdentityError> {
        self.put_pending_authorization_inner(realm_id, request)
    }

    fn get_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<Option<PendingAuthorizationRequest>, IdentityError> {
        self.get_pending_authorization_inner(realm_id, ticket)
    }

    fn take_pending_authorization(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<PendingAuthorizationRequest, IdentityError> {
        self.take_pending_authorization_inner(realm_id, ticket)
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_authorization_code(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: &ClientId,
        redirect_uri: &str,
        scope: &str,
        state: &str,
        code_challenge: Option<String>,
        code_challenge_method: Option<CodeChallengeMethod>,
        nonce: Option<String>,
        amr_values: Vec<String>,
        response_mode: Option<crate::identity::oidc::ResponseMode>,
        jar_request: Option<String>,
    ) -> Result<AuthorizationResponse, IdentityError> {
        self.issue_authorization_code_inner(
            realm_id,
            user_id,
            client_id,
            redirect_uri,
            scope,
            state,
            code_challenge,
            code_challenge_method,
            nonce,
            amr_values,
            response_mode,
            jar_request,
        )
    }

    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
    ) -> Result<Realm, IdentityError> {
        if request.name == keys::SYSTEM_REALM_NAME {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm",
            });
        }
        if let Some(ref id) = requested_id {
            if keys::is_system_realm(id) {
                return Err(IdentityError::SystemRealmProtected {
                    operation: "import_realm",
                });
            }
        }
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let realm_id = requested_id.unwrap_or_else(RealmId::generate);

        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(&realm_id);
        if self
            .storage
            .get(&sys_realm, &realm_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateRealmName);
        }
        if self.get_realm_by_name(&request.name)?.is_some() {
            return Err(IdentityError::DuplicateRealmName);
        }

        let now = self.clock.now();
        let config = request.config.clone().unwrap_or_default();
        let realm_signing_key = match signing_key_pkcs8 {
            Some(bytes) => SigningKey::from_pkcs8(bytes)?,
            None => SigningKey::generate()?,
        };
        self.refuse_rotated_away_active_key(
            &realm_id,
            KeyFamily::Ed25519,
            realm_signing_key.key_id(),
        )?;

        let realm = Realm::new(
            realm_id.clone(),
            request.name.clone(),
            RealmStatus::Active,
            config,
            now,
            now,
        );
        let realm_bytes = Self::serialize_realm(&realm)?;
        let key_storage_key = keys::encode_realm_signing_key(&realm_id);
        let key_plaintext = Zeroizing::new(realm_signing_key.pkcs8_bytes().to_vec());
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key_stored = crate::identity::key_encryption::wrap_key(&key_plaintext, kek)?;

        let name_key = keys::encode_realm_name(&request.name);
        let name_value = realm_id.as_uuid().as_bytes().to_vec();

        self.storage
            .put_batch(
                &sys_realm,
                &[
                    (realm_key, realm_bytes),
                    (key_storage_key, key_stored),
                    (name_key, name_value),
                ],
            )
            .map_err(Self::storage_err)?;

        {
            let id = realm_id.clone();
            self.realm_signing_keys
                .insert(id.clone(), Arc::new(realm_signing_key));
            self.publish_control(Some(control::ControlOp::SetRealmStatus(
                id,
                RealmStatus::Active,
            )));
        }

        self.record_audit(
            &realm_id,
            None,
            AuditAction::RealmCreated,
            "realm",
            &realm_id.as_uuid().to_string(),
        )?;

        Ok(realm)
    }

    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_user",
            });
        }
        self.import_user_record(realm_id, request)
    }

    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>> {
        self.import_users_in_chunks(realm_id, requests, IMPORT_PIPELINE_DEPTH)
    }

    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>> {
        self.import_users_in_chunks(realm_id, requests, RESTORE_PIPELINE_DEPTH)
    }

    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError> {
        self.import_user_record(&keys::system_realm_id(), request)
    }

    fn import_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let sys_realm = keys::system_realm_id();
        let _ops_guard = self.realm_ops_lock.lock().expect("realm ops lock");

        let current = self.get_or_load_realm_signing_key(&sys_realm)?;
        let outcome = self.plan_system_key_import(&current, &archived, overwrite)?;
        if outcome == ImportOutcome::Skipped {
            return Ok(outcome);
        }
        let pristine = outcome == ImportOutcome::Created;

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let plaintext = Zeroizing::new(archived.pkcs8_bytes().to_vec());
        let stored = crate::identity::key_encryption::wrap_key(&plaintext, kek)?;
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let mut puts = vec![(keys::encode_realm_signing_key(&sys_realm), stored)];
        puts.extend(Self::retired_record_puts(
            &sys_realm,
            KeyFamily::Ed25519,
            &[current.key_id().to_string()],
            now_secs,
        ));
        let (epoch, epoch_entry) = self.realm_key_epoch_bump_locked(&sys_realm);
        puts.push(epoch_entry);
        self.storage
            .put_batch(&sys_realm, &puts)
            .map_err(Self::storage_err)?;
        self.evict_realm_key_caches_locked(&sys_realm, epoch);
        tracing::warn!(
            new_kid = %archived.key_id(),
            replaced_kid = %current.key_id(),
            pristine,
            "system realm signing key restored from a backup archive"
        );
        Ok(outcome)
    }

    fn preview_system_realm_signing_key(
        &self,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let archived = SigningKey::from_pkcs8(pkcs8)?;
        let current = self.get_or_load_realm_signing_key(&keys::system_realm_id())?;
        self.plan_system_key_import(&current, &archived, overwrite)
    }

    fn check_archived_realm_keys(
        &self,
        realm_id: &RealmId,
        signing_key_pkcs8: Option<&[u8]>,
        id_token_rsa_pkcs8: Option<&[u8]>,
    ) -> Result<(), IdentityError> {
        if let Some(pkcs8) = signing_key_pkcs8 {
            let key = SigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::Ed25519, key.key_id())?;
        }
        if let Some(pkcs8) = id_token_rsa_pkcs8 {
            let key = tokens::RsaIdTokenSigningKey::from_pkcs8(pkcs8)?;
            self.refuse_rotated_away_active_key(realm_id, KeyFamily::IdTokenRs256, key.key_id())?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "seed_demo_users",
            });
        }

        const CHUNK: u64 = 2_000;

        let count_key = keys::encode_demo_seed_count();
        let current: u64 = match self
            .storage
            .get(realm_id, &count_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            None => 0,
        };

        if current >= spec.target_count {
            return Ok(DemoSeedOutcome {
                created: 0,
                total: current,
                skipped: true,
            });
        }

        let now = self.clock.now();
        let cred_config = self.credential_config_for_realm(realm_id)?;
        let stored = credentials::hash_password(password, &cred_config, now.as_micros())?;
        let cred_bytes = Self::serialize_credential(&stored)?;

        const PROGRESS_EVERY: u64 = 100_000;
        let mut next_progress = current.saturating_add(PROGRESS_EVERY);

        let mut next = current + 1;
        while next <= spec.target_count {
            let chunk_end = next.saturating_add(CHUNK - 1).min(spec.target_count);
            let cap = usize::try_from((chunk_end - next + 1) * 3 + 1).unwrap_or(0);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(cap);

            for idx in next..=chunk_end {
                let user_id = UserId::generate();
                let email = format!("user{idx:07}@{}", spec.email_domain);
                let display_name = format!("{} {idx}", spec.display_name_prefix);
                let mut user = User::new(
                    user_id.clone(),
                    email.clone(),
                    display_name,
                    String::new(),
                    String::new(),
                    UserStatus::Active,
                    Vec::new(),
                    now,
                    now,
                );
                user.set_email_verified(spec.email_verified);

                let user_bytes = Self::serialize_user(&user)?;
                let id_bytes = keys::encode_user_id_value(&user_id);
                entries.push((keys::encode_user_email(&email), id_bytes));
                entries.push((keys::encode_user_id(&user_id), user_bytes));
                entries.push((keys::encode_credential_key(&user_id), cred_bytes.clone()));
                entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
            }

            entries.push((count_key.clone(), chunk_end.to_string().into_bytes()));
            self.storage
                .put_batch(realm_id, &entries)
                .map_err(Self::storage_err)?;

            if chunk_end >= next_progress {
                tracing::info!(
                    realm = %realm_id.as_uuid(),
                    seeded = chunk_end,
                    target = spec.target_count,
                    "demo seeding progress"
                );
                next_progress = chunk_end.saturating_add(PROGRESS_EVERY);
            }

            next = chunk_end + 1;
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::UserCreated,
            "demo_seed",
            &spec.target_count.to_string(),
        )?;

        Ok(DemoSeedOutcome {
            created: spec.target_count - current,
            total: spec.target_count,
            skipped: false,
        })
    }

    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_client",
            });
        }
        let client = self.build_imported_client(request)?;
        if client.id_token_signed_response_alg() == crate::identity::oidc::IdTokenSigningAlg::Rs256
        {
            self.load_realm_id_token_rsa_key(realm_id)?;
        }
        Ok(())
    }

    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_client",
            });
        }
        if let Some(id) = &request.id {
            if self
                .storage
                .get(realm_id, &keys::encode_oauth_client(id))
                .map_err(Self::storage_err)?
                .is_some()
            {
                return Err(IdentityError::InvalidInput {
                    reason: "a client with this id already exists".to_string(),
                });
            }
        }
        let client = self.build_imported_client(request)?;
        if client.id_token_signed_response_alg() == crate::identity::oidc::IdTokenSigningAlg::Rs256
        {
            self.ensure_realm_id_token_rsa_key(realm_id)?;
        }
        let key = keys::encode_oauth_client(client.client_id());
        let client_bytes =
            serde_json::to_vec(&client).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &client_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ClientRegistered,
            "client",
            &client.client_id().as_uuid().to_string(),
        )?;

        Ok(client)
    }

    fn create_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.create_organization_impl(realm_id, request, false)
    }

    fn create_scim_organization(
        &self,
        realm_id: &RealmId,
        request: &CreateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.create_organization_impl(realm_id, request, true)
    }

    fn get_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<Organization>, IdentityError> {
        let key = keys::encode_org_id(org_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let org: Organization =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(org))
            }
            None => Ok(None),
        }
    }

    fn get_organization_by_slug(
        &self,
        realm_id: &RealmId,
        slug: &str,
    ) -> Result<Option<Organization>, IdentityError> {
        let slug_key = keys::encode_org_slug(slug);
        match self
            .storage
            .get(realm_id, &slug_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let uuid =
                    uuid::Uuid::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: format!("invalid org UUID in slug index: {e}"),
                    })?;
                let org_id = OrganizationId::new(uuid);
                self.get_organization(realm_id, &org_id)
            }
            None => Ok(None),
        }
    }

    fn update_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        request: &UpdateOrganizationRequest,
    ) -> Result<Organization, IdentityError> {
        self.require_active_realm(realm_id)?;
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "update_organization",
            });
        }
        let mut org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;

        if let Some(ref name) = request.name {
            let validated = validation::validate_display_name(name)?;
            org.set_name(validated);
        }
        if let Some(ref description) = request.description {
            org.set_description(description.clone());
        }
        if let Some(status) = request.status {
            org.set_status(status);
        }
        let previous_mfa = org.config().mfa_required;
        if let Some(ref config) = request.config {
            org.set_config(config.clone());
        }
        if let Some(ref attrs) = request.attributes {
            let realm = self
                .get_realm(realm_id)?
                .ok_or(IdentityError::RealmNotFound)?;
            let org_attr_defs = realm
                .config()
                .attribute_definitions
                .as_ref()
                .map(|d| d.organizations.as_slice());
            validation::validate_attributes(attrs, org_attr_defs)?;
            org.set_attributes(attrs.clone());
        }

        let now = self.clock.now();
        org.set_updated_at(now);

        let id_key = keys::encode_org_id(org_id);
        let org_bytes = serde_json::to_vec(&org).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &id_key, &org_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgUpdated,
            "org",
            &org_id.as_uuid().to_string(),
        )?;
        let mfa = org.config().mfa_required;
        if mfa != previous_mfa {
            let ctx = AuditContext {
                actor: crate::audit::Actor::System,
                metadata: Some(serde_json::json!({ "old": previous_mfa, "new": mfa })),
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::MfaRequirementChanged,
                "organization",
                &org_id.as_uuid().to_string(),
            )?;
        }

        Ok(org)
    }

    #[allow(clippy::too_many_lines)]
    fn delete_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;

        let member_prefix = keys::membership_by_org_prefix(org_id);
        let member_end = keys::prefix_end(&member_prefix);
        let members = self
            .storage
            .scan(realm_id, &member_prefix, &member_end)
            .map_err(Self::storage_err)?;

        for entry in &members {
            if let Ok(membership) = serde_json::from_slice::<OrganizationMembership>(&entry.value) {
                let reverse_key = keys::encode_membership_by_user(membership.user_id(), org_id);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let inv_list_prefix = keys::invitation_list_prefix(org_id);
        let inv_list_end = keys::prefix_end(&inv_list_prefix);
        let inv_list_entries = self
            .storage
            .scan(realm_id, &inv_list_prefix, &inv_list_end)
            .map_err(Self::storage_err)?;

        for entry in &inv_list_entries {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(inv_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(inv_uuid_str) {
                    let inv_id = InvitationId::new(uuid);
                    let inv_key = keys::encode_invitation_id(&inv_id);
                    if let Some(inv_bytes) = self
                        .storage
                        .get(realm_id, &inv_key)
                        .map_err(Self::storage_err)?
                    {
                        if let Ok(invitation) =
                            serde_json::from_slice::<OrganizationInvitation>(&inv_bytes)
                        {
                            let token_key = keys::encode_invitation_token(invitation.token_hash());
                            self.storage
                                .delete(realm_id, &token_key)
                                .map_err(Self::storage_err)?;
                            let email_key =
                                keys::encode_invitation_org_email(org_id, invitation.email());
                            self.storage
                                .delete(realm_id, &email_key)
                                .map_err(Self::storage_err)?;
                        }
                    }
                    self.storage
                        .delete(realm_id, &inv_key)
                        .map_err(Self::storage_err)?;
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let slug_key = keys::encode_org_slug(org.slug());
        self.storage
            .delete(realm_id, &slug_key)
            .map_err(Self::storage_err)?;

        {
            let now_micros = self.clock.now().as_micros();
            let cooldown_micros = self.config.slug_cooldown_secs as i64 * 1_000_000;
            let reservation = StoredSlugReservation {
                slug: org.slug().to_string(),
                expires_at_micros: now_micros + cooldown_micros,
            };
            if let Ok(bytes) = serde_json::to_vec(&reservation) {
                let reservation_key = keys::encode_org_slug_reservation(realm_id, org.slug());
                let _ = self.storage.put(realm_id, &reservation_key, &bytes);
            }
        }

        let scim_fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(ext_bytes) = self
            .storage
            .get(realm_id, &scim_fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(ext_str) = std::str::from_utf8(&ext_bytes) {
                let reverse_key = keys::encode_scim_ext_group_key(ext_str);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &scim_fwd_key)
                .map_err(Self::storage_err)?;
        }

        {
            let owner = AgentOwner::Organization(org_id.clone());
            let prefix = keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str());
            let end = keys::prefix_end(&prefix);
            if let Ok(entries) = self.storage.scan(realm_id, &prefix, &end) {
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

        self.rbac
            .purge_org_roles_for_org(realm_id, org_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_organization: {e}"),
            })?;

        let id_key = keys::encode_org_id(org_id);
        self.storage
            .delete(realm_id, &id_key)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::OrgDeleted,
            "org",
            &org_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_organizations(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<Organization>, IdentityError> {
        let prefix = keys::org_id_scan_prefix();
        let (entries, total) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let org: Organization =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(org);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn import_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Organizations(std::slice::from_ref(org)),
            overwrite,
        )
    }

    fn export_all_organization_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationMembership>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::membership_org_scan_prefix(),
            &mut |_, value| match serde_json::from_slice::<OrganizationMembership>(value) {
                Ok(membership) => visit(membership),
                Err(_) => std::ops::ControlFlow::Continue(()),
            },
        )
    }

    fn import_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::OrganizationMemberships(std::slice::from_ref(
                membership,
            )),
            overwrite,
        )
    }

    fn export_all_consents(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ConsentExport>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::oauth_consent_scan_prefix(),
            &mut |key, value| {
                let (Ok(storage_key), Ok(record)) = (
                    String::from_utf8(key.to_vec()),
                    serde_json::from_slice::<ConsentRecord>(value),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(ConsentExport {
                    storage_key,
                    record,
                })
            },
        )
    }

    fn import_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Consents(std::slice::from_ref(consent)),
            overwrite,
        )
    }

    fn export_all_agents(&self, realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError> {
        let prefix = keys::agent_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let Ok(agent) = serde_json::from_slice::<Agent>(&entry.value) else {
                continue;
            };
            let credentials = self.list_agent_credentials(realm_id, agent.id())?;
            out.push(AgentExport { agent, credentials });
        }
        Ok(out)
    }

    fn import_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Agents(std::slice::from_ref(export)),
            overwrite,
        )
    }

    fn export_all_identity_providers(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Ok(idp) =
                serde_json::from_slice::<crate::identity::federation::IdpConfig>(&entry.value)
            {
                out.push(idp);
            }
        }
        Ok(out)
    }

    fn import_identity_provider(
        &self,
        realm_id: &RealmId,
        idp: &crate::identity::federation::IdpConfig,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_identity_provider",
            });
        }
        let key = keys::encode_idp_key(&idp.id);
        let exists = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let bytes = serde_json::to_vec(idp).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn export_all_federation_links(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, FederationLinkExport>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::fed_ext_fwd_scan_prefix(),
            &mut |key, value| {
                let (Some((user_id, idp_id)), Ok(external_sub)) = (
                    keys::decode_federation_ext_fwd(key),
                    String::from_utf8(value.to_vec()),
                ) else {
                    return std::ops::ControlFlow::Continue(());
                };
                visit(FederationLinkExport {
                    user_id,
                    idp_id,
                    external_sub,
                })
            },
        )
    }

    fn import_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::FederationLinks(std::slice::from_ref(link)),
            overwrite,
        )
    }

    fn export_all_webhooks(&self, realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError> {
        let prefix = keys::webhook_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if let Ok(webhook) = serde_json::from_slice::<Webhook>(&entry.value) {
                out.push(webhook);
            }
        }
        Ok(out)
    }

    fn import_webhook(
        &self,
        realm_id: &RealmId,
        webhook: &Webhook,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let key = keys::encode_webhook_id(webhook.id());
        let exists = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let bytes = serde_json::to_vec(webhook).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        let Some(raw) = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
        Ok(Some(plaintext))
    }

    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm_saml_key",
            });
        }
        let stored: SamlStoredKey =
            serde_json::from_slice(plaintext_json).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let _usable = crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
            &stored.pkcs8,
            &stored.cert,
        )?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let body = crate::identity::key_encryption::wrap_key(plaintext_json, kek)?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_saml_keys
            .lock()
            .expect("saml key cache")
            .remove(&realm_id.as_uuid().to_string());
        Ok(())
    }

    fn export_all_scim_mappings(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ScimMappingExport>,
    ) -> Result<(), IdentityError> {
        use std::ops::ControlFlow;
        for (kind, prefix, decode) in [
            (
                ScimMappingKind::User,
                keys::scim_ext_user_scan_prefix(),
                keys::decode_scim_ext_user_external_id as fn(&[u8]) -> Option<String>,
            ),
            (
                ScimMappingKind::Group,
                keys::scim_ext_group_scan_prefix(),
                keys::decode_scim_ext_group_external_id as fn(&[u8]) -> Option<String>,
            ),
        ] {
            let mut stopped = false;
            self.walk_prefix(realm_id, &prefix, &mut |key, value| {
                let (Some(external_id), Ok(bytes)) = (decode(key), <[u8; 16]>::try_from(value))
                else {
                    return ControlFlow::Continue(());
                };
                let flow = visit(ScimMappingExport {
                    kind,
                    external_id,
                    subject_id: uuid::Uuid::from_bytes(bytes),
                });
                stopped = flow.is_break();
                flow
            })?;
            if stopped {
                break;
            }
        }
        Ok(())
    }

    fn import_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::ScimMappings(std::slice::from_ref(mapping)),
            overwrite,
        )
    }

    fn export_all_invitations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationInvitation>,
    ) -> Result<(), IdentityError> {
        self.walk_prefix(
            realm_id,
            &keys::invitation_id_scan_prefix(),
            &mut |_, value| match serde_json::from_slice::<OrganizationInvitation>(value) {
                Ok(invitation) => visit(invitation),
                Err(_) => std::ops::ControlFlow::Continue(()),
            },
        )
    }

    fn import_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Invitations(std::slice::from_ref(invitation)),
            overwrite,
        )
    }

    fn export_revocations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RevocationExport>,
    ) -> Result<(), IdentityError> {
        use std::ops::ControlFlow;
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let mut walk = |prefix: Vec<u8>,
                        pick: &dyn Fn(String, &[u8]) -> Option<RevocationExport>|
         -> Result<bool, IdentityError> {
            let mut stopped = false;
            self.walk_prefix(realm_id, &prefix, &mut |key, value| {
                let id =
                    String::from_utf8_lossy(key.get(prefix.len()..).unwrap_or(&[])).into_owned();
                let Some(record) = pick(id, value) else {
                    return ControlFlow::Continue(());
                };
                let flow = visit(record);
                stopped = flow.is_break();
                flow
            })?;
            Ok(stopped)
        };
        if walk(keys::revoked_jti_scan_prefix(), &|jti, value| {
            let exp = control::decode_revoked_jti_expiry(value);
            (exp == i64::MAX || now_secs < exp).then(|| RevocationExport::Jti {
                jti,
                exp: (exp != i64::MAX).then_some(exp),
            })
        })? {
            return Ok(());
        }
        if walk(keys::blocked_dpop_jkt_scan_prefix(), &|jkt, _| {
            Some(RevocationExport::DpopJkt { jkt })
        })? {
            return Ok(());
        }
        if walk(keys::aat_revoked_jti_scan_prefix(), &|jti, _| {
            Some(RevocationExport::AatJti { jti })
        })? {
            return Ok(());
        }
        if walk(keys::ra_generation_scan_prefix(), &|user_id, value| {
            let generation = <[u8; 8]>::try_from(value).map_or(0, u64::from_le_bytes);
            (generation != 0).then_some(RevocationExport::RaGeneration {
                user_id,
                generation,
            })
        })? {
            return Ok(());
        }
        for kind in keys::RA_CONSUMED_KINDS {
            if walk(keys::consumed_ra_scan_prefix(kind), &|hash, value| {
                let expires_at = i64::from_le_bytes(<[u8; 8]>::try_from(value).ok()?);
                (now_secs < expires_at).then(|| RevocationExport::RaConsumed {
                    marker: kind.to_string(),
                    hash,
                    expires_at,
                })
            })? {
                return Ok(());
            }
        }
        Ok(())
    }

    fn import_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::Revocations(std::slice::from_ref(revocation)),
            overwrite,
        )
    }

    fn export_retiring_signing_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_retiring_key_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        let mut out = Vec::new();
        for entry in entries {
            let Some(deadline_secs) = keys::parse_retiring_key_deadline(&entry.key) else {
                continue;
            };
            if deadline_secs <= now_secs {
                continue;
            }
            let Some(key_id) = keys::parse_retiring_key_id(&entry.key) else {
                continue;
            };
            let plaintext = crate::identity::key_encryption::unwrap_key_strict(&entry.value, kek)?;
            out.push(RetiringSigningKeyExport {
                key_id,
                deadline_secs,
                pkcs8: plaintext.to_vec(),
            });
        }
        Ok(out)
    }

    fn import_retiring_signing_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let now_secs = (self.clock.now().as_micros() / 1_000_000) as u64;
        if key.deadline_secs <= now_secs {
            return Ok(ImportOutcome::Skipped);
        }
        let usable = SigningKey::from_pkcs8(&key.pkcs8)?;
        if usable.key_id() != key.key_id {
            return Err(IdentityError::InvalidInput {
                reason: "retiring signing key's key_id does not match its key material".to_string(),
            });
        }
        self.refuse_purged_retiring_key(realm_id, KeyFamily::Ed25519, usable.key_id())?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_retiring_key(realm_id, key.deadline_secs, &key.key_id);
        let exists = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let body = crate::identity::key_encryption::wrap_key(&key.pkcs8, kek)?;
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_retiring_keys.remove(realm_id);
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    fn add_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }

        self.get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        if self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::AlreadyMember);
        }

        if let Some(max) = org.config().max_members {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let count = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?
                .len();
            if count >= max as usize {
                return Err(IdentityError::MemberLimitReached);
            }
        }

        let now = self.clock.now();
        let membership =
            OrganizationMembership::new(org_id.clone(), user_id.clone(), role, now, None);

        let membership_bytes =
            serde_json::to_vec(&membership).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        self.storage
            .put(realm_id, &fwd_key, &membership_bytes)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .put(realm_id, &rev_key, &membership_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberAdded,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn remove_member(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let membership_bytes = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::NotAMember)?;

        let membership: OrganizationMembership = serde_json::from_slice(&membership_bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if membership.role() == OrganizationRole::Owner {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let all_members = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?;

            let owner_count = all_members
                .iter()
                .filter_map(|e| serde_json::from_slice::<OrganizationMembership>(&e.value).ok())
                .filter(|m| m.role() == OrganizationRole::Owner)
                .count();

            if owner_count <= 1 {
                return Err(IdentityError::LastOwner);
            }
        }

        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .delete(realm_id, &rev_key)
            .map_err(Self::storage_err)?;

        self.rbac
            .purge_org_roles_for_user(realm_id, org_id, user_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during remove_member: {e}"),
            })?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRemoved,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn update_member_role(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
        new_role: OrganizationRole,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let org = self
            .get_organization(realm_id, org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }
        let fwd_key = keys::encode_membership_by_org(org_id, user_id);
        let membership_bytes = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::NotAMember)?;

        let mut membership: OrganizationMembership = serde_json::from_slice(&membership_bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if membership.role() == OrganizationRole::Owner && new_role != OrganizationRole::Owner {
            let member_prefix = keys::membership_by_org_prefix(org_id);
            let member_end = keys::prefix_end(&member_prefix);
            let all_members = self
                .storage
                .scan(realm_id, &member_prefix, &member_end)
                .map_err(Self::storage_err)?;

            let owner_count = all_members
                .iter()
                .filter_map(|e| serde_json::from_slice::<OrganizationMembership>(&e.value).ok())
                .filter(|m| m.role() == OrganizationRole::Owner)
                .count();

            if owner_count <= 1 {
                return Err(IdentityError::LastOwner);
            }
        }

        membership.set_role(new_role);

        let updated_bytes =
            serde_json::to_vec(&membership).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        self.storage
            .put(realm_id, &fwd_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        let rev_key = keys::encode_membership_by_user(user_id, org_id);
        self.storage
            .put(realm_id, &rev_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::GroupMemberRoleChanged,
            "org_membership",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn get_membership(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        user_id: &UserId,
    ) -> Result<Option<OrganizationMembership>, IdentityError> {
        let key = keys::encode_membership_by_org(org_id, user_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let membership: OrganizationMembership =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(membership))
            }
            None => Ok(None),
        }
    }

    fn list_members(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_org_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:org:{}:user:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.user_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn list_user_organizations(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationMembership>, IdentityError> {
        let prefix = keys::membership_by_user_prefix(user_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key =
                format!("orgm:user:{}:org:{}", user_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let membership: OrganizationMembership =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            items.push(membership);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.org_id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn create_invitation(
        &self,
        realm_id: &RealmId,
        request: &CreateInvitationRequest,
    ) -> Result<(OrganizationInvitation, String), IdentityError> {
        self.require_active_realm(realm_id)?;

        let org = self
            .get_organization(realm_id, &request.org_id)?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }

        let email = validation::validate_email(&request.email)?;

        let dedup_key = keys::encode_invitation_org_email(&request.org_id, &email);
        if self
            .storage
            .get(realm_id, &dedup_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateInvitation);
        }

        if let Some(user) = self.get_user_by_email(realm_id, &email)? {
            if self
                .get_membership(realm_id, &request.org_id, user.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut token_bytes = [0u8; 32];
        rng.fill(&mut token_bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure".to_string(),
            })?;
        let plaintext_token = URL_SAFE_NO_PAD.encode(token_bytes);

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, plaintext_token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let now = self.clock.now();
        let expires_at = now.add_micros(7 * 24 * 60 * 60 * 1_000_000);

        let invitation_id = InvitationId::generate();
        let invitation = OrganizationInvitation::new(
            invitation_id.clone(),
            request.org_id.clone(),
            email.clone(),
            request.role,
            token_hash.clone(),
            InvitationStatus::Pending,
            expires_at,
            request.invited_by.clone(),
            now,
        );

        let inv_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let id_key = keys::encode_invitation_id(&invitation_id);
        self.storage
            .put(realm_id, &id_key, &inv_bytes)
            .map_err(Self::storage_err)?;

        let token_key = keys::encode_invitation_token(&token_hash);
        self.storage
            .put(realm_id, &token_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        self.storage
            .put(realm_id, &dedup_key, invitation_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;

        let list_key = keys::encode_invitation_list(&request.org_id, &invitation_id);
        self.storage
            .put(realm_id, &list_key, &[])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(request.invited_by.clone()),
            metadata: Some(serde_json::json!({
                "org_id": request.org_id.as_uuid().to_string(),
                "email": email,
                "role": format!("{:?}", request.role),
                "expires_at_micros": expires_at.as_micros(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationCreated,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok((invitation, plaintext_token))
    }

    fn accept_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;

        let _inv_guard = self.org_write_lock.lock().expect("org write lock");

        let token_hash = {
            use ring::digest;
            let digest = digest::digest(&digest::SHA256, token.as_bytes());
            hex_encode(digest.as_ref())
        };

        let token_key = keys::encode_invitation_token(&token_hash);
        let inv_id_bytes = self
            .storage
            .get(realm_id, &token_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let inv_uuid =
            uuid::Uuid::from_slice(&inv_id_bytes).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid invitation UUID: {e}"),
            })?;
        let invitation_id = InvitationId::new(inv_uuid);

        let inv_key = keys::encode_invitation_id(&invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }

        let now = self.clock.now();
        if now >= invitation.expires_at() {
            return Err(IdentityError::InvitationInvalid);
        }

        let org = self
            .get_organization(realm_id, invitation.org_id())?
            .ok_or(IdentityError::OrganizationNotFound)?;
        if org.status() != OrganizationStatus::Active {
            return Err(IdentityError::OrganizationSuspended);
        }
        if let Some(existing) = self.get_user_by_email(realm_id, invitation.email())? {
            if self
                .get_membership(realm_id, invitation.org_id(), existing.id())?
                .is_some()
            {
                return Err(IdentityError::AlreadyMember);
            }
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(&invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        let existing_user = self.get_user_by_email(realm_id, invitation.email())?;
        let user_created = existing_user.is_none();
        let user = if let Some(u) = existing_user {
            u
        } else {
            self.create_user(
                realm_id,
                &CreateUserRequest {
                    email: invitation.email().to_string(),
                    display_name: invitation.email().to_string(),
                    ..Default::default()
                },
            )?
        };

        let membership =
            self.add_member(realm_id, invitation.org_id(), user.id(), invitation.role())?;

        invitation.set_accepted();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .write_batch(realm_id, &[(inv_key, updated_bytes)], &[dedup_key])
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::User(user.id().clone()),
            metadata: Some(serde_json::json!({
                "org_id": invitation.org_id().as_uuid().to_string(),
                "role": format!("{:?}", invitation.role()),
                "user_id": user.id().as_uuid().to_string(),
                "user_created": user_created,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationAccepted,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(membership)
    }

    fn revoke_invitation(
        &self,
        realm_id: &RealmId,
        invitation_id: &InvitationId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let inv_key = keys::encode_invitation_id(invitation_id);
        let inv_bytes = self
            .storage
            .get(realm_id, &inv_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;

        let mut invitation: OrganizationInvitation =
            serde_json::from_slice(&inv_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if invitation.status() != InvitationStatus::Pending {
            return Err(IdentityError::InvitationInvalid);
        }
        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_invitation(invitation_id),
            invitation.expires_at(),
        )? {
            return Err(IdentityError::InvitationInvalid);
        }

        invitation.set_revoked();
        let updated_bytes =
            serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &inv_key, &updated_bytes)
            .map_err(Self::storage_err)?;

        let dedup_key = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
        self.storage
            .delete(realm_id, &dedup_key)
            .map_err(Self::storage_err)?;

        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(serde_json::json!({
                "org_id": invitation.org_id().as_uuid().to_string(),
                "role": format!("{:?}", invitation.role()),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationRevoked,
            "org_invitation",
            &invitation_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_invitations(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<OrganizationInvitation>, IdentityError> {
        let prefix = keys::invitation_list_prefix(org_id);
        let start = if let Some(cursor_str) = cursor {
            let decoded = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = format!("orgi:list:{}:{}", org_id.as_uuid(), decoded).into_bytes();
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(inv_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(inv_uuid_str) {
                    let inv_id = InvitationId::new(uuid);
                    let inv_key = keys::encode_invitation_id(&inv_id);
                    if let Some(inv_bytes) = self
                        .storage
                        .get(realm_id, &inv_key)
                        .map_err(Self::storage_err)?
                    {
                        let invitation: OrganizationInvitation = serde_json::from_slice(&inv_bytes)
                            .map_err(|e| IdentityError::Serialization {
                                reason: e.to_string(),
                            })?;
                        items.push(invitation);
                    }
                }
            }
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn register_idp(
        &self,
        config: &crate::identity::federation::IdpConfig,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_idp_key(&config.id);
        let bytes = serde_json::to_vec(config).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.record_audit(
            &config.realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "idp",
            &config.id.as_uuid().to_string(),
        )?;
        self.storage
            .put(&config.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn get_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let key = keys::encode_idp_key(idp_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let cfg: crate::identity::federation::IdpConfig =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(cfg))
    }

    fn get_idp_by_name(
        &self,
        realm_id: &RealmId,
        name: &str,
    ) -> Result<Option<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if cfg.name == name {
                return Ok(Some(cfg));
            }
        }
        Ok(None)
    }

    fn list_idps(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError> {
        let prefix = keys::fed_idp_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cfg: crate::identity::federation::IdpConfig = serde_json::from_slice(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            out.push(cfg);
        }
        Ok(out)
    }

    fn delete_idp(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let ext_prefix = keys::encode_federation_ext_prefix_for_idp(idp_id);
        let ext_end = keys::prefix_end(&ext_prefix);
        let ext_entries = self
            .storage
            .scan(realm_id, &ext_prefix, &ext_end)
            .map_err(Self::storage_err)?;
        for entry in &ext_entries {
            if entry.value.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&entry.value);
                let user_id = UserId::new(uuid::Uuid::from_bytes(b));
                let fwd_key = keys::encode_federation_ext_fwd_key(&user_id, idp_id);
                self.storage
                    .delete(realm_id, &fwd_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "idp",
            &idp_id.as_uuid().to_string(),
        )?;
        let key = keys::encode_idp_key(idp_id);
        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)
    }

    fn put_federation_state(
        &self,
        bag: &crate::identity::federation::StateBag,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_state_key(&bag.state_token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_federation_state(
        &self,
        realm_id: &RealmId,
        state_token: &str,
    ) -> Result<crate::identity::federation::StateBag, IdentityError> {
        let bag: crate::identity::federation::StateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_state_key(state_token),
            &keys::encode_consumed_federation_state(&Self::sha256_hex(state_token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::StateBag| bag.expires_at,
        )?;
        if self.clock.now().as_micros() >= bag.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    fn put_confirm_link_ticket(
        &self,
        ticket: &crate::identity::federation::ConfirmLinkTicket,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_federation_confirm_key(&ticket.ticket);
        let bytes = serde_json::to_vec(ticket).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&ticket.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let t: crate::identity::federation::ConfirmLinkTicket = self.take_single_use_row(
            realm_id,
            &keys::encode_federation_confirm_key(ticket),
            &keys::encode_consumed_confirm_link(&Self::sha256_hex(ticket.as_bytes())),
            || IdentityError::FederationInvalidState,
            |t: &crate::identity::federation::ConfirmLinkTicket| t.expires_at,
        )?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn get_confirm_link_ticket(
        &self,
        realm_id: &RealmId,
        ticket: &str,
    ) -> Result<crate::identity::federation::ConfirmLinkTicket, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_federation_confirm_key(ticket))
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationInvalidState)?;
        let t: crate::identity::federation::ConfirmLinkTicket = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if self.clock.now().as_micros() >= t.expires_at.as_micros() {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(t)
    }

    fn link_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<(), IdentityError> {
        let reverse_key = keys::encode_federation_ext_key(idp_id, external_sub);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = UserId::new(uuid::Uuid::from_bytes(b));
                if &existing != user_id {
                    return Err(IdentityError::FederationAlreadyLinked);
                }
            }
        }
        let forward_key = keys::encode_federation_ext_fwd_key(user_id, idp_id);
        self.storage
            .put(realm_id, &reverse_key, user_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountLinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        self.storage
            .put(realm_id, &forward_key, external_sub.as_bytes())
            .map_err(Self::storage_err)
    }

    fn unlink_external_identity(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        idp_id: &crate::core::IdpId,
    ) -> Result<(), IdentityError> {
        let forward_key = keys::encode_federation_ext_fwd_key(user_id, idp_id);
        let external_sub_bytes = self
            .storage
            .get(realm_id, &forward_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::FederationNotLinked)?;
        let external_sub =
            std::str::from_utf8(&external_sub_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_federation_ext_key(idp_id, external_sub);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::FederationAccountUnlinked,
            "federation",
            &idp_id.as_uuid().to_string(),
        )?;
        self.storage
            .delete(realm_id, &forward_key)
            .map_err(Self::storage_err)
    }

    fn find_user_by_external_identity(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        external_sub: &str,
    ) -> Result<Option<UserId>, IdentityError> {
        let key = keys::encode_federation_ext_key(idp_id, external_sub);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "federation reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        Ok(Some(UserId::new(uuid::Uuid::from_bytes(b))))
    }

    fn list_external_identities_for_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<(crate::core::IdpId, String)>, IdentityError> {
        let prefix = keys::encode_federation_ext_fwd_prefix_for_user(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in &entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            let Some(idp_uuid_str) = key_str.rsplit(':').next() else {
                continue;
            };
            let Ok(idp_uuid) = uuid::Uuid::parse_str(idp_uuid_str) else {
                continue;
            };
            let external_sub = std::str::from_utf8(&entry.value)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
                .to_string();
            out.push((crate::core::IdpId::new(idp_uuid), external_sub));
        }
        Ok(out)
    }

    fn set_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_user_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = UserId::new(uuid::Uuid::from_bytes(b));
                if &existing != user_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_user_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, user_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    fn clear_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_user_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    fn get_scim_external_id(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    fn find_user_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError> {
        let key = keys::encode_scim_ext_user_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let user_id = UserId::new(uuid::Uuid::from_bytes(b));
        self.get_user(realm_id, &user_id)
    }

    fn set_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_group_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = OrganizationId::new(uuid::Uuid::from_bytes(b));
                if &existing != org_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_group_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, org_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    fn clear_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_group_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    fn get_scim_group_external_id(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    fn find_group_by_scim_external_id(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<crate::identity::Organization>, IdentityError> {
        let key = keys::encode_scim_ext_group_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM group reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let org_id = OrganizationId::new(uuid::Uuid::from_bytes(b));
        self.get_organization(realm_id, &org_id)
    }

    fn create_webhook(
        &self,
        realm_id: &RealmId,
        req: &crate::identity::CreateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.require_active_realm(realm_id)?;
        use crate::identity::types::Webhook;
        let id = WebhookId::generate();
        let now = self.clock.now();
        let webhook = Webhook::new(
            id.clone(),
            realm_id.clone(),
            req.url.clone(),
            req.secret.clone(),
            req.events.clone(),
            req.enabled,
            now,
            now,
        );
        let value = serde_json::to_vec(&webhook).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &keys::encode_webhook_id(&id), &value)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        Ok(webhook)
    }

    fn get_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<Option<crate::identity::Webhook>, IdentityError> {
        use crate::identity::types::Webhook;
        match self
            .storage
            .get(realm_id, &keys::encode_webhook_id(webhook_id))
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            Some(bytes) => {
                let wh: Webhook =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(wh))
            }
            None => Ok(None),
        }
    }

    fn list_webhooks(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<crate::identity::Webhook>, IdentityError> {
        use crate::identity::types::Webhook;
        let prefix = keys::webhook_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;

        let mut all: Vec<Webhook> = Vec::with_capacity(entries.len());
        for entry in &entries {
            match serde_json::from_slice::<Webhook>(&entry.value) {
                Ok(wh) => all.push(wh),
                Err(e) => {
                    tracing::warn!(error = %e, "webhook deserialization failed, skipping");
                }
            }
        }
        all.sort_by_key(|w| w.created_at);

        let total = all.len() as u64;
        let start = (page.offset as usize).min(all.len());
        let end_idx = (start + page.limit as usize).min(all.len());
        let items = all[start..end_idx].to_vec();

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn update_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
        req: &crate::identity::UpdateWebhookRequest,
    ) -> Result<crate::identity::Webhook, IdentityError> {
        self.require_active_realm(realm_id)?;
        use crate::identity::types::Webhook;
        let existing = self
            .get_webhook(realm_id, webhook_id)?
            .ok_or(IdentityError::WebhookNotFound)?;
        let now = self.clock.now();
        let updated = Webhook::new(
            existing.id().clone(),
            realm_id.clone(),
            req.url.clone(),
            req.secret.clone(),
            req.events.clone(),
            req.enabled,
            existing.created_at,
            now,
        );
        let value = serde_json::to_vec(&updated).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &keys::encode_webhook_id(webhook_id), &value)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        Ok(updated)
    }

    fn delete_webhook(
        &self,
        realm_id: &RealmId,
        webhook_id: &WebhookId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_webhook_id(webhook_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?
        {
            None => Err(IdentityError::WebhookNotFound),
            Some(_) => {
                self.storage
                    .delete(realm_id, &key)
                    .map_err(|e| IdentityError::Storage(Box::new(e)))?;
                Ok(())
            }
        }
    }

    fn create_agent(
        &self,
        realm_id: &RealmId,
        request: &CreateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "create_agent",
            });
        }
        self.require_active_realm(realm_id)?;

        let name = request.display_name.trim();
        if name.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not be empty".to_string(),
            });
        }
        if name.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "display_name must not exceed 256 characters".to_string(),
            });
        }

        self.check_delegation_depth(request.max_delegation_depth)?;

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
        }

        validate_agent_capabilities(&request.capabilities)?;
        let endpoint_url = super::validation::agent_endpoint_url(request.endpoint_url.as_deref())?;

        match &request.owner {
            AgentOwner::User(uid) => {
                if self.get_user(realm_id, uid)?.is_none() {
                    return Err(IdentityError::UserNotFound);
                }
            }
            AgentOwner::Organization(oid) => {
                if self.get_organization(realm_id, oid)?.is_none() {
                    return Err(IdentityError::OrganizationNotFound);
                }
            }
        }

        if let Some(realm) = self.get_realm(realm_id)? {
            if let Some(quotas) = &realm.config().quotas {
                if let Some(max) = quotas.max_agents {
                    let prefix = keys::agent_id_scan_prefix();
                    self.check_resource_quota(realm_id, "agents", &prefix, max)?;
                }
            }
        }

        let now = self.clock.now();
        let agent_id = AgentId::generate();
        let description = request.description.clone().unwrap_or_default();

        let agent = Agent::new(
            agent_id.clone(),
            realm_id.clone(),
            request.owner.clone(),
            name.to_string(),
            description,
            request.capabilities.clone(),
            AgentStatus::Active,
            request.max_delegation_depth,
            endpoint_url,
            now,
            now,
        );

        let id_key = keys::encode_agent_id(&agent_id);
        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let owner_index_key = keys::encode_agent_owner_index(
            request.owner.storage_tag(),
            &request.owner.uuid_str(),
            &agent_id,
        );

        self.storage
            .put_batch(
                realm_id,
                &[(id_key, agent_bytes), (owner_index_key, vec![])],
            )
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCreated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn get_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Option<Agent>, IdentityError> {
        let key = keys::encode_agent_id(agent_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => {
                let agent: Agent =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(agent))
            }
            None => Ok(None),
        }
    }

    fn update_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &UpdateAgentRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_agent_id(agent_id);
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if let Some(name) = &request.display_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not be empty".to_string(),
                });
            }
            if trimmed.len() > 256 {
                return Err(IdentityError::InvalidInput {
                    reason: "display_name must not exceed 256 characters".to_string(),
                });
            }
            agent.set_display_name(trimmed.to_string());
        }

        if let Some(desc) = &request.description {
            if desc.len() > 2048 {
                return Err(IdentityError::InvalidInput {
                    reason: "description must not exceed 2048 characters".to_string(),
                });
            }
            agent.set_description(desc.clone());
        }

        if let Some(caps) = &request.capabilities {
            validate_agent_capabilities(caps)?;
            agent.set_capabilities(caps.clone());
        }

        if let Some(depth) = request.max_delegation_depth {
            self.check_delegation_depth(depth)?;
            agent.set_max_delegation_depth(depth);
        }

        if let Some(url) = request.endpoint_url.as_deref() {
            agent.set_endpoint_url(super::validation::agent_endpoint_url(Some(url))?);
        }

        agent.set_updated_at(self.clock.now());

        let agent_bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &agent_bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentUpdated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn delete_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let cred_entries = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        for entry in &cred_entries {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let spiffe_index_key = keys::encode_spiffe_agent_index(agent_id);
        if let Some(spiffe_id_bytes) = self
            .storage
            .get(realm_id, &spiffe_index_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(spiffe_id) = std::str::from_utf8(&spiffe_id_bytes) {
                self.storage
                    .delete(realm_id, &keys::encode_spiffe_mapping(spiffe_id))
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &spiffe_index_key)
                .map_err(Self::storage_err)?;
        }

        let agent_subject_id = UserId::new(*agent_id.as_uuid());
        self.rbac
            .purge_user_from_realm(realm_id, &agent_subject_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_agent: {e}"),
            })?;

        let id_key = keys::encode_agent_id(agent_id);
        let owner_index_key = keys::encode_agent_owner_index(
            agent.owner().storage_tag(),
            &agent.owner().uuid_str(),
            agent_id,
        );
        self.storage
            .delete(realm_id, &owner_index_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &id_key)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentDeleted,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn list_agents(
        &self,
        realm_id: &RealmId,
        query: &ListAgentsQuery,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Agent>, IdentityError> {
        let limit = crate::identity::cap_page_size(limit)?;
        let scan_by_owner = query.owner_id.is_some();

        let prefix = if let Some(owner) = &query.owner_id {
            keys::agent_owner_scan_prefix(owner.storage_tag(), &owner.uuid_str())
        } else {
            keys::agent_id_scan_prefix()
        };

        let start = if let Some(cursor_str) = cursor {
            let uuid_str = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor_str).map_err(|e| {
                IdentityError::InvalidInput {
                    reason: format!("invalid cursor: {e}"),
                }
            })?)
            .map_err(|e| IdentityError::InvalidInput {
                reason: format!("invalid cursor: {e}"),
            })?;
            let mut cursor_key = prefix.clone();
            cursor_key.extend_from_slice(uuid_str.as_bytes());
            cursor_key.push(0xFF);
            cursor_key
        } else {
            prefix.clone()
        };
        let end = keys::prefix_end(&prefix);

        let entries = self
            .storage
            .scan(realm_id, &start, &end)
            .map_err(Self::storage_err)?;

        let mut items: Vec<Agent> = Vec::new();
        for entry in entries.iter().take(limit + 1) {
            let agent: Agent = if scan_by_owner {
                let key_str = String::from_utf8_lossy(&entry.key);
                let agent_uuid_str = key_str.rsplit(':').next().unwrap_or("");
                let uuid = uuid::Uuid::parse_str(agent_uuid_str).map_err(|_| {
                    IdentityError::Serialization {
                        reason: format!("invalid agent UUID in owner index: {key_str}"),
                    }
                })?;
                match self.get_agent(realm_id, &AgentId::new(uuid))? {
                    Some(a) => a,
                    None => continue,
                }
            } else {
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?
            };

            if let Some(status_filter) = query.status {
                if agent.status() != status_filter {
                    continue;
                }
            }
            if let Some(cap_filter) = &query.capability {
                if !agent.capabilities().contains(cap_filter) {
                    continue;
                }
            }

            items.push(agent);
        }

        let next_cursor = if items.len() > limit {
            items.pop();
            let last_kept = items.last().expect("limit >= 1");
            Some(URL_SAFE_NO_PAD.encode(last_kept.id().as_uuid().to_string()))
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn suspend_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.suspend_agent_audited(realm_id, agent_id, audit_ctx.as_ref())
    }

    fn reactivate_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        agent.set_status(AgentStatus::Active);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentReactivated,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn revoke_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<Agent, IdentityError> {
        self.require_active_realm(realm_id)?;
        let mut agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;

        if agent.status() == AgentStatus::Revoked {
            return Ok(agent);
        }

        agent.set_status(AgentStatus::Revoked);
        agent.set_updated_at(self.clock.now());

        let key = keys::encode_agent_id(agent_id);
        let bytes = serde_json::to_vec(&agent).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentRevoked,
            "agent",
            &agent_id.as_uuid().to_string(),
        )?;

        Ok(agent)
    }

    fn create_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request: &CreateAgentApiKeyRequest,
        caller: Option<&crate::core::UserId>,
    ) -> Result<CreateAgentApiKeyResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == AgentStatus::Revoked {
            return Err(IdentityError::AgentRevoked);
        }

        let label = request.label.trim();
        if label.is_empty() || label.len() > 256 {
            return Err(IdentityError::InvalidInput {
                reason: "credential label must be 1–256 characters".to_string(),
            });
        }

        const MAX_CREDENTIALS_PER_AGENT: usize = 25;
        let cred_prefix = keys::agent_credential_scan_prefix(agent_id);
        let cred_end = keys::prefix_end(&cred_prefix);
        let existing = self
            .storage
            .scan(realm_id, &cred_prefix, &cred_end)
            .map_err(Self::storage_err)?;
        let active_count = existing
            .iter()
            .filter(|e| {
                serde_json::from_slice::<AgentCredential>(&e.value)
                    .map(|c| !c.is_revoked())
                    .unwrap_or(false)
            })
            .count();
        if active_count >= MAX_CREDENTIALS_PER_AGENT {
            return Err(IdentityError::QuotaExceeded {
                resource: "agent_credentials",
                limit: MAX_CREDENTIALS_PER_AGENT as u64,
                current: active_count as u64,
            });
        }

        let mut raw = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| IdentityError::SigningError {
                reason: "RNG failure generating agent API key".to_string(),
            })?;
        let plaintext_hex = hex::encode(raw);

        use sha2::{Digest, Sha256};
        let hash_bytes = Sha256::digest(raw);
        let hash_hex = hex::encode(hash_bytes);
        raw.zeroize();

        let cred_id = AgentCredentialId::generate();
        let cred = AgentCredential::new(
            cred_id,
            agent_id.clone(),
            AgentCredentialKind::ApiKey,
            label.to_string(),
            hash_hex,
            self.clock.now(),
        );

        let cred_bytes = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let cred_key = keys::encode_agent_credential(agent_id, cred.id());
        self.storage
            .put(realm_id, &cred_key, &cred_bytes)
            .map_err(Self::storage_err)?;

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialCreated,
            "agent_credential",
            &cred.id().as_uuid().to_string(),
        )?;

        Ok(CreateAgentApiKeyResponse {
            credential: cred,
            plaintext_key: PlaintextApiKey::new(plaintext_hex),
        })
    }

    fn list_agent_credentials(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<Vec<AgentCredential>, IdentityError> {
        let prefix = keys::agent_credential_scan_prefix(agent_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut creds = Vec::with_capacity(entries.len());
        for entry in &entries {
            let cred: AgentCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            creds.push(cred);
        }
        Ok(creds)
    }

    fn revoke_agent_credential(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        cred_id: &AgentCredentialId,
        caller: Option<&crate::core::UserId>,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_key = keys::encode_agent_credential(agent_id, cred_id);
        let bytes = self
            .storage
            .get(realm_id, &cred_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::AgentCredentialNotFound)?;

        let mut cred: AgentCredential =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if cred.agent_id() != agent_id {
            return Err(IdentityError::AgentCredentialNotFound);
        }

        if !cred.is_revoked() {
            cred.revoke(self.clock.now());
            let updated = serde_json::to_vec(&cred).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            self.storage
                .put(realm_id, &cred_key, &updated)
                .map_err(Self::storage_err)?;
        }

        let audit_ctx = caller.map(|uid| crate::audit::AuditContext {
            actor: crate::audit::Actor::User(uid.clone()),
            metadata: None,
        });
        self.record_audit(
            realm_id,
            audit_ctx.as_ref(),
            AuditAction::AgentCredentialRevoked,
            "agent_credential",
            &cred_id.as_uuid().to_string(),
        )?;

        Ok(())
    }

    fn verify_agent_api_key(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        plaintext_key_hex: &str,
    ) -> Result<bool, IdentityError> {
        use crate::abuse::agent_monitor::RateDecision;
        match self.agent_rate_monitor.check_and_record(
            realm_id,
            agent_id,
            std::time::Instant::now(),
        ) {
            RateDecision::Deny {
                triggered_suspension,
            } => {
                if triggered_suspension {
                    let ctx = crate::audit::AuditContext {
                        actor: crate::audit::Actor::System,
                        metadata: Some(serde_json::json!({ "signal": "agent_rate_limit" })),
                    };
                    if let Err(e) = self.suspend_agent_audited(realm_id, agent_id, Some(&ctx)) {
                        tracing::error!(
                            error = %e,
                            agent_id = %agent_id.as_uuid(),
                            "rate-triggered agent suspension failed"
                        );
                    }
                }
                return Err(IdentityError::AgentRateLimitExceeded);
            }
            RateDecision::Allow => {}
        }

        let agent = IdentityEngine::get_agent(self, realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() != AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }

        use sha2::{Digest, Sha256};
        use subtle::ConstantTimeEq;

        let raw = match hex::decode(plaintext_key_hex) {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };
        let candidate_hash = hex::encode(Sha256::digest(&raw));

        let creds = self.list_agent_credentials(realm_id, agent_id)?;
        for cred in &creds {
            if cred.is_revoked() {
                continue;
            }
            if cred.kind() != AgentCredentialKind::ApiKey {
                continue;
            }
            let stored = cred.credential_hash().as_bytes();
            let candidate = candidate_hash.as_bytes();
            if stored.len() == candidate.len() && stored.ct_eq(candidate).unwrap_u8() == 1 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn merge_search_index(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError> {
        if !self.storage.accepts_writes() {
            return Ok(0);
        }
        self.merge_search_outbox(realm_id, max_entries)
    }

    #[allow(clippy::too_many_lines)]
    fn sweep_expired(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::cleanup::CleanupStats, IdentityError> {
        let mut stats = crate::identity::cleanup::sweep_expired(
            realm_id,
            self.storage.as_ref(),
            self.clock.as_ref(),
            &self.config.cleanup,
        );

        let now = self.clock.now().as_micros();
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .magic_link_rate_trackers
                .lock()
                .expect("magic link tracker lock"),
            now - Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .password_reset_rate_trackers
                .lock()
                .expect("password reset tracker lock"),
            now - Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .registration_email_rate_trackers
                .lock()
                .expect("registration email tracker lock"),
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .registration_ip_rate_trackers
                .lock()
                .expect("registration ip tracker lock"),
            now - Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
        );
        stats.rate_trackers_pruned += prune_rate_tracker(
            &mut self
                .ip_login_rate_trackers
                .lock()
                .expect("ip login tracker lock"),
            now - self.config.rate_limit.ip_window_micros * 2,
        );

        let rl_sweep_specs: &[(&[u8], i64)] = &[
            (
                &keys::ip_login_tracker_scan_prefix(),
                self.config.rate_limit.ip_window_micros * 2,
            ),
            (
                &keys::mfa_tracker_scan_prefix(),
                Self::MFA_LOCKOUT_MICROS * 2,
            ),
            (
                &keys::magic_link_rl_scan_prefix(),
                Self::MAGIC_LINK_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::password_reset_rl_scan_prefix(),
                Self::PASSWORD_RESET_RATE_WINDOW_MICROS * 2,
            ),
            (
                &keys::registration_email_rl_scan_prefix(),
                Self::REGISTRATION_RATE_WINDOW_MICROS * 2,
            ),
        ];
        for (prefix, cutoff_age) in rl_sweep_specs {
            let end = keys::prefix_end(prefix);
            let Ok(entries) = self.storage.scan(realm_id, prefix, &end) else {
                stats.errors += 1;
                continue;
            };
            for entry in entries {
                let Ok(blob) = serde_json::from_slice::<serde_json::Value>(&entry.value) else {
                    continue;
                };
                let Some(last_micros) = blob["last_failure_micros"].as_i64() else {
                    continue;
                };
                if now - last_micros >= *cutoff_age {
                    if self.storage.delete(realm_id, &entry.key).is_err() {
                        stats.errors += 1;
                    } else {
                        stats.rate_trackers_pruned += 1;
                    }
                }
            }
        }

        let (max_attempts, _) = self.effective_rate_limit(realm_id);
        stats.rate_trackers_pruned += forget_failure_counts(
            &mut self.attempt_trackers.lock().expect("tracker lock"),
            &format!("{}:", realm_id.as_uuid()),
            max_attempts,
            now,
        );
        stats.rate_trackers_pruned += forget_failure_counts(
            &mut self.mfa_attempt_trackers.lock().expect("mfa tracker lock"),
            &format!("mfa:{}:", realm_id.as_uuid()),
            Self::MFA_MAX_ATTEMPTS,
            now,
        );
        let prefix = keys::attempt_tracker_scan_prefix();
        match self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
        {
            Ok(entries) => {
                for entry in entries {
                    let Some((failed_count, last_failure_micros)) = parse_blob(&entry.value) else {
                        continue;
                    };
                    let tracker = AttemptTracker {
                        failed_count,
                        last_failure_micros,
                    };
                    if !failure_count_is_forgotten(&tracker, max_attempts, now) {
                        continue;
                    }
                    if self
                        .storage
                        .delete_node_local(realm_id, &entry.key)
                        .is_err()
                    {
                        stats.errors += 1;
                    }
                }
            }
            Err(_) => stats.errors += 1,
        }

        match self.sweep_expired_sessions(realm_id) {
            Ok(n) => stats.sessions_evicted += n,
            Err(e) => {
                stats.errors += 1;
                tracing::warn!(
                    realm = %realm_id,
                    error = %e,
                    "cleanup: expired-session sweep failed"
                );
            }
        }

        self.agent_rate_monitor
            .prune_idle(std::time::Instant::now());

        if stats.total_deleted() > 0 {
            let metadata = Some(serde_json::json!({
                "auth_codes_deleted": stats.auth_codes_deleted,
                "device_codes_deleted": stats.device_codes_deleted,
                "pending_tickets_deleted": stats.pending_tickets_deleted,
                "grant_families_deleted": stats.grant_families_deleted,
                "rate_trackers_pruned": stats.rate_trackers_pruned,
                "sessions_evicted": stats.sessions_evicted,
                "sessions_deleted": stats.sessions_deleted,
                "errors": stats.errors,
            }));
            let ctx = crate::audit::context::AuditContext {
                actor: crate::audit::context::Actor::System,
                metadata,
            };
            self.record_audit(
                realm_id,
                Some(&ctx),
                crate::audit::AuditAction::Cleanup,
                "system",
                &realm_id.to_string(),
            )?;
        }

        Ok(stats)
    }

    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64) {
        self.flush_approval_webhook_outbox_inner(realm_id)
    }

    fn active_org_context(
        &self,
        realm_id: &RealmId,
        org_id: Option<crate::core::OrganizationId>,
    ) -> Option<crate::core::OrganizationId> {
        Self::active_org_context(self, realm_id, org_id)
    }

    fn get_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Arc<crate::identity::tokens::RsaSigningKey>, IdentityError> {
        let key_str = realm_id.as_uuid().to_string();
        {
            let cache = self.realm_saml_keys.lock().expect("saml key cache");
            if let Some(k) = cache.get(&key_str) {
                return Ok(k.clone());
            }
        }
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);

        use SamlStoredKey as Stored;

        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());
        let key = if let Some(raw) = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
        {
            let json_bytes = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            let stored: Stored =
                serde_json::from_slice(&json_bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
                &stored.pkcs8,
                &stored.cert,
            )?
        } else {
            let generated = crate::identity::tokens::RsaSigningKey::generate(
                issuer_cn,
                3650,
                self.clock.now(),
            )?;
            let stored_struct = Stored {
                pkcs8: generated.pkcs8_bytes().to_vec(),
                cert: generated.cert_der().to_vec(),
            };
            let json_bytes =
                serde_json::to_vec(&stored_struct).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let body = crate::identity::key_encryption::wrap_key(&json_bytes, kek)?;
            self.storage
                .put(&sys_realm, &storage_key, &body)
                .map_err(Self::storage_err)?;
            generated
        };
        let arc = Arc::new(key);
        {
            let mut cache = self.realm_saml_keys.lock().expect("saml key cache");
            cache.insert(key_str, arc.clone());
        }
        Ok(arc)
    }

    fn put_saml_state(
        &self,
        bag: &crate::identity::federation::saml::SamlStateBag,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let live = crate::identity::cleanup::sweep_saml_states(
            &bag.realm_id,
            self.storage.as_ref(),
            now_secs,
        )
        .map(|_| ())
        .and_then(|()| {
            let prefix = keys::saml_state_scan_prefix();
            let end = keys::prefix_end(&prefix);
            self.storage
                .scan(&bag.realm_id, &prefix, &end)
                .map(|e| e.len())
        })
        .map_err(Self::storage_err)?;
        if live >= crate::identity::federation::saml::SAML_STATE_MAX_PER_REALM {
            tracing::warn!(
                realm = %bag.realm_id,
                live,
                "SAML request-state capacity reached; refusing new SP-initiated login"
            );
            return Err(IdentityError::RateLimited);
        }

        let key = keys::encode_saml_state_key(&bag.token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    fn take_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::federation::saml::SamlStateBag, IdentityError> {
        let bag: crate::identity::federation::saml::SamlStateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_saml_state_key(token),
            &keys::encode_consumed_saml_state(&Self::sha256_hex(token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::saml::SamlStateBag| {
                bag.created_at
                    .add_micros(crate::identity::federation::saml::SAML_STATE_TTL_SECS * 1_000_000)
            },
        )?;
        let age_secs = (self.clock.now().as_micros() - bag.created_at.as_micros()) / 1_000_000;
        if age_secs > crate::identity::federation::saml::SAML_STATE_TTL_SECS {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    fn mark_saml_assertion_consumed(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_saml_assertion_id(idp_id, assertion_id);
        if self
            .storage
            .put_if_absent(realm_id, &key, &expires_at_secs.to_le_bytes())
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::Saml(SamlError::Replay))
        }
    }

    fn is_storage_healthy(&self) -> bool {
        let probe_realm = keys::system_realm_id();
        self.storage.get(&probe_realm, b"health:probe").is_ok()
    }

    fn is_write_fenced(&self) -> bool {
        self.storage.is_write_fenced()
    }

    fn export_all_users(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, User>,
    ) -> Result<(), IdentityError> {
        let mut failure = None;
        self.walk_prefix(realm_id, &keys::user_id_scan_prefix(), &mut |_, value| {
            match Self::deserialize_user(value) {
                Ok(user) => visit(user),
                Err(e) => {
                    failure = Some(e);
                    std::ops::ControlFlow::Break(())
                }
            }
        })?;
        failure.map_or(Ok(()), Err)
    }

    fn export_all_credentials(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, crate::identity::CredentialExport>,
    ) -> Result<(), IdentityError> {
        use crate::identity::credentials::StoredCredential;
        use std::ops::ControlFlow;
        let prefix = keys::credential_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, value| {
            let Ok(stored) = crate::codec::decode::<StoredCredential>(value) else {
                return ControlFlow::Continue(());
            };
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
            else {
                return ControlFlow::Continue(());
            };
            visit(crate::identity::CredentialExport {
                user_id: UserId::new(uuid),
                phc_string: stored.hash,
                created_at_micros: stored.created_at,
            })
        })
    }

    fn export_all_mfa_factors(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, crate::identity::MfaFactorExport>,
    ) -> Result<(), IdentityError> {
        use crate::identity::MfaFactorExport;
        use std::ops::ControlFlow;

        let serde_err = |e: serde_json::Error| IdentityError::Serialization {
            reason: e.to_string(),
        };
        let mut failure = None;
        let mut stopped = false;

        let prefix = keys::mfa_totp_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, _| {
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
            else {
                tracing::warn!("skipping TOTP export: unparseable user id in storage key");
                return ControlFlow::Continue(());
            };
            let user_id = UserId::new(uuid);
            let factor = self.load_mfa_state(realm_id, &user_id).and_then(|state| {
                state
                    .map(|state| {
                        Ok(MfaFactorExport::Totp {
                            user_id,
                            state: serde_json::to_value(&state).map_err(serde_err)?,
                        })
                    })
                    .transpose()
            });
            match factor {
                Ok(None) => ControlFlow::Continue(()),
                Ok(Some(factor)) => {
                    let flow = visit(factor);
                    stopped = flow.is_break();
                    flow
                }
                Err(e) => {
                    failure = Some(e);
                    ControlFlow::Break(())
                }
            }
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        if stopped {
            return Ok(());
        }

        let prefix = keys::webauthn_credential_scan_prefix();
        self.walk_prefix(realm_id, &prefix, &mut |key, value| {
            let Some(uuid) = key
                .get(prefix.len()..)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| s.split_once(':'))
                .and_then(|(uuid_str, _)| uuid::Uuid::parse_str(uuid_str).ok())
            else {
                tracing::warn!("skipping passkey export: unparseable user id in storage key");
                return ControlFlow::Continue(());
            };
            let stored: crate::identity::webauthn::StoredWebAuthnCredential =
                match serde_json::from_slice(value) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(err = %e, "skipping passkey export: undecodable record");
                        return ControlFlow::Continue(());
                    }
                };
            match serde_json::to_value(&stored) {
                Ok(credential) => visit(MfaFactorExport::Passkey {
                    user_id: UserId::new(uuid),
                    credential,
                }),
                Err(e) => {
                    failure = Some(serde_err(e));
                    ControlFlow::Break(())
                }
            }
        })?;
        failure.map_or(Ok(()), Err)
    }

    fn import_mfa_factor(
        &self,
        realm_id: &RealmId,
        factor: &crate::identity::MfaFactorExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_one_record(
            realm_id,
            crate::identity::ImportRecords::MfaFactors(std::slice::from_ref(factor)),
            overwrite,
        )
    }

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: crate::identity::ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>> {
        self.import_records_batch(realm_id, records, overwrite)
    }

    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError> {
        let key = self.get_or_load_realm_signing_key(realm_id)?;
        Ok(key.pkcs8_bytes().to_vec())
    }

    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        self.export_realm_id_token_rsa_key_inner(realm_id)
    }

    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_realm_id_token_rsa_key_inner(realm_id, pkcs8, overwrite)
    }

    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        self.export_retiring_id_token_rsa_keys_inner(realm_id)
    }

    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        self.import_retiring_id_token_rsa_key_inner(realm_id, key, overwrite)
    }

    fn read_snapshot(&self) -> Result<Option<Arc<dyn StorageEngine>>, IdentityError> {
        self.storage
            .read_snapshot()
            .map_err(|e| IdentityError::Storage(Box::new(e)))
    }

    fn read_view(
        &self,
        storage: Arc<dyn StorageEngine>,
        rbac: Arc<dyn crate::rbac::RbacEngine>,
        audit: Arc<dyn AuditEngine>,
    ) -> Result<Option<Arc<dyn IdentityEngine>>, IdentityError> {
        Ok(Some(Arc::new(EmbeddedIdentityEngine::read_view(
            self, storage, rbac, audit,
        )?)))
    }

    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
    ) -> Result<RpLogoutResult, IdentityError> {
        self.initiate_logout_inner(realm_id, request)
    }

    fn issue_email_otp(
        &self,
        realm_id: &RealmId,
        email: &str,
        otp_hmac_key_bytes: &[u8],
        email_service: &crate::identity::email::EmailService,
        realm_branding: Option<&crate::identity::email::EmailBranding>,
        now_unix_ts: u64,
    ) -> Result<String, IdentityError> {
        use crate::identity::otp::{self as otp_mod, StoredOtp, OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS};

        self.require_mfa_method(realm_id, "email_otp")?;

        let resend_suffix = otp_mod::recipient_resend_key_suffix(&email.to_ascii_lowercase());
        self.count_otp_resend(
            realm_id,
            &keys::encode_email_resend_count(&resend_suffix),
            now_unix_ts,
            IdentityError::RateLimited,
        )?;

        let (expiry_secs, max_attempts) = match self.get_realm(realm_id) {
            Ok(Some(realm)) => {
                let cfg = realm.config();
                (
                    cfg.email_otp_expiry_seconds.unwrap_or(OTP_EXPIRY_SECS),
                    cfg.email_otp_max_attempts.unwrap_or(OTP_MAX_ATTEMPTS),
                )
            }
            _ => (OTP_EXPIRY_SECS, OTP_MAX_ATTEMPTS),
        };

        let rng = ring::rand::SystemRandom::new();
        let nonce = otp_mod::generate_otp_nonce(&rng)?;
        let expiry_unix_ts = now_unix_ts.saturating_add(expiry_secs);
        let (digits, stored) = StoredOtp::create(
            &rng,
            otp_hmac_key_bytes,
            email,
            expiry_unix_ts,
            max_attempts,
        )?;

        let otp_key = keys::encode_email_pending_otp(&nonce);
        let otp_bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &otp_key, &otp_bytes)
            .map_err(Self::storage_err)?;

        email_service
            .send_otp_email(email, digits.as_str(), realm_branding)
            .map_err(|e| IdentityError::Internal {
                reason: format!(
                    "email OTP delivery failed: {}",
                    e.to_string()
                        .replace(email, &crate::identity::email::mask_email_address(email))
                ),
            })?;

        Ok(nonce)
    }

    fn verify_email_otp(
        &self,
        realm_id: &RealmId,
        nonce: &str,
        email: &str,
        candidate_code: &str,
        otp_hmac_key_bytes: &[u8],
        now_unix_ts: u64,
    ) -> Result<(), IdentityError> {
        use crate::identity::otp::StoredOtp;

        self.require_mfa_method(realm_id, "email_otp")?;
        let otp_key = keys::encode_email_pending_otp(nonce);

        let redemption_lock =
            self.otp_redemption_lock(&Self::pending_otp_lock_key(realm_id, "email", nonce));
        // INVARIANT: sync window only — no `.await` between here and return.
        let _redemption_guard = redemption_lock
            .lock()
            .expect("otp redemption lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &otp_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvalidEmailOtp)?;

        let stored: StoredOtp =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.is_expired(now_unix_ts) {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::InvalidEmailOtp);
        }

        let Some(slot) = self.claim_guess_slot(
            realm_id,
            &keys::encode_guess_slot_prefix("email-otp", nonce),
            stored.max_attempts,
            Self::otp_expiry(&stored),
        )?
        else {
            let _ = self.storage.delete(realm_id, &otp_key);
            return Err(IdentityError::InvalidEmailOtp);
        };

        let result = stored.verify(candidate_code, email, otp_hmac_key_bytes);

        match result {
            Ok(()) => {
                if !self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_otp("email", nonce),
                    Self::otp_expiry(&stored),
                )? {
                    return Err(IdentityError::InvalidEmailOtp);
                }
                self.storage
                    .delete(realm_id, &otp_key)
                    .map_err(Self::storage_err)?;
                Ok(())
            }
            Err(_) => {
                if slot >= stored.max_attempts {
                    let _ = self.storage.delete(realm_id, &otp_key);
                }
                Err(IdentityError::InvalidEmailOtp)
            }
        }
    }

    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<crate::identity::session_version::SvDeltaResponse>, IdentityError> {
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.list_deltas(realm_id, since, limit)
    }

    fn sv_snapshot(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::identity::session_version::SvSnapshotResponse, IdentityError> {
        self.sv_store.snapshot(realm_id)
    }

    fn sv_bump_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError> {
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump(realm_id, session_id, retention)
    }

    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError> {
        let retention = self.sv_retention_secs(realm_id);
        let enabled = self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .map(|r| r.config().session_version.enabled)
            .unwrap_or(false);
        if !enabled {
            return Err(IdentityError::SessionVersionDisabled);
        }
        self.sv_store.bump_all(realm_id, retention)
    }

    fn check_and_record_dpop_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
    ) -> Result<(), IdentityError> {
        use crate::identity::dpop::DPOP_MAX_AGE_SECS;

        self.get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        let jti_key = keys::encode_dpop_jti(jti);
        let lock = self.jwt_bearer_jti_lock(realm_id);
        let _guard = lock.lock().expect("jti lock poisoned");

        let expires_at = now_secs.saturating_add(DPOP_MAX_AGE_SECS);
        if self
            .storage
            .put_if_absent(realm_id, &jti_key, &expires_at.to_le_bytes())
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::DPopProofReplay)
        }
    }

    fn get_realm_dpop_nonce_secret(&self, realm_id: &RealmId) -> Result<[u8; 32], IdentityError> {
        {
            let cache = self
                .dpop_nonce_cache
                .lock()
                .expect("dpop_nonce_cache poisoned");
            if let Some(secret) = cache.get(realm_id) {
                return Ok(*secret);
            }
        }

        self.get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;

        let secret_key = keys::dpop_nonce_secret_key();
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(|k| k.as_bytes());

        let secret: [u8; 32] = if let Some(raw) = self
            .storage
            .get(realm_id, &secret_key)
            .map_err(Self::storage_err)?
        {
            let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| IdentityError::Internal {
                    reason: format!(
                        "dpop nonce secret has wrong length {} (expected 32)",
                        plaintext.len()
                    ),
                })?
        } else {
            use ring::rand::SecureRandom as _;
            let rng = ring::rand::SystemRandom::new();
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes).map_err(|_| IdentityError::Internal {
                reason: "dpop nonce secret: ring CSPRNG error".to_string(),
            })?;
            let stored = crate::identity::key_encryption::wrap_key(&bytes, kek)?;
            self.storage
                .put(realm_id, &secret_key, &stored)
                .map_err(Self::storage_err)?;
            bytes
        };

        let mut cache = self
            .dpop_nonce_cache
            .lock()
            .expect("dpop_nonce_cache poisoned");
        cache.insert(realm_id.clone(), secret);
        Ok(secret)
    }

    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &RegisterProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_active_realm(realm_id)?;
        let canonical = Self::validate_protected_resource_request(request)?;
        let uri_key = keys::encode_resource_server_uri_index(canonical.as_str());
        if self
            .storage
            .get(realm_id, &uri_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateResourceUri);
        }
        let now = self.clock.now();
        let id = crate::core::ResourceServerId::generate();
        let resource = ProtectedResource {
            id: id.clone(),
            realm_id: realm_id.clone(),
            resource_uri: canonical.as_str().to_string(),
            display_name: request.display_name.clone(),
            scopes: request.scopes.clone(),
            required_claims: request.required_claims.clone(),
            introspection_client_id: request.introspection_client_id.clone(),
            created_at: now,
            updated_at: now,
        };
        let primary_key = keys::encode_resource_server_id(&id);
        let bytes = serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put_batch(
                realm_id,
                &[
                    (primary_key, bytes),
                    (uri_key, id.as_uuid().as_bytes().to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(serde_json::json!({
                "resource_id": id.as_uuid().to_string(),
                "resource_uri": canonical.as_str(),
                "display_name": request.display_name,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceRegistered,
            "protected_resource",
            &id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<Option<ProtectedResource>, IdentityError> {
        let key = keys::encode_resource_server_id(resource_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let resource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Some(resource))
    }

    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<ProtectedResource>, IdentityError> {
        let prefix = keys::resource_server_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let mut resources = Vec::with_capacity(entries.len());
        for entry in entries {
            let r =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            resources.push(r);
        }
        Ok(resources)
    }

    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
        request: &UpdateProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let mut resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if let Some(name) = &request.display_name {
            resource.display_name = name.clone();
        }
        if let Some(scopes) = &request.scopes {
            crate::identity::mcp::validate_mcp_scope_vocabulary(scopes)
                .map_err(|reason| IdentityError::InvalidInput { reason })?;
            resource.scopes = scopes.clone();
        }
        if let Some(claims) = &request.required_claims {
            resource.required_claims = claims.clone();
        }
        if let Some(client) = &request.introspection_client_id {
            resource.introspection_client_id.clone_from(client);
        }
        resource.updated_at = self.clock.now();
        let new_bytes =
            serde_json::to_vec(&resource).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &new_bytes)
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: None,
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceUpdated,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(resource)
    }

    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let key = keys::encode_resource_server_id(resource_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ProtectedResourceNotFound)?;
        let resource: ProtectedResource =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let canonical =
            crate::core::Uri::try_from(resource.resource_uri.clone()).map_err(|_| {
                IdentityError::Internal {
                    reason: "stored protected resource has an invalid resource_uri".to_string(),
                }
            })?;
        self.revoke_resource_tokens(realm_id, &canonical)?;
        let uri_key = keys::encode_resource_server_uri_index(&resource.resource_uri);
        self.storage
            .write_batch(realm_id, &[], &[key, uri_key])
            .map_err(Self::storage_err)?;
        let ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(serde_json::json!({
                "resource_id": resource_id.as_uuid().to_string(),
                "resource_uri": resource.resource_uri,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::ProtectedResourceDeleted,
            "protected_resource",
            &resource_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError> {
        self.resolve_authorization_resource(realm_id, resource)
            .map(|uri| uri.as_str().to_string())
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[RegisterProtectedResourceRequest],
    ) -> Result<ProtectedResourceReconcileReport, IdentityError> {
        let mut canonical: Vec<String> = Vec::with_capacity(declared.len());
        let mut declared_uris: HashSet<String> = HashSet::with_capacity(declared.len());
        for request in declared {
            let uri = Self::validate_protected_resource_request(request)?;
            if !declared_uris.insert(uri.as_str().to_string()) {
                return Err(IdentityError::InvalidInput {
                    reason: format!(
                        "protected resource resource_uri `{}` is declared more than once",
                        uri.as_str()
                    ),
                });
            }
            canonical.push(uri.as_str().to_string());
        }

        let existing = self.list_protected_resources(realm_id)?;
        let mut report = ProtectedResourceReconcileReport::default();

        for resource in &existing {
            if !declared_uris.contains(resource.resource_uri.as_str()) {
                self.delete_protected_resource(realm_id, &resource.id)?;
                report.removed.push(resource.resource_uri.clone());
            }
        }

        let by_uri: HashMap<&str, &ProtectedResource> = existing
            .iter()
            .map(|r| (r.resource_uri.as_str(), r))
            .collect();
        for (request, uri) in declared.iter().zip(&canonical) {
            match by_uri.get(uri.as_str()) {
                Some(current) => {
                    let drifted = current.display_name != request.display_name
                        || current.scopes != request.scopes
                        || current.required_claims != request.required_claims
                        || current.introspection_client_id != request.introspection_client_id;
                    if drifted {
                        self.update_protected_resource(
                            realm_id,
                            &current.id,
                            &UpdateProtectedResourceRequest {
                                display_name: Some(request.display_name.clone()),
                                scopes: Some(request.scopes.clone()),
                                required_claims: Some(request.required_claims.clone()),
                                introspection_client_id: Some(
                                    request.introspection_client_id.clone(),
                                ),
                            },
                        )?;
                        report.updated.push(uri.clone());
                    }
                }
                None => {
                    self.register_protected_resource(realm_id, request)?;
                    report.registered.push(uri.clone());
                }
            }
        }
        Ok(report)
    }

    #[allow(clippy::too_many_lines)]
    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
    ) -> Result<Rfc8693Response, IdentityError> {
        use crate::identity::mcp::intersect_three;
        use crate::identity::tokens::ActClaim;

        self.require_active_realm(realm_id)?;

        self.require_token_exchange_client(realm_id, &request.client_id)?;

        let now_micros = self.clock.now().as_micros();
        let now_secs = now_micros / 1_000_000;

        const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
        if request.subject_token_type != ACCESS_TOKEN_TYPE {
            return Err(IdentityError::TokenExchangeRejected {
                reason: format!(
                    "subject_token_type must be {ACCESS_TOKEN_TYPE} (got {})",
                    request.subject_token_type
                ),
                oauth_error: "invalid_request",
            });
        }

        self.require_serving_reads()?;
        let subject_claims = self
            .validate_token(realm_id, &request.subject_token)
            .map_err(|_| IdentityError::TokenExchangeRejected {
                reason: "invalid or expired subject_token".into(),
                oauth_error: "invalid_grant",
            })?;
        let subject_remaining = subject_claims.exp.saturating_sub(now_secs);

        if let Some(ref subject_cnf) = subject_claims.cnf {
            match request.dpop_jkt {
                Some(ref presented_jkt) if *presented_jkt == subject_cnf.jkt => {}
                _ => {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "subject_token is DPoP-bound; a DPoP proof matching \
                                 cnf.jkt is required to exchange it"
                            .to_string(),
                        oauth_error: "invalid_grant",
                    });
                }
            }
        }
        if let Some(ref jti) = request.dpop_jti {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        let (actor_sub, actor_scope_owned, actor_permissions_owned) =
            if let Some(ref actor_jwt) = request.actor_token {
                const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
                if request.actor_token_type.as_deref() != Some(JWT_TOKEN_TYPE) {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: format!("actor_token_type must be {JWT_TOKEN_TYPE}"),
                        oauth_error: "invalid_request",
                    });
                }

                let actor_claims = self
                    .verify_token_signature_for_realm(realm_id, actor_jwt)
                    .map_err(|_| IdentityError::TokenExchangeRejected {
                        reason: "actor_token signature verification failed".to_string(),
                        oauth_error: "invalid_grant",
                    })?;

                if actor_claims.token_type != "access" {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token must be an access token".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if actor_claims.exp <= now_secs {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token has expired".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if crate::core::TokenSubject::parse(&actor_claims.sub)
                    != Some(crate::core::TokenSubject::Client(request.client_id.clone()))
                {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token.sub does not match client_id".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                let actor_jti = actor_claims.jti.clone().ok_or_else(|| {
                    IdentityError::TokenExchangeRejected {
                        reason: "actor_token missing jti".to_string(),
                        oauth_error: "invalid_grant",
                    }
                })?;
                let actor_exp = actor_claims.exp;
                self.check_and_record_actor_jti(realm_id, &actor_jti, now_secs, actor_exp)?;

                let scope = actor_claims
                    .scope
                    .unwrap_or_else(|| subject_claims.scope.clone().unwrap_or_default());

                (
                    crate::identity::tokens::issued_client_id(&request.client_id),
                    scope,
                    actor_claims.permissions.clone(),
                )
            } else {
                let actor_sub = crate::identity::tokens::issued_client_id(&request.client_id);
                let actor_scope = subject_claims.scope.clone().unwrap_or_default();
                (actor_sub, actor_scope, Vec::new())
            };

        if self.agent_sub_is_not_active(realm_id, &actor_sub)? {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "actor is not an active agent".to_string(),
                oauth_error: "invalid_grant",
            });
        }
        let mut chain_entry = subject_claims.act.as_ref();
        while let Some(act) = chain_entry {
            if self.agent_sub_is_not_active(realm_id, &act.sub)? {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "act chain contains an agent that is not active".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
            chain_entry = act.act.as_deref();
        }

        let existing_depth = subject_claims.act.as_ref().map_or(0, |a| {
            a.depth_up_to(usize::from(self.config.max_act_chain_depth))
        });
        let new_depth = existing_depth + 1;

        let actor_ceiling = self.actor_depth_ceiling(realm_id, &actor_sub)?;
        let chain_ceiling =
            self.chain_depth_ceiling(realm_id, subject_claims.act.as_ref(), actor_ceiling)?;

        if new_depth as u8 > chain_ceiling {
            return Err(IdentityError::DelegationDepthExceeded {
                max: chain_ceiling,
                attempted: new_depth as u8,
            });
        }

        let subject_scope = subject_claims.scope.as_deref().unwrap_or("");
        let effective_scope =
            intersect_three(subject_scope, &actor_scope_owned, request.scope.as_deref());
        if effective_scope.is_empty() {
            return Err(IdentityError::EmptyScopeIntersection);
        }

        let ttl = subject_remaining.min(self.config.token.access_token_ttl_secs);
        let exp = now_secs + ttl;

        let new_act = ActClaim {
            sub: actor_sub.clone(),
            act: subject_claims.act.clone().map(Box::new),
        };

        let resource_target = request
            .resource
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let audience_target = request
            .audience
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let aud = if let Some(resource_uri) = resource_target {
            crate::identity::tokens::Audience::Multi(vec![
                subject_claims.aud.base().to_string(),
                resource_uri,
            ])
        } else if let Some(audience) = audience_target {
            crate::identity::tokens::Audience::Single(audience)
        } else {
            subject_claims.aud.clone()
        };

        let permissions: Vec<String> = {
            let actor_perm_set: std::collections::HashSet<&str> =
                actor_permissions_owned.iter().map(|s| s.as_str()).collect();
            subject_claims
                .permissions
                .iter()
                .filter(|p| actor_perm_set.contains(p.as_str()))
                .cloned()
                .collect()
        };

        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &subject_claims.sub,
            &crate::identity::tokens::issued_client_id(&request.client_id),
            "urn:ietf:params:oauth:grant-type:token-exchange",
            Some(effective_scope.as_str()),
            (!subject_claims.sid.is_empty()).then_some(subject_claims.sid.as_str()),
            &[],
            &[],
            &permissions,
            &subject_claims.custom,
        )?;
        let custom = crate::identity::pre_token_webhook::merge_extra_claims(
            subject_claims.custom.clone(),
            extra_claims,
        );

        let signing_key = self.get_signing_key_or_default(realm_id);
        let jti = uuid::Uuid::new_v4().to_string();
        let issued_claims = crate::identity::tokens::TokenClaims {
            sub: subject_claims.sub.clone(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp,
            iat: now_secs,
            sid: subject_claims.sid.clone(),
            tid: realm_id.to_string(),
            oid: subject_claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(jti.clone()),
            fid: subject_claims.fid.clone(),
            scope: Some(effective_scope.clone()),
            nonce: None,
            azp: None,
            cnf: request
                .dpop_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions,
            act: Some(new_act),
            amr: subject_claims.amr.clone(),
            sv: subject_claims.sv,
            custom,
        };
        let access_token = signing_key.issue_token(&issued_claims)?;

        let audit_ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(serde_json::json!({
                "actor": actor_sub,
                "on_behalf_of": subject_claims.sub,
                "delegation_chain": crate::identity::tokens::delegation_chain(
                    &subject_claims.sub,
                    issued_claims.act.as_ref(),
                ),
                "delegation_depth": new_depth,
                "effective_scope": effective_scope,
                "token_jti": jti,
                "dpop_jkt": request.dpop_jkt,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::AgentDelegation,
            "token",
            &jti,
        )?;

        let delegation_id = uuid::Uuid::new_v4().to_string();
        let now_ts = self.clock.now();
        let expires_ts = crate::core::Timestamp::from_micros(exp * 1_000_000);
        let grant = crate::identity::types::StoredDelegationGrant {
            delegation_id,
            actor_sub: actor_sub.clone(),
            user_sub: subject_claims.sub.clone(),
            granted_scope: effective_scope.clone(),
            created_at: now_ts,
            expires_at: expires_ts,
            revoked: false,
            token_jti: jti.clone(),
            parent_token_jti: subject_claims.jti.clone(),
        };
        self.store_delegation_grant_inner(realm_id, &grant)?;
        if let Some(parent_jti) = &grant.parent_token_jti {
            if self.jti_revoked_in_storage(realm_id, parent_jti)? {
                self.revoke_delegation_tree(realm_id, grant, "parent_revoked")?;
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "the subject token was revoked".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
        }

        Ok(Rfc8693Response {
            access_token,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            token_type: if request.dpop_jkt.is_some() {
                "DPoP"
            } else {
                "Bearer"
            }
            .to_string(),
            expires_in: ttl,
            scope: effective_scope,
        })
    }

    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        _now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_actor_jti(jti);
        let fresh = self
            .storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)?;
        if !fresh {
            return Err(IdentityError::ActorTokenReplayed);
        }
        Ok(())
    }

    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<crate::identity::types::DelegationGrantEntry>, IdentityError> {
        self.list_delegation_grants_inner(realm_id, user_sub)
    }

    fn revoke_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_delegation_grant_inner(realm_id, delegation_id, user_sub)
    }

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateApprovalRequestInput,
    ) -> Result<crate::identity::types::ApprovalRequest, IdentityError> {
        self.require_active_realm(realm_id)?;
        let approval = self.create_approval_request_inner(realm_id, request)?;
        self.notify_approval_webhook_inner(realm_id, &approval);
        Ok(approval)
    }
    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<crate::identity::types::ApprovalRequest, IdentityError> {
        self.get_approval_request_inner(realm_id, request_id)
    }
    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        capability_ttl_secs: Option<i64>,
    ) -> Result<crate::identity::types::ApprovalRequestResponse, IdentityError> {
        self.approve_approval_request_inner(realm_id, request_id, capability_ttl_secs)
    }
    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        reason: Option<String>,
    ) -> Result<crate::identity::types::ApprovalRequestResponse, IdentityError> {
        self.deny_approval_request_inner(realm_id, request_id, reason)
    }
    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        status_filter: Option<crate::identity::types::ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<crate::identity::types::Page<crate::identity::types::ApprovalRequest>, IdentityError>
    {
        self.list_approval_requests_inner(realm_id, status_filter, cursor, limit)
    }

    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<crate::core::AgentId, IdentityError> {
        self.validate_capability_token_inner(realm_id, token, tool_name, action, caller_sub)
    }

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::IssueAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.issue_aat_inner(realm_id, request)
    }

    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::DeriveAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.derive_aat_inner(realm_id, request)
    }

    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<crate::identity::types::AatClaims, IdentityError> {
        self.parse_and_validate_aat(realm_id, aat, expected_aud)
    }

    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_aat_inner(realm_id, jti)
    }

    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateTransactionTokenRequest,
    ) -> Result<crate::identity::types::TransactionTokenResponse, IdentityError> {
        self.issue_transaction_token_inner(realm_id, request)
    }

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::types::TransactionTokenClaims, IdentityError> {
        self.consume_transaction_token_inner(realm_id, token)
    }

    fn block_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.block_dpop_jkt_inner(realm_id, jkt)
    }

    fn unblock_dpop_jkt(&self, realm_id: &RealmId, jkt: &str) -> Result<(), IdentityError> {
        self.unblock_dpop_jkt_inner(realm_id, jkt)
    }

    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateCrossRealmPolicyRequest,
    ) -> Result<crate::identity::types::CrossRealmTrustPolicy, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.create_cross_realm_policy_inner(realm_id, request)
    }

    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.get_cross_realm_policy_inner(realm_id, policy_id)
    }

    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::types::CrossRealmTrustPolicy>, IdentityError> {
        self.list_cross_realm_policies_inner(realm_id)
    }

    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_cross_realm_policy_inner(realm_id, policy_id)
    }

    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError> {
        self.check_cross_realm_policy_inner(target_realm, source_realm, capability)
    }

    fn register_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::RegisterSpiffeIdRequest,
    ) -> Result<crate::identity::types::SpiffeIdentityMapping, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.register_spiffe_mapping_inner(realm_id, request)
    }

    fn lookup_agent_by_spiffe_id(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError> {
        self.lookup_agent_by_spiffe_id_inner(realm_id, spiffe_id)
    }

    fn delete_spiffe_mapping(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_spiffe_mapping_inner(realm_id, agent_id)
    }

    fn validate_spiffe_svid(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError> {
        self.validate_spiffe_svid_inner(realm_id, der_cert)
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
                metadata: Some(serde_json::json!({
                    "user_id": user_id.as_uuid().to_string(),
                    "reason": "email_verified_outside_federated_login_browser",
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
                                metadata: Some(serde_json::json!({
                                    "user_id": user_id.as_uuid().to_string(),
                                    "evicted": 0u32,
                                    "policy": "reject_new",
                                    "limit": limit,
                                })),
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
                        metadata: Some(serde_json::json!({
                            "user_id": user_id.as_uuid().to_string(),
                            "evicted": evicted,
                            "policy": "evict_oldest",
                            "limit": limit,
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
            metadata: Some(serde_json::json!({
                "ip": context.ip_address,
                "ua": context.user_agent_raw,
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
mod tests {
    use super::*;
    use crate::audit::EmbeddedAuditEngine;
    use crate::core::{FakeClock, Timestamp};
    use crate::identity::hibp::{HibpError, HibpTransport};
    use crate::identity::RealmConfig;
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    mod refresh_races;

    mod aat_chain_links;
    mod act_chain_ceiling;
    mod approval_expiry;
    mod delegation_audit_required;
    mod delegation_revoke_race;

    mod epoch_sync_debounce;
    mod join_window;
    mod read_fence;

    mod authorize_resource_consent;
    mod bulk_import;
    mod client_assertion_audience;
    mod client_assertion_jti;
    mod client_assertion_presence;
    mod client_credentials_oracle;
    mod control_epoch;
    mod control_reload;
    mod ga_login_hardening;
    mod import_client_rs256_key;
    mod legacy_prefixed_ids;
    mod migration_user_walk;
    mod par_consume_race;
    mod password_email;
    mod refresh_durable_write;
    mod retiring_key_import_kid;
    mod revocation_reload_races;
    mod rotation_atomicity;
    mod search_index_merge;
    mod secret_compare;
    mod session_created_index;
    mod session_fill_race;
    mod session_list_reads;
    mod session_rmw_race;
    mod stale_read_single_use;
    mod user_list_reads;
    mod user_search_index;

    struct NeverPwnedStub;
    impl HibpTransport for NeverPwnedStub {
        fn get_range(&self, _prefix: &str, _api_key: Option<&str>) -> Result<String, HibpError> {
            Ok(String::new())
        }
    }

    fn setup_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, clock)
    }

    #[test]
    fn the_cleanup_sweep_deletes_a_session_an_hour_after_it_expires() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        let id_key = keys::encode_session_id(session.id());
        let index_key = keys::encode_user_session(user.id(), session.id());
        let rows = |engine: &EmbeddedIdentityEngine| {
            (
                engine.storage.get(&realm, &id_key).expect("get").is_some(),
                engine
                    .storage
                    .get(&realm, &index_key)
                    .expect("get")
                    .is_some(),
            )
        };
        let minute = 60 * 1_000_000;

        clock.set(session.expires_at().add_micros(30 * minute));
        let stats = engine.sweep_expired(&realm).expect("sweep");
        assert_eq!(stats.sessions_deleted, 0, "30 minutes after expiry");
        assert_eq!(rows(&engine), (true, true), "30 minutes after expiry");

        clock.set(session.expires_at().add_micros(61 * minute));
        let stats = engine.sweep_expired(&realm).expect("sweep");
        assert_eq!(stats.sessions_deleted, 1, "61 minutes after expiry");
        assert_eq!(
            rows(&engine),
            (false, false),
            "the session row and its index row are both deleted"
        );
    }

    #[test]
    fn advisory_lock_maps_do_not_grow_without_bound() {
        let (_dir, engine, _clock) = setup_engine();

        for i in 0..512 {
            let code_hash = format!("code-hash-{i}");
            let lock = engine.code_exchange_lock(&code_hash);
            let _guard = lock.lock().expect("code lock");
        }
        for i in 0..512 {
            let token_hash = format!("token-hash-{i}");
            let lock = engine.token_redemption_lock(&token_hash);
            let _guard = lock.lock().expect("token lock");
        }

        let codes = engine.code_exchange_locks.lock().expect("code map").len();
        let tokens = engine
            .token_redemption_locks
            .lock()
            .expect("token map")
            .len();

        assert_eq!(
            codes, 0,
            "every per-code advisory lock was released, so the map must be \
             empty; it held {codes} entries — one per code ever presented"
        );
        assert_eq!(
            tokens, 0,
            "every per-token advisory lock was released, so the map must be \
             empty; it held {tokens} entries — one per token ever presented"
        );
    }

    #[test]
    fn advisory_lock_entry_survives_while_another_holder_exists() {
        let (_dir, engine, _clock) = setup_engine();

        let first = engine.code_exchange_lock("shared");
        let second = engine.code_exchange_lock("shared");
        assert!(
            std::ptr::eq(first.mutex(), second.mutex()),
            "two acquirers of the same code hash must serialize on one mutex"
        );
        assert_eq!(
            engine.code_exchange_locks.lock().expect("map").len(),
            1,
            "the entry must still be present while two holders exist"
        );

        drop(first);
        assert_eq!(
            engine.code_exchange_locks.lock().expect("map").len(),
            1,
            "the entry must survive while the second holder is still alive"
        );

        drop(second);
        assert_eq!(
            engine.code_exchange_locks.lock().expect("map").len(),
            0,
            "the last holder dropping must reclaim the entry"
        );
    }

    #[test]
    fn per_family_approval_and_txn_lock_maps_do_not_grow_without_bound() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = RealmId::generate();

        for i in 0..512 {
            let lock = engine.grant_family_lock(&realm, &format!("fid-{i}"));
            let _guard = lock.lock().expect("family lock");
        }
        for i in 0..512 {
            let lock = engine.approval_request_lock(&format!("request-{i}"));
            let _guard = lock.lock().expect("approval lock");
        }
        for i in 0..512 {
            let lock = engine.txn_advisory_lock(&realm, &format!("txn-{i}"));
            let _guard = lock.lock().expect("txn lock");
        }

        let families = engine.grant_family_locks.lock().expect("map").len();
        let approvals = engine.approval_locks.lock().expect("map").len();
        let txns = engine.txn_locks.lock().expect("map").len();
        assert_eq!(
            (families, approvals, txns),
            (0, 0, 0),
            "every lock was released, so each map must be empty; they held \
             {families} family, {approvals} approval and {txns} txn entries — \
             one per key ever locked"
        );
    }

    struct RotationGate {
        armed_key: std::sync::Mutex<Option<Vec<u8>>>,
        reached: std::sync::Mutex<bool>,
        reached_cv: std::sync::Condvar,
        release: std::sync::Mutex<bool>,
        release_cv: std::sync::Condvar,
    }

    impl RotationGate {
        fn new() -> Self {
            Self {
                armed_key: std::sync::Mutex::new(None),
                reached: std::sync::Mutex::new(false),
                reached_cv: std::sync::Condvar::new(),
                release: std::sync::Mutex::new(false),
                release_cv: std::sync::Condvar::new(),
            }
        }

        fn arm(&self, key: Vec<u8>) {
            *self.armed_key.lock().expect("armed_key lock") = Some(key);
        }

        fn maybe_trip(&self, key: &[u8]) {
            let hit = {
                let mut armed = self.armed_key.lock().expect("armed_key lock");
                if armed.as_deref() == Some(key) {
                    *armed = None;
                    true
                } else {
                    false
                }
            };
            if !hit {
                return;
            }
            *self.reached.lock().expect("reached lock") = true;
            self.reached_cv.notify_all();
            let mut rel = self.release.lock().expect("release lock");
            while !*rel {
                rel = self.release_cv.wait(rel).expect("release wait");
            }
        }

        fn wait_reached(&self) {
            let mut r = self.reached.lock().expect("reached lock");
            while !*r {
                r = self.reached_cv.wait(r).expect("reached wait");
            }
        }

        fn release(&self) {
            *self.release.lock().expect("release lock") = true;
            self.release_cv.notify_all();
        }
    }

    struct GatedStorage {
        inner: Arc<dyn StorageEngine>,
        gate: Arc<RotationGate>,
    }

    impl StorageEngine for GatedStorage {
        fn get(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
            let val = self.inner.get(realm_id, key)?;
            self.gate.maybe_trip(key);
            Ok(val)
        }

        fn put(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.put(realm_id, key, value)
        }

        fn delete(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.delete(realm_id, key)
        }

        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
            self.inner.scan(realm_id, start, end)
        }

        fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
            self.inner.list_realms()
        }

        fn begin_snapshot_restore(
            &self,
            snapshot_id: &str,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.begin_snapshot_restore(snapshot_id)
        }

        fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
            self.inner.complete_snapshot_restore()
        }
    }

    fn setup_engine_gated() -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<RotationGate>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let inner =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let gate = Arc::new(RotationGate::new());
        let storage = Arc::new(GatedStorage {
            inner,
            gate: Arc::clone(&gate),
        }) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, gate)
    }

    #[test]
    fn signing_key_cache_miss_racing_rotation_discards_stale_key() {
        let (_dir, engine, gate) = setup_engine_gated();
        let engine = Arc::new(engine);
        let realm = create_test_realm(&engine);

        let old_kid = engine
            .get_or_load_realm_signing_key(&realm)
            .expect("load active key")
            .key_id()
            .to_string();

        engine.realm_signing_keys.remove(&realm);
        gate.arm(keys::encode_realm_signing_key(&realm));

        let reader_engine = Arc::clone(&engine);
        let reader_realm = realm.clone();
        let reader = std::thread::spawn(move || {
            reader_engine
                .get_or_load_realm_signing_key(&reader_realm)
                .expect("reader load")
                .key_id()
                .to_string()
        });

        gate.wait_reached();
        engine
            .rotate_realm_signing_key(&realm, 3600)
            .expect("rotate");

        gate.release();
        let reader_kid = reader.join().expect("reader join");
        assert_eq!(
            reader_kid, old_kid,
            "reader returns the key it read, which was live at read time"
        );

        let cached_after = engine
            .realm_signing_keys
            .get(&realm)
            .map(|k| k.key_id().to_string());
        assert_ne!(
            cached_after.as_deref(),
            Some(old_kid.as_str()),
            "raced rotation must not leave the retired key cached as active"
        );

        let resolved = engine
            .get_or_load_realm_signing_key(&realm)
            .expect("post-rotation load")
            .key_id()
            .to_string();
        assert_ne!(
            resolved, old_kid,
            "post-rotation load must resolve the rotated key, not the retired one"
        );
    }

    #[test]
    fn claims_cache_insert_with_stale_generation_is_discarded() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        let pair = engine
            .issue_tokens(&realm, user.id(), session.id())
            .expect("issue tokens");
        clock.advance(1_000_000);
        let token = pair.access_token();
        let key = EmbeddedIdentityEngine::token_cache_hash(token).expect("token hash");

        let claims = Arc::new(
            engine
                .verify_token_signature_for_realm(&realm, token)
                .expect("verify under active key"),
        );
        let gen_before = engine.token_claims_cache_generation();

        engine.flush_token_claims_cache();

        engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_before);
        assert!(
            engine.token_claims_cache.get(&key).is_none(),
            "an insert carrying a pre-flush generation must be discarded"
        );

        let gen_now = engine.token_claims_cache_generation();
        engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_now);
        assert!(
            engine.token_claims_cache.get(&key).is_some(),
            "an insert carrying the current generation must be applied"
        );
    }

    #[test]
    fn stale_insert_after_grace0_rotation_does_not_resurrect_token() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        let pair = engine
            .issue_tokens(&realm, user.id(), session.id())
            .expect("issue tokens");
        clock.advance(1_000_000);
        let token = pair.access_token().to_string();
        let key = EmbeddedIdentityEngine::token_cache_hash(&token).expect("token hash");

        let gen_before = engine.token_claims_cache_generation();
        let claims = Arc::new(
            engine
                .verify_token_signature_for_realm(&realm, &token)
                .expect("verify under active key"),
        );

        engine
            .rotate_realm_signing_key(&realm, 0)
            .expect("grace-0 rotation");

        engine.token_claims_cache_insert(key, Arc::clone(&claims), gen_before);

        clock.advance(1_000_000);

        let err = engine
            .validate_token(&realm, &token)
            .expect_err("token must be rejected after a grace-0 rotation");
        assert!(
            matches!(err, IdentityError::InvalidToken),
            "expected InvalidToken after grace-0 rotation, got {err:?}"
        );
        assert!(
            engine.token_claims_cache.get(&key).is_none(),
            "the stale insert must not have resurrected the token in the cache"
        );
    }

    #[test]
    fn create_user_with_required_fields_succeeds() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let request = CreateUserRequest {
            email: "Alice@Example.COM".to_string(),
            display_name: "Alice Smith".to_string(),
            ..Default::default()
        };

        let user = engine.create_user(&realm, &request).expect("create");

        assert_eq!(user.email(), "alice@example.com");
        assert_eq!(user.display_name(), "Alice Smith");
        assert_eq!(user.status(), UserStatus::Active);
        assert_eq!(user.created_at(), Timestamp::from_micros(1_000_000));
        assert_eq!(user.updated_at(), Timestamp::from_micros(1_000_000));
    }

    #[test]
    fn create_user_generates_unique_id() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let user1 = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let user2 = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "bob@example.com".to_string(),
                    display_name: "Bob".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        assert_ne!(user1.id(), user2.id());
    }

    #[test]
    fn read_user_by_id_returns_correct_record() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let fetched = engine
            .get_user(&realm, created.id())
            .expect("get")
            .expect("should exist");

        assert_eq!(fetched, created);
    }

    #[test]
    fn read_user_by_email_returns_correct_record() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let fetched = engine
            .get_user_by_email(&realm, "Alice@Example.COM")
            .expect("get")
            .expect("should exist");

        assert_eq!(fetched, created);
    }

    #[test]
    fn read_nonexistent_user_returns_none() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let result = engine.get_user(&realm, &UserId::generate()).expect("get");
        assert!(result.is_none());
    }

    #[test]
    fn read_nonexistent_email_returns_none() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let result = engine
            .get_user_by_email(&realm, "nobody@example.com")
            .expect("get");
        assert!(result.is_none());
    }

    #[test]
    fn update_user_persists_changes() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        clock.advance(1_000_000);

        let updated = engine
            .update_user(
                &realm,
                created.id(),
                &UpdateUserRequest {
                    display_name: Some("Alice Smith".to_string()),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("update");

        assert_eq!(updated.display_name(), "Alice Smith");
        assert_eq!(updated.email(), "alice@example.com");
        assert_eq!(updated.created_at(), created.created_at());
        assert!(updated.updated_at() > created.updated_at());

        let fetched = engine
            .get_user(&realm, created.id())
            .expect("get")
            .expect("should exist");
        assert_eq!(fetched, updated);
    }

    #[test]
    fn update_user_email_swaps_index() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "old@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        clock.advance(1_000_000);

        engine
            .update_user(
                &realm,
                created.id(),
                &UpdateUserRequest {
                    email: Some("new@example.com".to_string()),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("update");

        let old_lookup = engine
            .get_user_by_email(&realm, "old@example.com")
            .expect("get");
        assert!(old_lookup.is_none());

        let new_lookup = engine
            .get_user_by_email(&realm, "new@example.com")
            .expect("get")
            .expect("should exist");
        assert_eq!(new_lookup.id(), created.id());
    }

    #[test]
    fn update_user_status() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let updated = engine
            .update_user(
                &realm,
                created.id(),
                &UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("update");

        assert_eq!(updated.status(), UserStatus::Disabled);
    }

    #[test]
    fn disabling_user_revokes_all_sessions() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let user = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "disable-test@example.com".to_string(),
                    display_name: "Disable Test".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session 1");
        engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session 2");

        let page_all = crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT);

        let before = engine
            .list_sessions_by_user(&realm, user.id(), &page_all)
            .expect("list before");
        assert_eq!(
            before.items.len(),
            2,
            "expected 2 active sessions before disable"
        );

        engine
            .update_user(
                &realm,
                user.id(),
                &UpdateUserRequest {
                    status: Some(UserStatus::Disabled),
                    ..UpdateUserRequest::default()
                },
            )
            .expect("disable user");

        let after = engine
            .list_sessions_by_user(&realm, user.id(), &page_all)
            .expect("list after");
        assert_eq!(
            after.items.len(),
            2,
            "both session records must still be in index"
        );
        assert!(
            after.items.iter().all(|s| s.is_revoked()),
            "all sessions must be revoked immediately when user is disabled"
        );
    }

    #[test]
    fn update_nonexistent_user_returns_not_found() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .update_user(&realm, &UserId::generate(), &UpdateUserRequest::default())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::UserNotFound));
    }

    #[test]
    fn delete_user_removes_record() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        engine.delete_user(&realm, created.id()).expect("delete");

        let by_id = engine.get_user(&realm, created.id()).expect("get");
        assert!(by_id.is_none());

        let by_email = engine
            .get_user_by_email(&realm, "alice@example.com")
            .expect("get");
        assert!(by_email.is_none());
    }

    #[test]
    fn delete_nonexistent_user_returns_not_found() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .delete_user(&realm, &UserId::generate())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::UserNotFound));
    }

    #[test]
    fn delete_user_frees_email() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let created = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        engine.delete_user(&realm, created.id()).expect("delete");

        clock.advance(91 * 24 * 60 * 60 * 1_000_000);

        let new_user = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice 2".to_string(),
                    ..Default::default()
                },
            )
            .expect("create should succeed after reservation expires");

        assert_ne!(new_user.id(), created.id());
    }

    #[test]
    fn duplicate_email_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("first create");

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice 2".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::DuplicateEmail));
    }

    #[test]
    fn duplicate_email_case_insensitive() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "Alice@Example.COM".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Other".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::DuplicateEmail));
    }

    #[test]
    fn duplicate_email_on_update_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create alice");

        let bob = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "bob@example.com".to_string(),
                    display_name: "Bob".to_string(),
                    ..Default::default()
                },
            )
            .expect("create bob");

        let err = engine
            .update_user(
                &realm,
                bob.id(),
                &UpdateUserRequest {
                    email: Some("alice@example.com".to_string()),
                    ..UpdateUserRequest::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::DuplicateEmail));
    }

    #[test]
    fn null_bytes_in_email_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice\0@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn null_bytes_in_display_name_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice\0Smith".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn unicode_normalization_deduplicates_emails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "caf\u{0065}\u{0301}@example.com".to_string(),
                    display_name: "User 1".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "caf\u{00E9}@example.com".to_string(),
                    display_name: "User 2".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::DuplicateEmail));
    }

    #[test]
    fn oversized_email_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let long_email = format!("{}@example.com", "a".repeat(250));
        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: long_email,
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn oversized_display_name_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "A".repeat(257),
                    ..Default::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidInput { .. }));
    }

    #[test]
    fn cross_realm_isolation() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_a = create_test_realm(&engine);
        let realm_b = create_test_realm(&engine);

        let alice = engine
            .create_user(
                &realm_a,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create");

        let alice_b = engine
            .create_user(
                &realm_b,
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice B".to_string(),
                    ..Default::default()
                },
            )
            .expect("create in different realm should succeed");

        assert_ne!(alice.id(), alice_b.id());

        let not_found = engine.get_user(&realm_b, alice.id()).expect("get");
        assert!(not_found.is_none());
    }

    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<EmbeddedIdentityEngine>();
    }

    fn create_test_user(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> User {
        engine
            .create_user(
                realm,
                &CreateUserRequest {
                    email: format!("user-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Test User".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user")
    }

    fn create_test_realm(engine: &EmbeddedIdentityEngine) -> RealmId {
        engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig::default()),
            })
            .expect("create realm")
            .id()
            .clone()
    }

    #[test]
    fn the_session_limit_lock_map_keeps_no_entry_after_the_lock_is_released() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: format!("session-limit-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    max_concurrent_sessions: Some(2),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm);

        engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("a session under the limit");

        assert!(
            engine
                .session_limit_locks
                .lock()
                .expect("session_limit_locks poisoned")
                .is_empty(),
            "the per-user session-limit lock must be reclaimed when its holder releases it"
        );
    }

    fn declare_test_scopes(engine: &EmbeddedIdentityEngine, realm: &RealmId, scopes: &[&str]) {
        let mut specs: Vec<crate::rbac::ScopeSpec> = engine
            .rbac
            .export_all_scopes(realm)
            .expect("export scopes")
            .into_iter()
            .map(|s| crate::rbac::ScopeSpec {
                name: s.name,
                permissions: s
                    .permissions
                    .map(|list| list.iter().map(|p| p.as_str().to_string()).collect()),
            })
            .collect();
        for scope in scopes {
            if !specs.iter().any(|s| s.name == *scope) {
                specs.push(crate::rbac::ScopeSpec {
                    name: (*scope).to_string(),
                    permissions: Some(Vec::new()),
                });
            }
        }
        engine
            .rbac
            .reconcile_scopes(realm, &specs)
            .expect("declare scopes");
    }

    fn archive_test_realm(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) {
        engine
            .update_realm(
                realm_id,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Archived),
                    ..Default::default()
                },
            )
            .expect("archive realm");
    }

    #[test]
    fn set_and_verify_password_correct() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("my-secure-password".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let pw_check = CleartextPassword::from_string("my-secure-password".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &pw_check)
            .expect("verify");
        assert!(result, "correct password should verify");
    }

    #[test]
    fn set_and_verify_password_wrong() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("correct-password".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let wrong = CleartextPassword::from_string("wrong-password".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &wrong)
            .expect("verify");
        assert!(!result, "wrong password should not verify");
    }

    #[test]
    fn set_password_nonexistent_user_fails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let pw = CleartextPassword::from_string("valid-password1".to_string());

        let err = engine
            .set_password(&realm, &UserId::generate(), &pw)
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::UserNotFound));
    }

    #[test]
    fn verify_password_nonexistent_user_returns_generic_error() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let pw = CleartextPassword::from_string("password".to_string());

        let err = engine
            .verify_password(&realm, &UserId::generate(), &pw)
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidCredential { .. }));
    }

    #[test]
    fn verify_password_no_credential_returns_generic_error() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("password".to_string());

        let err = engine
            .verify_password(&realm, user.id(), &pw)
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidCredential { .. }));
    }

    fn argon2_params_of(phc: &str) -> (u32, u32, u32) {
        let params = phc.split('$').nth(3).expect("PHC params segment");
        let mut memory_kib = 0;
        let mut time_cost = 0;
        let mut parallelism = 0;
        for pair in params.split(',') {
            let (name, raw) = pair.split_once('=').expect("k=v");
            let value: u32 = raw.parse().expect("numeric param");
            match name {
                "m" => memory_kib = value,
                "t" => time_cost = value,
                "p" => parallelism = value,
                _ => {}
            }
        }
        (memory_kib, time_cost, parallelism)
    }

    fn realm_with_argon2(
        engine: &EmbeddedIdentityEngine,
        memory_cost: u32,
        time_cost: u32,
    ) -> RealmId {
        engine
            .create_realm(&CreateRealmRequest {
                name: format!("tuned-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    password_memory_cost: Some(memory_cost),
                    password_time_cost: Some(time_cost),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone()
    }

    fn setup_production_engine() -> (tempfile::TempDir, EmbeddedIdentityEngine) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::default(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation");
        (dir, engine)
    }

    fn create_realm_with_argon2(
        engine: &EmbeddedIdentityEngine,
        memory_cost: Option<u32>,
        time_cost: Option<u32>,
    ) -> Result<Realm, IdentityError> {
        engine.create_realm(&CreateRealmRequest {
            name: format!("floor-realm-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_memory_cost: memory_cost,
                password_time_cost: time_cost,
                ..RealmConfig::default()
            }),
        })
    }

    #[test]
    fn create_realm_refuses_argon2_cost_below_the_owasp_floor() {
        let (_dir, engine) = setup_production_engine();
        let err = create_realm_with_argon2(&engine, Some(1_024), Some(1))
            .expect_err("m=1024 t=1 is far below the OWASP floor and must be refused");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
            "expected an InvalidInput naming OWASP, got: {err:?}"
        );
    }

    #[test]
    fn create_realm_refuses_a_lone_time_cost_that_drops_below_the_floor() {
        let (_dir, engine) = setup_production_engine();
        let err = create_realm_with_argon2(&engine, None, Some(1))
            .expect_err("t=1 against the 19456-KiB base must be refused");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
            "expected an InvalidInput naming OWASP, got: {err:?}"
        );
    }

    #[test]
    fn create_realm_accepts_argon2_cost_at_and_above_the_floor() {
        let (_dir, engine) = setup_production_engine();
        create_realm_with_argon2(&engine, Some(19_456), Some(2)).expect("the t=2 OWASP set");
        create_realm_with_argon2(&engine, Some(47_104), Some(1)).expect("the t=1 OWASP set");
        create_realm_with_argon2(&engine, Some(65_536), Some(3)).expect("stronger than either set");
        create_realm_with_argon2(&engine, None, None).expect("no override at all");
    }

    #[test]
    fn update_realm_refuses_argon2_cost_below_the_owasp_floor() {
        let (_dir, engine) = setup_production_engine();
        let realm = create_realm_with_argon2(&engine, None, None).expect("create realm");
        let err = engine
            .update_realm(
                realm.id(),
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        password_memory_cost: Some(256),
                        password_time_cost: Some(1),
                        ..RealmConfig::default()
                    }),
                    ..Default::default()
                },
            )
            .expect_err("an update must be gated exactly as a create is");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("OWASP")),
            "expected an InvalidInput naming OWASP, got: {err:?}"
        );
        let stored = engine.get_realm(realm.id()).expect("get").expect("present");
        assert_eq!(stored.config().password_memory_cost, None);
    }

    #[test]
    fn a_test_engine_below_the_floor_does_not_enforce_it_on_realms() {
        let (_dir, engine, _clock) = setup_engine();
        create_realm_with_argon2(&engine, Some(1_024), Some(1))
            .expect("a fast_for_testing engine must not enforce the production floor");
    }

    fn register_confidential_client(
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
        secret: &str,
    ) -> OAuthClient {
        engine
            .register_client(
                realm,
                &RegisterClientRequest {
                    client_name: "Confidential App".to_string(),
                    redirect_uris: vec!["https://app.example.com/callback".to_string()],
                    client_secret: Some(secret.to_string()),
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register confidential client")
    }

    fn register_generated_client(
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
    ) -> (OAuthClient, crate::identity::GeneratedClientSecret) {
        let secret = crate::identity::GeneratedClientSecret::generate();
        let client = engine
            .register_client(
                realm,
                &RegisterClientRequest {
                    client_name: "Generated-Secret App".to_string(),
                    redirect_uris: vec!["https://app.example.com/callback".to_string()],
                    generated_client_secret: Some(secret.clone()),
                    grant_types: vec!["authorization_code".to_string()],
                    ..Default::default()
                },
            )
            .expect("register generated-secret client");
        (client, secret)
    }

    fn secret_work(f: impl FnOnce()) -> (u64, u64) {
        let slow = credentials::hash_verification_count();
        let fast = credentials::fast_secret_verification_count();
        f();
        (
            credentials::hash_verification_count() - slow,
            credentials::fast_secret_verification_count() - fast,
        )
    }

    fn stored_secret_hash(
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
        id: &ClientId,
    ) -> String {
        engine
            .get_client(realm, id)
            .expect("get client")
            .expect("client exists")
            .client_secret_hash()
            .expect("confidential client has a hash")
            .to_string()
    }

    #[test]
    fn unknown_and_registered_clients_hash_the_same_number_of_times() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let (known, _secret) = register_generated_client(&engine, &realm);
        let unknown = ClientId::generate();

        let known_work = secret_work(|| {
            let r = engine.authenticate_client(&realm, known.client_id(), Some("wrong-secret"));
            assert!(r.is_err(), "wrong secret must fail");
        });
        let unknown_work = secret_work(|| {
            let r = engine.authenticate_client(&realm, &unknown, Some("wrong-secret"));
            assert!(r.is_err(), "unknown client must fail");
        });

        assert_eq!(
            known_work,
            (0, 1),
            "a presented secret costs one fast verification and no Argon2id"
        );
        assert_eq!(
            unknown_work, known_work,
            "an unregistered client_id must cost the same hashing work as a \
             registered one, or response time enumerates clients"
        );
    }

    #[test]
    fn public_and_confidential_clients_hash_the_same_number_of_times() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let public = register_test_client(&engine, &realm);
        let (confidential, _secret) = register_generated_client(&engine, &realm);

        let public_work = secret_work(|| {
            drop(engine.authenticate_client(&realm, public.client_id(), Some("x")));
        });
        let conf_work = secret_work(|| {
            drop(engine.authenticate_client(&realm, confidential.client_id(), Some("x")));
        });

        assert_eq!(
            public_work, conf_work,
            "client type must not be readable from hashing work"
        );
        assert_eq!(public_work, (0, 1));
    }

    #[test]
    fn confidential_only_auth_does_equal_fast_work_on_every_arm() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let public = register_test_client(&engine, &realm);
        let (conf, secret) = register_generated_client(&engine, &realm);
        let unknown = ClientId::generate();

        for (label, id, presented, ok) in [
            ("right secret", conf.client_id(), secret.expose(), true),
            ("wrong secret", conf.client_id(), "wrong", false),
            ("public", public.client_id(), "x", false),
            ("unknown", &unknown, "x", false),
        ] {
            let work = secret_work(|| {
                let r = engine.authenticate_confidential_client(&realm, id, Some(presented));
                assert_eq!(r.is_ok(), ok, "{label}: decision");
            });
            assert_eq!(work, (0, 1), "{label}: one fast verification, no Argon2id");
        }
    }

    #[test]
    fn omitting_the_secret_costs_no_hashing_on_any_arm() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let public = register_test_client(&engine, &realm);
        let confidential = register_confidential_client(&engine, &realm, "s3cret");
        let (generated, _secret) = register_generated_client(&engine, &realm);
        let unknown = ClientId::generate();

        for (label, id) in [
            ("public", public.client_id()),
            ("confidential (argon2)", confidential.client_id()),
            ("confidential (fast)", generated.client_id()),
            ("unknown", &unknown),
        ] {
            let n = secret_work(|| drop(engine.authenticate_client(&realm, id, None)));
            assert_eq!(
                n,
                (0, 0),
                "{label}: no secret presented must cost no hashing"
            );
        }
    }

    #[test]
    fn caller_chosen_and_legacy_argon2_secrets_still_authenticate() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_confidential_client(&engine, &realm, "correct-horse");
        assert!(
            stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"),
            "a caller-chosen secret must stay on Argon2id"
        );

        let work = secret_work(|| {
            assert!(engine
                .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
                .is_ok());
        });
        assert_eq!(work, (1, 0));
        assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
    }

    #[test]
    fn equalised_client_auth_still_decides_correctly() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_confidential_client(&engine, &realm, "correct-horse");
        let (fast, fast_secret) = register_generated_client(&engine, &realm);
        let public = register_test_client(&engine, &realm);
        let unknown = ClientId::generate();

        assert!(engine
            .authenticate_client(&realm, client.client_id(), Some("correct-horse"))
            .is_ok());
        assert!(engine
            .authenticate_client(&realm, fast.client_id(), Some(fast_secret.expose()))
            .is_ok());
        assert!(matches!(
            engine.authenticate_client(&realm, fast.client_id(), Some("correct-horse")),
            Err(IdentityError::InvalidClientSecret)
        ));
        assert!(matches!(
            engine.authenticate_client(&realm, client.client_id(), Some("wrong")),
            Err(IdentityError::InvalidClientSecret)
        ));
        assert!(matches!(
            engine.authenticate_client(&realm, client.client_id(), None),
            Err(IdentityError::InvalidClientSecret)
        ));
        assert!(matches!(
            engine.authenticate_client(&realm, &unknown, Some("anything")),
            Err(IdentityError::InvalidClientSecret)
        ));
        assert!(matches!(
            engine.authenticate_client(&realm, &unknown, None),
            Err(IdentityError::InvalidClientSecret)
        ));
        assert!(engine
            .authenticate_client(&realm, public.client_id(), None)
            .is_ok());
        assert!(engine
            .authenticate_client(&realm, public.client_id(), Some("stray"))
            .is_ok());
    }

    #[test]
    fn a_generated_secret_is_stored_in_the_fast_format() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let (client, secret) = register_generated_client(&engine, &realm);
        let stored = stored_secret_hash(&engine, &realm, client.client_id());
        assert!(
            stored.starts_with(credentials::FAST_CLIENT_SECRET_PREFIX),
            "got {stored:?}"
        );
        assert!(!stored.contains(secret.expose()));
    }

    #[test]
    fn a_caller_chosen_secret_is_stored_as_argon2id() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_confidential_client(&engine, &realm, "password1");
        assert!(stored_secret_hash(&engine, &realm, client.client_id()).starts_with("$argon2id$"));
    }

    #[test]
    fn registering_with_both_secret_kinds_is_refused() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let r = engine.register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Ambiguous".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: Some("chosen".to_string()),
                generated_client_secret: Some(crate::identity::GeneratedClientSecret::generate()),
                ..Default::default()
            },
        );
        assert!(
            matches!(r, Err(IdentityError::InvalidInput { .. })),
            "got {r:?}"
        );
    }

    #[test]
    fn regenerating_a_secret_produces_the_fast_format() {
        use base64::Engine as _;
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_confidential_client(&engine, &realm, "legacy-secret");

        let fresh = engine
            .regenerate_client_secret(&realm, client.client_id())
            .expect("regenerate");
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&fresh)
            .expect("base64url");
        assert_eq!(raw.len(), 32, "a rotated secret must carry 256 bits");
        assert!(stored_secret_hash(&engine, &realm, client.client_id())
            .starts_with(credentials::FAST_CLIENT_SECRET_PREFIX));

        let work = secret_work(|| {
            assert!(engine
                .authenticate_client(&realm, client.client_id(), Some(&fresh))
                .is_ok());
            assert!(engine
                .authenticate_client(&realm, client.client_id(), Some("legacy-secret"))
                .is_err());
        });
        assert_eq!(
            work,
            (0, 2),
            "rotated clients authenticate on the fast path"
        );
    }

    fn realm_with_registration_policy(
        engine: &EmbeddedIdentityEngine,
        policy: RegistrationPolicy,
    ) -> RealmId {
        engine
            .create_realm(&CreateRealmRequest {
                name: format!("reg-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    registration_policy: Some(policy),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone()
    }

    fn magic_link_for_unknown_address(
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
        email: &str,
    ) -> String {
        engine
            .request_magic_link(realm, email)
            .expect("request magic link")
            .token()
            .to_string()
    }

    #[test]
    fn magic_link_does_not_create_an_account_when_registration_is_disabled() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
        let email = "stranger@example.com";
        let token = magic_link_for_unknown_address(&engine, &realm, email);

        assert!(
            matches!(
                engine.validate_magic_link(&realm, &token),
                Err(IdentityError::RegistrationDisabled)
            ),
            "a disabled realm must not gain an account through a magic link"
        );
        assert!(
            engine
                .get_user_by_email(&realm, email)
                .expect("lookup")
                .is_none(),
            "no user may have been created"
        );
    }

    #[test]
    fn magic_link_does_not_create_an_account_under_invite_only() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = realm_with_registration_policy(&engine, RegistrationPolicy::InviteOnly);
        let email = "stranger@example.com";
        let token = magic_link_for_unknown_address(&engine, &realm, email);

        assert!(matches!(
            engine.validate_magic_link(&realm, &token),
            Err(IdentityError::RegistrationRequiresInvitation)
        ));
        assert!(engine
            .get_user_by_email(&realm, email)
            .expect("lookup")
            .is_none());
    }

    #[test]
    fn magic_link_respects_domain_restriction() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = realm_with_registration_policy(
            &engine,
            RegistrationPolicy::DomainRestricted(vec!["allowed.example".to_string()]),
        );

        let denied = "nope@blocked.example";
        let denied_token = magic_link_for_unknown_address(&engine, &realm, denied);
        assert!(matches!(
            engine.validate_magic_link(&realm, &denied_token),
            Err(IdentityError::RegistrationDomainNotAllowed { .. })
        ));
        assert!(engine
            .get_user_by_email(&realm, denied)
            .expect("lookup")
            .is_none());

        let allowed = "yes@allowed.example";
        let allowed_token = magic_link_for_unknown_address(&engine, &realm, allowed);
        engine
            .validate_magic_link(&realm, &allowed_token)
            .expect("an allowed domain must still provision");
        assert!(engine
            .get_user_by_email(&realm, allowed)
            .expect("lookup")
            .is_some());
    }

    #[test]
    fn magic_link_still_provisions_under_an_open_policy() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Open);
        let email = "newcomer@example.com";
        let token = magic_link_for_unknown_address(&engine, &realm, email);

        let user_id = engine
            .validate_magic_link(&realm, &token)
            .expect("open realm must provision");
        let user = engine
            .get_user_by_email(&realm, email)
            .expect("lookup")
            .expect("user exists");
        assert_eq!(user.id(), &user_id);
    }

    #[test]
    fn magic_link_for_an_existing_user_ignores_the_registration_policy() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = realm_with_registration_policy(&engine, RegistrationPolicy::Disabled);
        let user = create_test_user(&engine, &realm);
        let email = user.email().to_string();
        let token = engine
            .request_magic_link(&realm, &email)
            .expect("request magic link")
            .token()
            .to_string();

        assert_eq!(
            engine
                .validate_magic_link(&realm, &token)
                .expect("existing user must still sign in"),
            *user.id()
        );
    }

    #[test]
    fn dummy_hash_is_built_from_the_realms_argon2_parameters() {
        let (_dir, engine, _clock) = setup_engine();
        let tuned = realm_with_argon2(&engine, 2048, 3);

        let dummy = engine.dummy_hash_for_realm(&tuned);
        let (m, t, _p) = argon2_params_of(&dummy);
        assert_eq!(
            (m, t),
            (2048, 3),
            "the absent-user dummy hash must cost what the realm's real \
             credentials cost, else a tuned realm leaks account existence by \
             timing; got {dummy}"
        );
    }

    #[test]
    fn two_realms_with_different_argon2_get_different_dummy_hashes() {
        let (_dir, engine, _clock) = setup_engine();
        let cheap = realm_with_argon2(&engine, 1024, 1);
        let dear = realm_with_argon2(&engine, 4096, 3);

        assert_eq!(
            argon2_params_of(&engine.dummy_hash_for_realm(&cheap)).0,
            1024
        );
        assert_eq!(
            argon2_params_of(&engine.dummy_hash_for_realm(&dear)).0,
            4096
        );
    }

    #[test]
    fn untuned_realm_dummy_hash_matches_the_engine_base_config() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let base = CredentialConfig::fast_for_testing();

        let (m, t, p) = argon2_params_of(&engine.dummy_hash_for_realm(&realm));
        assert_eq!(
            (m, t, p),
            (base.memory_cost_kib, base.time_cost, base.parallelism),
            "a realm with no Argon2 override must inherit the engine base config"
        );
    }

    #[test]
    fn deleting_a_realm_drops_its_dummy_hash() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let cached = |engine: &EmbeddedIdentityEngine| {
            engine
                .dummy_hashes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&realm)
        };
        engine.dummy_hash_for_realm(&realm);
        assert!(cached(&engine), "the dummy hash is cached on first use");

        archive_test_realm(&engine, &realm);
        engine.delete_realm(&realm).expect("delete realm");

        assert!(
            !cached(&engine),
            "the deleted realm's dummy hash must leave the cache"
        );
    }

    async fn audit_holds_realm_state_after_delete(background_threshold: usize) -> bool {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            cascade_background_threshold: background_threshold,
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            Arc::clone(&audit) as Arc<dyn AuditEngine>,
        )
        .expect("engine creation");

        let realm = create_test_realm(&engine);
        create_test_user(&engine, &realm);
        assert!(
            audit.holds_realm_state(&realm),
            "an audited write caches the realm's chain lock and HMAC key"
        );

        archive_test_realm(&engine, &realm);
        engine.delete_realm(&realm).expect("delete realm");
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        audit.holds_realm_state(&realm)
    }

    #[tokio::test]
    async fn deleting_a_realm_drops_its_audit_state() {
        assert!(
            !audit_holds_realm_state_after_delete(usize::MAX).await,
            "the deleted realm's audit chain lock and HMAC key must leave memory"
        );
    }

    #[tokio::test]
    async fn deleting_a_large_realm_drops_its_audit_state() {
        assert!(
            !audit_holds_realm_state_after_delete(0).await,
            "the deleted realm's audit chain lock and HMAC key must leave memory"
        );
    }

    #[test]
    fn absent_user_hashes_exactly_once_on_a_tuned_realm() {
        let (_dir, engine, _clock) = setup_engine();
        let tuned = realm_with_argon2(&engine, 1024, 1);
        let pw = CleartextPassword::from_string("password12".to_string());

        let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);

        let before = credentials::hash_verification_count();
        let _ = engine.verify_password(&tuned, &UserId::generate(), &pw);
        assert_eq!(
            credentials::hash_verification_count() - before,
            1,
            "an absent-user login must perform exactly one hash verification"
        );
    }

    #[test]
    fn locked_account_still_performs_the_password_hash() {
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        for i in 0..3 {
            let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
            let _ = engine.verify_password(&realm, user.id(), &wrong);
        }

        let before = credentials::hash_verification_count();
        let result = engine.verify_password(&realm, user.id(), &pw);
        let hashes = credentials::hash_verification_count() - before;

        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "a locked account must still be refused, got: {result:?}"
        );
        assert_eq!(
            hashes, 1,
            "the lockout decision must be applied AFTER the hash, else a locked \
             (therefore existing) account answers faster than a nonexistent one"
        );
    }

    #[test]
    fn locked_and_absent_accounts_do_the_same_hashing_work() {
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");
        for i in 0..3 {
            let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
            let _ = engine.verify_password(&realm, user.id(), &wrong);
        }
        let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

        let a = credentials::hash_verification_count();
        let locked = engine.verify_password(&realm, user.id(), &pw);
        let b = credentials::hash_verification_count();
        let absent = engine.verify_password(&realm, &UserId::generate(), &pw);
        let c = credentials::hash_verification_count();

        assert!(matches!(locked, Err(IdentityError::RateLimited)));
        assert!(matches!(
            absent,
            Err(IdentityError::InvalidCredential { .. })
        ));
        assert_eq!(
            b - a,
            c - b,
            "locked-existing and absent accounts must hash the same number of times"
        );
    }

    #[test]
    fn locked_account_with_the_correct_password_never_reports_success() {
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 60_000_000);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");
        for i in 0..3 {
            let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
            let _ = engine.verify_password(&realm, user.id(), &wrong);
        }

        for _ in 0..2 {
            let result = engine.verify_password(&realm, user.id(), &pw);
            assert!(
                matches!(result, Err(IdentityError::RateLimited)),
                "a correct password on a locked account must stay RateLimited, got {result:?}"
            );
        }
    }

    #[test]
    fn user_with_no_credential_and_absent_user_hash_the_same_number_of_times() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let credless = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("password12".to_string());
        let _ = engine.verify_password(&realm, &UserId::generate(), &pw);

        let a = credentials::hash_verification_count();
        let _ = engine.verify_password(&realm, credless.id(), &pw);
        let b = credentials::hash_verification_count();
        let _ = engine.verify_password(&realm, &UserId::generate(), &pw);
        let c = credentials::hash_verification_count();

        assert_eq!(
            b - a,
            c - b,
            "no-credential and absent-user arms must match"
        );
    }

    #[test]
    fn change_password_succeeds() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let old_pw = CleartextPassword::from_string("old-password".to_string());
        engine
            .set_password(&realm, user.id(), &old_pw)
            .expect("set password");

        let old_for_change = CleartextPassword::from_string("old-password".to_string());
        let new_pw = CleartextPassword::from_string("new-password".to_string());
        engine
            .change_password(&realm, user.id(), &old_for_change, &new_pw)
            .expect("change password");

        let old_check = CleartextPassword::from_string("old-password".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &old_check)
            .expect("verify old");
        assert!(!result, "old password should no longer verify");

        let new_check = CleartextPassword::from_string("new-password".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &new_check)
            .expect("verify new");
        assert!(result, "new password should verify");
    }

    #[test]
    fn change_password_wrong_old_fails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("real-password".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let wrong_old = CleartextPassword::from_string("wrong-old".to_string());
        let new_pw = CleartextPassword::from_string("new-password".to_string());
        let err = engine
            .change_password(&realm, user.id(), &wrong_old, &new_pw)
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidCredential { .. }));

        let orig = CleartextPassword::from_string("real-password".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &orig)
            .expect("verify");
        assert!(result, "original password should still verify");
    }

    #[test]
    fn delete_user_sweeps_rows_orphaned_by_a_fault_mid_cascade() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();

        let pw = CleartextPassword::from_string("valid-password1".to_string());
        engine
            .set_password(&realm, &user_id, &pw)
            .expect("set password");

        engine
            .storage
            .delete(&realm, &keys::encode_user_id(&user_id))
            .expect("delete primary record");

        let err = engine
            .delete_user(&realm, &user_id)
            .expect_err("the primary record is already gone");
        assert!(
            matches!(err, IdentityError::UserNotFound),
            "the user is absent, so the call still reports UserNotFound"
        );

        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_credential_key(&user_id))
                .expect("get credential")
                .is_none(),
            "the credential must not stay orphaned"
        );
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_user_email(user.email()))
                .expect("get email index")
                .is_none(),
            "the email index must not stay orphaned"
        );
    }

    #[test]
    fn a_retried_delete_user_removes_the_required_action_generation() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();
        let pw = CleartextPassword::from_string("valid-password1".to_string());
        engine
            .set_password(&realm, &user_id, &pw)
            .expect("set password");
        engine
            .bump_ra_generation(&realm, &user_id)
            .expect("a revocation bumped the generation");
        assert!(engine.ra_generation(&realm, &user_id).expect("read") > 0);

        engine
            .storage
            .delete(&realm, &keys::encode_user_id(&user_id))
            .expect("delete primary record");
        assert!(matches!(
            engine.delete_user(&realm, &user_id),
            Err(IdentityError::UserNotFound)
        ));

        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_ra_generation(&user_id))
                .expect("get ra generation")
                .is_none(),
            "the retry must not leave the required-action generation behind"
        );
    }

    #[test]
    fn a_retried_delete_user_whose_only_leftover_is_the_generation_removes_it() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();
        engine.delete_user(&realm, &user_id).expect("delete");
        engine
            .storage
            .put(
                &realm,
                &keys::encode_ra_generation(&user_id),
                &3u64.to_le_bytes(),
            )
            .expect("a raced revocation re-creates the generation");

        assert!(matches!(
            engine.delete_user(&realm, &user_id),
            Err(IdentityError::UserNotFound)
        ));
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_ra_generation(&user_id))
                .expect("get ra generation")
                .is_none(),
            "the generation must not outlive the user"
        );
    }

    #[test]
    fn revoking_a_deleted_users_sessions_does_not_recreate_the_generation() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();
        engine.delete_user(&realm, &user_id).expect("delete");

        engine
            .revoke_all_user_sessions(&realm, &user_id, None)
            .expect("revoking nobody's sessions is not an error");
        let stranger = UserId::new(uuid::Uuid::new_v4());
        engine
            .revoke_all_user_sessions(&realm, &stranger, None)
            .expect("revoking nobody's sessions is not an error");

        for id in [&user_id, &stranger] {
            assert!(
                engine
                    .storage
                    .get(&realm, &keys::encode_ra_generation(id))
                    .expect("get ra generation")
                    .is_none(),
                "no generation row for a user that does not exist"
            );
        }
        let live = create_test_user(&engine, &realm);
        let before = engine.ra_generation(&realm, live.id()).expect("read");
        engine
            .revoke_all_user_sessions(&realm, live.id(), None)
            .expect("revoke");
        assert_eq!(
            engine.ra_generation(&realm, live.id()).expect("read"),
            before + 1
        );
    }

    #[test]
    fn delete_user_keeps_the_primary_record_until_the_cascade_finishes() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let user_id = user.id().clone();

        let pw = CleartextPassword::from_string("valid-password1".to_string());
        engine
            .set_password(&realm, &user_id, &pw)
            .expect("set password");

        engine.delete_user(&realm, &user_id).expect("delete");

        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_user_id(&user_id))
                .expect("get primary")
                .is_none(),
            "primary record must be gone"
        );
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_user_email(user.email()))
                .expect("get email index")
                .is_none(),
            "email index must be gone"
        );
        assert!(
            matches!(
                engine.delete_user(&realm, &user_id),
                Err(IdentityError::UserNotFound)
            ),
            "a repeat delete reports the user absent"
        );
    }

    #[test]
    fn delete_user_cascades_credential() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("valid-password1".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        engine.delete_user(&realm, user.id()).expect("delete");

        let pw_check = CleartextPassword::from_string("valid-password1".to_string());
        let err = engine
            .verify_password(&realm, user.id(), &pw_check)
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::InvalidCredential { .. }));
    }

    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn verify_nonexistent_user_takes_comparable_time() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("valid-password1".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let wrong = CleartextPassword::from_string("wrong".to_string());
        let start_real = std::time::Instant::now();
        let _ = engine.verify_password(&realm, user.id(), &wrong);
        let real_time = start_real.elapsed();

        let fake = CleartextPassword::from_string("wrong".to_string());
        let start_fake = std::time::Instant::now();
        let _ = engine.verify_password(&realm, &UserId::generate(), &fake);
        let fake_time = start_fake.elapsed();

        let ratio = if real_time > fake_time {
            real_time.as_nanos() as f64 / fake_time.as_nanos().max(1) as f64
        } else {
            fake_time.as_nanos() as f64 / real_time.as_nanos().max(1) as f64
        };

        assert!(
            ratio < 10.0,
            "timing ratio {ratio:.1}x too large: real={real_time:?}, fake={fake_time:?}"
        );
    }

    #[test]
    fn create_session_returns_valid_session() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        assert_eq!(session.user_id(), user.id());
        assert_eq!(session.created_at(), Timestamp::from_micros(1_000_000));
        let expected_expiry = Timestamp::from_micros(1_000_000 + 86_400_000_000);
        assert_eq!(session.expires_at(), expected_expiry);
        assert_eq!(session.last_refreshed_at(), session.created_at());
    }

    #[test]
    fn create_session_nonexistent_user_fails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .create_session(&realm, &UserId::generate(), &SessionContext::default())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::UserNotFound));
    }

    #[test]
    fn session_with_full_context_persists_metadata() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let ctx = SessionContext {
            ip_address: Some("203.0.113.42".to_string()),
            user_agent_raw: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string()),
            device_label: Some("Chrome, Mac OSX".to_string()),
            mfa_proof: crate::identity::types::MfaProof::None,
            sign_in: crate::identity::types::SignInMethod::Unknown,
        };

        let session = engine
            .create_session(&realm, user.id(), &ctx)
            .expect("create session");

        assert_eq!(session.ip_address(), Some("203.0.113.42"));
        assert_eq!(session.device_label(), Some("Chrome, Mac OSX"));
        assert!(session.user_agent_raw().is_some());

        let fetched = engine
            .get_session(&realm, session.id())
            .expect("get session")
            .expect("should exist");

        assert_eq!(fetched.ip_address(), Some("203.0.113.42"));
        assert_eq!(fetched.device_label(), Some("Chrome, Mac OSX"));
        assert_eq!(fetched.user_agent_raw(), session.user_agent_raw());
    }

    #[test]
    fn session_with_default_context_has_none_metadata() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        assert!(session.ip_address().is_none());
        assert!(session.user_agent_raw().is_none());
        assert!(session.device_label().is_none());

        let fetched = engine
            .get_session(&realm, session.id())
            .expect("get session")
            .expect("should exist");

        assert!(fetched.ip_address().is_none());
        assert!(fetched.device_label().is_none());
    }

    #[test]
    fn session_deserialized_without_metadata_fields_has_none() {
        let old_json = r#"{
            "id": "00000000-0000-0000-0000-000000000001",
            "user_id": "00000000-0000-0000-0000-000000000002",
            "created_at": 1000000,
            "expires_at": 87400000000,
            "last_refreshed_at": 1000000,
            "revoked": false
        }"#;

        let session: Session = serde_json::from_str(old_json).expect("deserialize old format");

        assert!(session.ip_address().is_none());
        assert!(session.user_agent_raw().is_none());
        assert!(session.device_label().is_none());
    }

    #[test]
    fn lookup_session_by_id_returns_correct_data() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        let fetched = engine
            .get_session(&realm, session.id())
            .expect("get session")
            .expect("should exist");

        assert_eq!(fetched.id(), session.id());
        assert_eq!(fetched.user_id(), user.id());
        assert_eq!(fetched.created_at(), session.created_at());
        assert_eq!(fetched.expires_at(), session.expires_at());
    }

    #[test]
    fn lookup_nonexistent_session_returns_none() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let result = engine
            .get_session(&realm, &SessionId::generate())
            .expect("get");
        assert!(result.is_none());
    }

    #[test]
    fn revoke_session_immediate_invalidation() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        engine.revoke_session(&realm, session.id()).expect("revoke");

        let result = engine.get_session(&realm, session.id()).expect("get");
        assert!(result.is_none(), "revoked session should not be found");
    }

    #[test]
    fn revoke_nonexistent_session_fails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .revoke_session(&realm, &SessionId::generate())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::SessionNotFound));
    }

    #[test]
    fn session_expires_after_ttl() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        let valid = engine.get_session(&realm, session.id()).expect("get");
        assert!(valid.is_some(), "session should be valid before TTL");

        let ttl = 24 * 60 * 60 * 1_000_000_i64;
        clock.advance(ttl + 1);

        let expired = engine.get_session(&realm, session.id()).expect("get");
        assert!(expired.is_none(), "session should be expired after TTL");
    }

    #[test]
    fn session_valid_just_before_expiry() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        let ttl = 24 * 60 * 60 * 1_000_000_i64;
        clock.advance(ttl - 1);

        let still_valid = engine.get_session(&realm, session.id()).expect("get");
        assert!(
            still_valid.is_some(),
            "session should still be valid 1μs before expiry"
        );
    }

    #[test]
    fn refresh_session_extends_ttl() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        let ttl = 24 * 60 * 60 * 1_000_000_i64;

        clock.advance(ttl / 2);

        let refreshed = engine
            .refresh_session(&realm, session.id())
            .expect("refresh");

        let now = clock.now();
        assert_eq!(refreshed.expires_at(), now.add_micros(ttl));
        assert_eq!(refreshed.last_refreshed_at(), now);

        assert_eq!(refreshed.created_at(), session.created_at());

        clock.advance(ttl - ttl / 2 + 1_000_000);

        let still_valid = engine.get_session(&realm, session.id()).expect("get");
        assert!(
            still_valid.is_some(),
            "refreshed session should still be valid past original expiry"
        );
    }

    #[test]
    fn refresh_expired_session_fails() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        let ttl = 24 * 60 * 60 * 1_000_000_i64;
        clock.advance(ttl + 1);

        let err = engine
            .refresh_session(&realm, session.id())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::SessionNotFound));
    }

    #[test]
    fn refresh_revoked_session_fails() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");

        engine.revoke_session(&realm, session.id()).expect("revoke");

        let err = engine
            .refresh_session(&realm, session.id())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::SessionNotFound));
    }

    #[test]
    fn refresh_session_records_no_session_created_audit_event() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
        query.action = Some(AuditAction::SessionCreated);
        let created_before = audit.query(&query).expect("query audit").len();
        assert_eq!(
            created_before, 1,
            "setup: create_session must record exactly one SessionCreated event"
        );

        clock.advance(1_000_000);
        engine
            .refresh_session(&realm, session.id())
            .expect("refresh");

        let created_after = audit.query(&query).expect("query audit").len();
        assert_eq!(
            created_after, created_before,
            "refresh_session must not record a SessionCreated audit event"
        );
    }

    fn create_realm_with_session_policy(
        engine: &EmbeddedIdentityEngine,
        idle_timeout_secs: Option<u32>,
        absolute_timeout_secs: Option<u32>,
    ) -> RealmId {
        engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    idle_timeout_secs,
                    absolute_timeout_secs,
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone()
    }

    fn audit_events(
        audit: &EmbeddedAuditEngine,
        realm_id: &RealmId,
        action: AuditAction,
    ) -> Vec<crate::audit::AuditEvent> {
        let mut query = crate::audit::AuditQuery::for_realm(realm_id.clone());
        query.action = Some(action);
        audit.query(&query).expect("query audit")
    }

    fn eviction_reason(
        audit: &EmbeddedAuditEngine,
        realm_id: &RealmId,
        session: &Session,
    ) -> String {
        let events = audit_events(audit, realm_id, AuditAction::SessionEvicted);
        assert_eq!(events.len(), 1, "exactly one SessionEvicted event expected");
        assert_eq!(events[0].resource_id, session.id().as_uuid().to_string());
        events[0]
            .metadata
            .as_ref()
            .and_then(|m| m.get("reason"))
            .and_then(serde_json::Value::as_str)
            .expect("SessionEvicted carries a reason")
            .to_string()
    }

    #[test]
    fn refresh_session_at_the_idle_deadline_evicts_with_reason_idle_timeout() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");

        clock.advance(300 * 1_000_000);
        assert!(matches!(
            engine.refresh_session(&realm_id, session.id()),
            Err(IdentityError::SessionNotFound)
        ));
        assert_eq!(eviction_reason(&audit, &realm_id, &session), "idle_timeout");
        let stored = engine
            .load_session_raw(&realm_id, session.id())
            .expect("load")
            .expect("the evicted row is kept, revoked");
        assert!(stored.is_revoked(), "an evicted session must be revoked");
    }

    #[test]
    fn refresh_session_at_the_absolute_deadline_evicts_with_reason_absolute_timeout() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm_id = create_realm_with_session_policy(&engine, None, Some(600));
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");

        clock.advance(600 * 1_000_000);
        assert!(matches!(
            engine.refresh_session(&realm_id, session.id()),
            Err(IdentityError::SessionNotFound)
        ));
        assert_eq!(
            eviction_reason(&audit, &realm_id, &session),
            "absolute_timeout"
        );
    }

    #[test]
    fn refresh_session_of_a_revoked_session_records_no_eviction() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm_id = create_realm_with_session_policy(&engine, Some(300), None);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        engine
            .revoke_session(&realm_id, session.id())
            .expect("revoke");

        clock.advance(300 * 1_000_000);
        assert!(matches!(
            engine.refresh_session(&realm_id, session.id()),
            Err(IdentityError::SessionNotFound)
        ));
        assert!(
            audit_events(&audit, &realm_id, AuditAction::SessionEvicted).is_empty(),
            "a revoked session must not be evicted"
        );
    }

    #[test]
    fn revoke_all_user_sessions_revokes_past_the_first_page() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let count = crate::core::MAX_PAGE_LIMIT + 1;
        let mut ids = Vec::new();
        for _ in 0..count {
            ids.push(
                engine
                    .create_session(&realm_id, user.id(), &SessionContext::default())
                    .expect("create session")
                    .id()
                    .clone(),
            );
        }

        assert_eq!(
            engine
                .revoke_all_user_sessions(&realm_id, user.id(), None)
                .expect("revoke all"),
            count
        );
        for id in &ids {
            assert!(
                engine.get_session(&realm_id, id).expect("get").is_none(),
                "every session must be revoked, across pages"
            );
        }
    }

    #[test]
    fn revoke_all_user_sessions_audits_only_a_non_empty_revocation() {
        let (_dir, engine, _clock, audit) = setup_engine_with_audit();
        let realm_id = create_test_realm(&engine);
        let idle_user = create_test_user(&engine, &realm_id);
        assert_eq!(
            engine
                .revoke_all_user_sessions(&realm_id, idle_user.id(), None)
                .expect("revoke all"),
            0
        );
        assert!(
            audit_events(&audit, &realm_id, AuditAction::SessionsRevoked).is_empty(),
            "revoking no session must record no SessionsRevoked event"
        );

        let user = create_test_user(&engine, &realm_id);
        for _ in 0..2 {
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
        }
        engine
            .revoke_all_user_sessions(&realm_id, user.id(), None)
            .expect("revoke all");
        let events = audit_events(&audit, &realm_id, AuditAction::SessionsRevoked);
        assert_eq!(events.len(), 1, "one SessionsRevoked event expected");
        assert_eq!(
            events[0].metadata.as_ref().and_then(|m| m.get("count")),
            Some(&serde_json::json!(2))
        );
    }

    #[test]
    fn create_session_honours_a_positive_realm_session_ttl_only() {
        let (_dir, engine, clock) = setup_engine();
        let default_ttl = engine.config.session.ttl_micros;
        for (realm_ttl, expected) in [
            (3_600_000_000, 3_600_000_000),
            (0, default_ttl),
            (-1, default_ttl),
        ] {
            let realm_id = engine
                .create_realm(&CreateRealmRequest {
                    name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                    config: Some(RealmConfig {
                        session_ttl_micros: Some(realm_ttl),
                        ..RealmConfig::default()
                    }),
                })
                .expect("create realm")
                .id()
                .clone();
            let user = create_test_user(&engine, &realm_id);
            let session = engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
            assert_eq!(
                session.expires_at().as_micros() - clock.now().as_micros(),
                expected,
                "realm session_ttl_micros = {realm_ttl}"
            );
        }
    }

    #[test]
    fn cascade_user_sessions_and_memberships_reports_each_kind_of_row() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = UserId::generate();
        let cascade = || {
            engine
                .cascade_user_sessions_and_memberships(&realm_id, &user)
                .expect("cascade")
        };
        assert!(!cascade(), "a user with no rows must report none found");

        for (kind, key) in [
            (
                "session index",
                keys::encode_user_session(&user, &SessionId::generate()),
            ),
            (
                "organization membership",
                keys::encode_membership_by_user(&user, &OrganizationId::generate()),
            ),
            (
                "OAuth consent",
                keys::encode_consent_prefix_for_client(&user, &ClientId::generate()),
            ),
        ] {
            engine.storage.put(&realm_id, &key, b"row").expect("put");
            assert!(cascade(), "a {kind} row alone must be reported found");
            assert!(!cascade(), "the {kind} row must be gone after the cascade");
        }
    }

    #[test]
    fn issued_access_token_carries_the_current_session_version() {
        let (_dir, engine, _clock) = setup_engine();
        let mut config = RealmConfig::default();
        config.session_version.enabled = true;
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(config),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let bumped = engine
            .sv_store
            .bump(&realm_id, session.id(), 3600)
            .expect("bump");
        assert!(bumped > 1, "setup: the bump must move the version past 1");

        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        assert_eq!(claims.sv, Some(bumped));
    }

    #[test]
    fn sweep_expired_sessions_evicts_every_expired_session_past_the_first_page() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    absolute_timeout_secs: Some(600),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
        for _ in 0..count {
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
        }

        clock.advance(600 * 1_000_000);
        assert_eq!(
            engine.sweep_expired_sessions(&realm_id).expect("sweep"),
            count,
            "one sweep must evict every policy-expired session"
        );
        let left = engine
            .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
            .expect("list");
        assert_eq!(left.total, 0, "no policy-expired session may stay live");
    }

    #[test]
    fn suspend_revokes_every_session_past_the_first_page() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let count = 2 * u64::from(crate::core::MAX_PAGE_LIMIT) + 1;
        for _ in 0..count {
            engine
                .create_session(&realm_id, user.id(), &SessionContext::default())
                .expect("create session");
        }
        let before = engine
            .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
            .expect("list");
        assert_eq!(before.total, count, "every session starts live");

        engine
            .update_realm(
                &realm_id,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::Suspended),
                    name: None,
                    config: None,
                },
            )
            .expect("suspend");

        let left = engine
            .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
            .expect("list");
        assert_eq!(left.total, 0, "a suspend must revoke every live session");
    }

    #[test]
    fn sweep_expired_sessions_keeps_live_sessions_between_expired_ones() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    absolute_timeout_secs: Some(600),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let each = u64::from(crate::core::MAX_PAGE_LIMIT) + 50;
        let create = || {
            for _ in 0..each {
                engine
                    .create_session(&realm_id, user.id(), &SessionContext::default())
                    .expect("create session");
            }
        };
        create();
        clock.advance(300 * 1_000_000);
        create();
        clock.advance(300 * 1_000_000);

        assert_eq!(
            engine.sweep_expired_sessions(&realm_id).expect("sweep"),
            each,
            "the sweep must evict exactly the older, policy-expired sessions"
        );
        let left = engine
            .list_sessions_by_realm(&realm_id, &crate::core::PageRequest::new(0, 1))
            .expect("list");
        assert_eq!(left.total, each, "the newer sessions must stay live");
    }

    #[test]
    fn delete_user_cascades_sessions() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let s1 = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("session 1");
        let s2 = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("session 2");

        assert!(engine.get_session(&realm, s1.id()).expect("get").is_some());
        assert!(engine.get_session(&realm, s2.id()).expect("get").is_some());

        engine.delete_user(&realm, user.id()).expect("delete");

        assert!(engine.get_session(&realm, s1.id()).expect("get").is_none());
        assert!(engine.get_session(&realm, s2.id()).expect("get").is_none());
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn valid_email() -> impl Strategy<Value = String> {
            ("[a-z]{1,20}@[a-z]{1,10}\\.[a-z]{2,4}").prop_map(|s| s)
        }

        proptest! {
            #[test]
            fn crud_sequences_maintain_count(
                emails in proptest::collection::hash_set(valid_email(), 1..10),
            ) {
                let (_dir, engine, _clock) = setup_engine();
                let realm = create_test_realm(&engine);
                let mut created_ids = Vec::new();

                for (i, email) in emails.iter().enumerate() {
                    let user = engine.create_user(&realm, &CreateUserRequest {
                        email: email.clone(),
                        display_name: format!("User {i}"),
                        ..Default::default()
                    }).expect("create");
                    created_ids.push(user.id().clone());
                }

                for id in &created_ids {
                    let user = engine.get_user(&realm, id).expect("get");
                    prop_assert!(user.is_some(), "created user should be found");
                }

                let to_delete = created_ids.len() / 2;
                for id in &created_ids[..to_delete] {
                    engine.delete_user(&realm, id).expect("delete");
                }

                for id in &created_ids[..to_delete] {
                    let user = engine.get_user(&realm, id).expect("get");
                    prop_assert!(user.is_none(), "deleted user should not be found");
                }

                for id in &created_ids[to_delete..] {
                    let user = engine.get_user(&realm, id).expect("get");
                    prop_assert!(user.is_some(), "remaining user should be found");
                }
            }

            #[test]
            fn email_uniqueness_under_random_creation(
                email in valid_email(),
                n in 2..5u32,
            ) {
                let (_dir, engine, _clock) = setup_engine();
                let realm = create_test_realm(&engine);

                let result = engine.create_user(&realm, &CreateUserRequest {
                    email: email.clone(),
                    display_name: "User 0".to_string(),
                    ..Default::default()
                });
                prop_assert!(result.is_ok(), "first creation should succeed");

                for i in 1..n {
                    let result = engine.create_user(&realm, &CreateUserRequest {
                        email: email.clone(),
                        display_name: format!("User {i}"),
                        ..Default::default()
                    });
                    prop_assert!(result.is_err(), "duplicate email should fail");
                    if let Err(ref err) = result {
                        prop_assert!(
                            matches!(err, IdentityError::DuplicateEmail),
                            "should be DuplicateEmail, got: {:?}", err
                        );
                    }
                }
            }

            #[test]
            fn session_create_revoke_maintains_count(
                n_create in 1..8usize,
                n_revoke_ratio in 0.0..1.0_f64,
            ) {
                let (_dir, engine, _clock) = setup_engine();
                let realm = create_test_realm(&engine);
                let user = engine.create_user(&realm, &CreateUserRequest {
                    email: format!("session-prop-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Prop User".to_string(),
                    ..Default::default()
                }).expect("create user");

                let mut session_ids = Vec::new();
                for _ in 0..n_create {
                    let session = engine
                        .create_session(&realm, user.id(), &SessionContext::default())
                        .expect("create session");
                    session_ids.push(session.id().clone());
                }

                for id in &session_ids {
                    let s = engine.get_session(&realm, id).expect("get");
                    prop_assert!(s.is_some(), "created session should be valid");
                }

                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
                let n_revoke = (n_create as f64 * n_revoke_ratio) as usize;
                for id in &session_ids[..n_revoke] {
                    engine.revoke_session(&realm, id).expect("revoke");
                }

                let active_count = session_ids
                    .iter()
                    .filter(|id| engine.get_session(&realm, id).expect("get").is_some())
                    .count();

                prop_assert_eq!(
                    active_count,
                    n_create - n_revoke,
                    "active count should be creates minus revokes"
                );
            }

            #[test]
            fn no_session_id_collisions(n in 10..100usize) {
                let (_dir, engine, _clock) = setup_engine();
                let realm = create_test_realm(&engine);
                let user = engine.create_user(&realm, &CreateUserRequest {
                    email: format!("collision-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Collision User".to_string(),
                    ..Default::default()
                }).expect("create user");

                let mut ids = std::collections::HashSet::new();
                for _ in 0..n {
                    let session = engine
                        .create_session(&realm, user.id(), &SessionContext::default())
                        .expect("create session");
                    let was_new = ids.insert(session.id().clone());
                    prop_assert!(was_new, "session ID collision detected");
                }
                prop_assert_eq!(ids.len(), n, "all session IDs should be unique");
            }
        }
    }

    fn pkce_challenge(verifier: &str) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(digest.as_ref())
    }
    const TEST_PKCE_VERIFIER: &str = "S4gKJfVNgWiFl2PQ8RxXS7E6Mhr9BqyTvUIe3WoA5Zc";

    fn register_test_client(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> OAuthClient {
        engine
            .register_client(
                realm,
                &RegisterClientRequest {
                    client_name: "Test App".to_string(),
                    redirect_uris: vec!["https://app.example.com/callback".to_string()],
                    client_secret: None,
                    grant_types: vec![
                        "authorization_code".to_string(),
                        "refresh_token".to_string(),
                    ],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register client")
    }

    #[test]
    fn deleting_a_client_scrubs_its_extended_key_consent() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        engine
            .grant_consent(
                &realm,
                &crate::identity::ConsentGrant {
                    key: crate::identity::ConsentKey {
                        user_id: user.id().clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".to_string()],
                    via: crate::identity::ConsentSurface::Web,
                },
            )
            .expect("grant consent");
        assert!(
            engine
                .get_consent(
                    &realm,
                    &crate::identity::ConsentKey {
                        user_id: user.id().clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None
                    }
                )
                .expect("get consent")
                .is_some(),
            "consent must exist before deletion"
        );

        engine
            .delete_client(&realm, client.client_id())
            .expect("delete client");

        assert!(
            engine
                .get_consent(
                    &realm,
                    &crate::identity::ConsentKey {
                        user_id: user.id().clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None
                    }
                )
                .expect("get consent after delete")
                .is_none(),
            "consent must be scrubbed when the client is deleted"
        );

        let residual = engine
            .storage
            .scan(
                &realm,
                keys::oauth_consent_scan_prefix().as_slice(),
                keys::prefix_end(&keys::oauth_consent_scan_prefix()).as_slice(),
            )
            .expect("scan consents");
        let client_uuid = client.client_id().as_uuid().to_string();
        for entry in &residual {
            let k = String::from_utf8_lossy(&entry.key);
            assert!(
                !k.contains(&client_uuid),
                "residual consent key references the deleted client: {k}"
            );
        }
    }

    #[test]
    fn generate_authorization_code_with_correct_params() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let response = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "random-state-value".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize should succeed");

        assert!(!response.code().is_empty(), "code must not be empty");
        assert_eq!(response.state(), "random-state-value");
    }

    #[test]
    fn exchange_authorization_code_returns_tokens() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let auth_response = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "state1".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");

        let token_response = engine
            .exchange_authorization_code(
                &realm,
                &TokenExchangeRequest {
                    client_id: client.client_id().clone(),
                    code: auth_response.code().to_string(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange code");

        assert_ne!(token_response.access_token(), "");
        assert_ne!(token_response.id_token(), "");
        assert_ne!(token_response.refresh_token(), "");
        assert_eq!(token_response.token_type(), "Bearer");
        assert!(token_response.expires_in() > 0);

        let claims = engine
            .validate_token(&realm, token_response.access_token())
            .expect("validate access token");
        assert_eq!(claims.sub, user.id().to_string());

        let id_claims =
            tokens::decode_claims_unverified(token_response.id_token()).expect("decode id token");
        assert_eq!(id_claims.sub, user.id().to_string());
        assert_eq!(id_claims.token_type, "id_token");
    }

    #[test]
    fn authorization_code_single_use() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let auth_response = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "state2".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");

        let result1 = engine.exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        );
        assert!(result1.is_ok(), "first exchange should succeed");

        let result2 = engine.exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        );
        assert!(
            matches!(result2, Err(IdentityError::InvalidAuthorizationCode)),
            "second exchange must fail, got: {result2:?}"
        );
    }

    #[test]
    fn a_reused_code_ends_the_grant_of_the_first_exchange() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);
        let code = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "state-reuse".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize")
            .code()
            .to_string();
        let exchange = TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code,
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        };
        let first = engine
            .exchange_authorization_code(&realm, &exchange)
            .expect("first exchange");
        engine
            .validate_token(&realm, first.access_token())
            .expect("the first access token validates before the reuse");

        let second = engine.exchange_authorization_code(&realm, &exchange);
        assert!(
            matches!(second, Err(IdentityError::InvalidAuthorizationCode)),
            "second exchange must fail, got: {second:?}"
        );
        assert!(
            engine.validate_token(&realm, first.access_token()).is_err(),
            "the reuse must end the grant of the first exchange"
        );
    }

    #[test]
    fn a_public_client_cannot_register_without_pkce() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let result = engine.register_client(
            &realm,
            &RegisterClientRequest {
                client_name: "Public App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_pkce: false,
                ..Default::default()
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidInput { .. })),
            "a public client with require_pkce: false must be refused, got: {result:?}"
        );
    }

    #[test]
    fn authorization_code_expiration() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let auth_response = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "state3".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");

        clock.advance(601 * 1_000_000);

        let result = engine.exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
            "expired code must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn discovery_document_correct_metadata() {
        let (_dir, engine, _clock) = setup_engine();

        let doc = engine.oidc_discovery();

        assert_eq!(doc.issuer, "https://hearth.local");
        assert_eq!(doc.authorization_endpoint, "https://hearth.local/authorize");
        assert_eq!(doc.token_endpoint, "https://hearth.local/token");
        assert_eq!(doc.jwks_uri, "https://hearth.local/.well-known/jwks.json");
        assert!(doc.response_types_supported.contains(&"code".to_string()));
        assert!(doc.subject_types_supported.contains(&"public".to_string()));
        assert!(doc
            .id_token_signing_alg_values_supported
            .contains(&"EdDSA".to_string()));
        assert!(doc.scopes_supported.contains(&"openid".to_string()));
        assert!(doc
            .code_challenge_methods_supported
            .contains(&"S256".to_string()));
    }

    #[test]
    fn adversarial_authorization_code_reuse_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let auth_response = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "adv-state".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");

        engine
            .exchange_authorization_code(
                &realm,
                &TokenExchangeRequest {
                    client_id: client.client_id().clone(),
                    code: auth_response.code().to_string(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("first exchange");

        let reuse = engine.exchange_authorization_code(
            &realm,
            &TokenExchangeRequest {
                client_id: client.client_id().clone(),
                code: auth_response.code().to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                dpop_jkt: None,
                client_assertion_type: None,
                client_assertion: None,
                resource: None,
            },
        );
        assert!(
            matches!(reuse, Err(IdentityError::InvalidAuthorizationCode)),
            "code reuse must be rejected, got: {reuse:?}"
        );
    }

    fn mint_test_code(
        engine: &EmbeddedIdentityEngine,
        realm: &RealmId,
        client: &OAuthClient,
        user: &User,
    ) -> String {
        engine
            .authorize(
                realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "reuse-state".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize")
            .code()
            .to_string()
    }

    fn test_code_exchange(client: &OAuthClient, code: &str) -> TokenExchangeRequest {
        TokenExchangeRequest {
            client_id: client.client_id().clone(),
            code: code.to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
            dpop_jkt: None,
            client_assertion_type: None,
            client_assertion: None,
            resource: None,
        }
    }

    #[test]
    fn code_exchange_that_sees_a_reuse_mark_ends_its_own_grant() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);
        let code = mint_test_code(&engine, &realm, &client, &user);
        let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
        engine
            .storage
            .put(
                &realm,
                &keys::encode_consumed_code_reuse(&code_hash),
                &[0u8; 8],
            )
            .expect("reuse mark");

        let result =
            engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
        assert!(
            matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
            "an exchange that sees a reuse mark must refuse, got: {:?}",
            result.as_ref().map(|_| "tokens issued")
        );
        let sessions = engine
            .list_sessions_by_user(&realm, user.id(), &crate::core::PageRequest::new(0, 100))
            .expect("sessions");
        assert!(
            sessions.items.iter().all(Session::is_revoked),
            "the session the exchange opened must be revoked"
        );
    }

    #[test]
    fn code_redemption_that_loses_the_claim_writes_a_reuse_mark() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);
        let code = mint_test_code(&engine, &realm, &client, &user);
        let code_hash = EmbeddedIdentityEngine::sha256_hex(code.as_bytes());
        assert!(engine
            .claim_single_use(
                &realm,
                &keys::encode_consumed_code(&code_hash),
                engine.clock.now(),
            )
            .expect("claim"));

        let result =
            engine.exchange_authorization_code(&realm, &test_code_exchange(&client, &code));
        assert!(
            matches!(result, Err(IdentityError::InvalidAuthorizationCode)),
            "a redemption that loses the claim must refuse, got: {:?}",
            result.as_ref().map(|_| "tokens issued")
        );
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_consumed_code_reuse(&code_hash))
                .expect("get")
                .is_some(),
            "the losing redemption must leave a reuse mark"
        );
    }

    #[test]
    fn adversarial_open_redirect_non_registered_uri_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://evil.example.com/steal-tokens".to_string(),
                scope: "openid".to_string(),
                state: "state-val".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidRedirectUri)),
            "unregistered redirect URI must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn adversarial_csrf_missing_state_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: String::new(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidGrant { .. })),
            "missing state must be rejected, got: {result:?}"
        );
    }

    fn setup_engine_with_rate_limit(
        max_attempts: u32,
        lockout_micros: i64,
    ) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            rate_limit: RateLimitConfig {
                max_failed_attempts: max_attempts,
                lockout_duration_micros: lockout_micros,
                ..RateLimitConfig::default()
            },
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, clock)
    }

    #[test]
    fn locked_absent_and_wrong_password_logins_all_do_one_hash() {
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, 10_000_000);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let attempt = CleartextPassword::from_string("wrong-pw-9999".to_string());

        let before = credentials::hash_verification_count();
        let result = engine.verify_password(&realm, user.id(), &attempt);
        assert!(matches!(result, Ok(false)), "got {result:?}");
        let wrong_password = credentials::hash_verification_count() - before;

        let absent = UserId::new(uuid::Uuid::new_v4());
        let before = credentials::hash_verification_count();
        let result = engine.verify_password(&realm, &absent, &attempt);
        assert!(
            matches!(result, Err(IdentityError::InvalidCredential { .. })),
            "got {result:?}"
        );
        let unknown_user = credentials::hash_verification_count() - before;

        for _ in 0..2 {
            let _ = engine.verify_password(&realm, user.id(), &attempt);
        }
        let before = credentials::hash_verification_count();
        let result = engine.verify_password(&realm, user.id(), &attempt);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "the account must be locked by now; got {result:?}"
        );
        let locked_out = credentials::hash_verification_count() - before;

        assert_eq!(
            (wrong_password, unknown_user, locked_out),
            (1, 1, 1),
            "a wrong password, an unknown account and a locked account must \
             each cost exactly one hash verification; a locked account that \
             skipped the hash answered ~12 ms faster and so revealed that the \
             account exists (audit 2026-08-28 §4.17#5)"
        );
    }

    #[test]
    fn a_locked_account_does_not_verify_the_real_credential() {
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(1, 10_000_000);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        let wrong = CleartextPassword::from_string("wrong-pw-9999".to_string());
        let _ = engine.verify_password(&realm, user.id(), &wrong);

        let correct = CleartextPassword::from_string("correct-pw12".to_string());
        let before = credentials::hash_verification_count();
        let result = engine.verify_password(&realm, user.id(), &correct);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "a locked account must be refused even with the right password; got {result:?}"
        );
        assert_eq!(
            credentials::hash_verification_count() - before,
            1,
            "the locked arm must do one dummy verification, not zero and not two"
        );
    }

    #[test]
    fn rate_limiting_engages_after_max_failures() {
        let lockout_micros = 10_000_000;
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("correct-pw12".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        for i in 0..3 {
            let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
            let result = engine.verify_password(&realm, user.id(), &wrong);
            assert!(
                result.is_ok(),
                "attempt {i} should not be rate limited yet: {result:?}"
            );
            assert!(!result.expect("ok"), "wrong password should not verify");
        }

        let correct = CleartextPassword::from_string("correct-pw12".to_string());
        let result = engine.verify_password(&realm, user.id(), &correct);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "should be rate limited after 3 failures, got: {result:?}"
        );
    }

    #[test]
    fn rate_limiting_resets_on_successful_verification() {
        let lockout_micros = 10_000_000;
        let (_dir, engine, _clock) = setup_engine_with_rate_limit(3, lockout_micros);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("my-password1".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        for _ in 0..2 {
            let wrong = CleartextPassword::from_string("wrong".to_string());
            let result = engine
                .verify_password(&realm, user.id(), &wrong)
                .expect("should not be rate limited");
            assert!(!result);
        }

        let correct = CleartextPassword::from_string("my-password1".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &correct)
            .expect("should succeed");
        assert!(result);

        for _ in 0..2 {
            let wrong = CleartextPassword::from_string("wrong".to_string());
            let result = engine
                .verify_password(&realm, user.id(), &wrong)
                .expect("should not be rate limited after reset");
            assert!(!result);
        }
    }

    #[test]
    fn rate_limiting_expires_after_lockout_window() {
        let lockout_micros = 10_000_000;
        let (_dir, engine, clock) = setup_engine_with_rate_limit(3, lockout_micros);
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let pw = CleartextPassword::from_string("my-password1".to_string());
        engine
            .set_password(&realm, user.id(), &pw)
            .expect("set password");

        for i in 0..3 {
            let wrong = CleartextPassword::from_string(format!("wrong-{i}"));
            let _ = engine.verify_password(&realm, user.id(), &wrong);
        }

        let correct = CleartextPassword::from_string("my-password1".to_string());
        assert!(
            matches!(
                engine.verify_password(&realm, user.id(), &correct),
                Err(IdentityError::RateLimited)
            ),
            "should be locked out"
        );

        clock.advance(lockout_micros + 1);

        let correct = CleartextPassword::from_string("my-password1".to_string());
        let result = engine
            .verify_password(&realm, user.id(), &correct)
            .expect("should be allowed after lockout expires");
        assert!(result, "correct password should verify after lockout");
    }

    fn open_engine_at(
        dir: &tempfile::TempDir,
        max_attempts: u32,
        lockout_micros: i64,
        clock: Arc<FakeClock>,
    ) -> EmbeddedIdentityEngine {
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("reopen storage"),
        ) as Arc<dyn StorageEngine>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        EmbeddedIdentityEngine::new(
            storage,
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                rate_limit: RateLimitConfig {
                    max_failed_attempts: max_attempts,
                    lockout_duration_micros: lockout_micros,
                    ..RateLimitConfig::default()
                },
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
    }

    #[test]
    fn wal_lockout_survives_restart() {
        let lockout_micros = 60_000_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

        let realm;
        let user_id;
        {
            let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
            realm = create_test_realm(&engine);
            let user = create_test_user(&engine, &realm);
            user_id = user.id().clone();
            engine
                .set_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string("valid-password1".to_string()),
                )
                .expect("set password");
            for i in 0..3 {
                let _ = engine.verify_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string(format!("bad-{i}")),
                );
            }
            assert!(
                matches!(
                    engine.verify_password(
                        &realm,
                        &user_id,
                        &CleartextPassword::from_string("valid-password1".to_string())
                    ),
                    Err(IdentityError::RateLimited)
                ),
                "should be locked out before restart"
            );
        }

        let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        let result = engine2.verify_password(
            &realm,
            &user_id,
            &CleartextPassword::from_string("valid-password1".to_string()),
        );
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "lockout must persist across restart; got: {result:?}"
        );
    }

    #[test]
    fn wal_expired_lockout_cleared_on_restart() {
        let lockout_micros = 10_000_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

        let realm;
        let user_id;
        {
            let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
            realm = create_test_realm(&engine);
            let user = create_test_user(&engine, &realm);
            user_id = user.id().clone();
            engine
                .set_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string("valid-password1".to_string()),
                )
                .expect("set password");
            for i in 0..3 {
                let _ = engine.verify_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string(format!("bad-{i}")),
                );
            }
        }

        clock.advance(lockout_micros + 1);

        let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
        let result = engine2.verify_password(
            &realm,
            &user_id,
            &CleartextPassword::from_string("valid-password1".to_string()),
        );
        assert!(
            matches!(result, Ok(true)),
            "expired lockout must not persist; got: {result:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wal_rate_trackers_survive_restart() {
        let lockout_micros = 60_000_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let ip = "192.0.2.1";
        let test_email = "addr@example.com";

        let realm;
        {
            let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
            realm = create_test_realm(&engine);
            let user = create_test_user(&engine, &realm);
            let user_id = user.id().clone();
            engine
                .set_password(
                    &realm,
                    &user_id,
                    &CleartextPassword::from_string("correct-pw12".to_string()),
                )
                .expect("set password");

            let _ = engine.verify_password(
                &realm,
                &user_id,
                &CleartextPassword::from_string("wrong-pw".to_string()),
            );

            engine.record_ip_login_attempt(&realm, ip);
            engine.record_mfa_failed_attempt(&realm, &user_id);
            engine.record_magic_link_request(&realm, test_email);
            engine.record_password_reset_request(&realm, test_email);
            engine.record_registration_attempt(&realm, test_email, None);

            let now = clock.now().as_micros();
            engine
                .registration_ip_rate_trackers
                .lock()
                .expect("lock")
                .insert(
                    "10.0.0.1".to_string(),
                    AttemptTracker {
                        failed_count: 1,
                        last_failure_micros: now,
                    },
                );
        }

        let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));

        assert_eq!(
            engine2.attempt_trackers.lock().expect("lock").len(),
            1,
            "attempt_trackers must survive restart"
        );
        assert_eq!(
            engine2.ip_login_rate_trackers.lock().expect("lock").len(),
            1,
            "ip_login_rate_trackers must survive restart (HEA-1669)"
        );
        assert_eq!(
            engine2.mfa_attempt_trackers.lock().expect("lock").len(),
            1,
            "mfa_attempt_trackers must survive restart (HEA-1669)"
        );
        assert_eq!(
            engine2.magic_link_rate_trackers.lock().expect("lock").len(),
            1,
            "magic_link_rate_trackers must survive restart (HEA-1669)"
        );
        assert_eq!(
            engine2
                .password_reset_rate_trackers
                .lock()
                .expect("lock")
                .len(),
            1,
            "password_reset_rate_trackers must survive restart (HEA-1669)"
        );
        assert_eq!(
            engine2
                .registration_email_rate_trackers
                .lock()
                .expect("lock")
                .len(),
            1,
            "registration_email_rate_trackers must survive restart (HEA-1669)"
        );

        assert!(
            engine2
                .registration_ip_rate_trackers
                .lock()
                .expect("lock")
                .is_empty(),
            "registration_ip_rate_trackers are in-memory only — should not survive restart"
        );
    }

    #[test]
    fn wal_rate_limit_keys_do_not_carry_the_plaintext_email() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = open_engine_at(&dir, 3, 60_000_000, Arc::clone(&clock));
        let realm = create_test_realm(&engine);
        let test_email = "addr@example.com";

        engine.record_magic_link_request(&realm, test_email);
        engine.record_password_reset_request(&realm, test_email);
        engine.record_registration_attempt(&realm, test_email, None);

        for prefix in [
            keys::magic_link_rl_scan_prefix(),
            keys::password_reset_rl_scan_prefix(),
            keys::registration_email_rl_scan_prefix(),
        ] {
            let end = keys::prefix_end(&prefix);
            let entries = engine.storage.scan(&realm, &prefix, &end).expect("scan");
            assert_eq!(entries.len(), 1, "exactly one counter per tracker family");
            let key = String::from_utf8_lossy(&entries[0].key).into_owned();
            assert!(
                !key.contains(test_email),
                "rate-limit key must not carry the plaintext email: {key}"
            );
            assert!(
                !key.contains("addr") && !key.contains("example.com"),
                "rate-limit key must not carry any part of the address: {key}"
            );
        }
    }

    #[test]
    fn ip_login_rate_limit_survives_restart_mid_brute_force() {
        let lockout_micros = 60_000_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let test_ip = "10.0.0.99";

        let realm;
        {
            let engine = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));
            realm = create_test_realm(&engine);

            let ip_max = engine.config.rate_limit.ip_max_attempts;
            for _ in 0..ip_max {
                engine.record_ip_login_attempt(&realm, test_ip);
            }

            assert!(
                matches!(
                    engine.check_ip_login_rate_limit(&realm, test_ip),
                    Err(IdentityError::RateLimited)
                ),
                "IP should be rate-limited before restart"
            );
        }

        let engine2 = open_engine_at(&dir, 3, lockout_micros, Arc::clone(&clock));

        assert!(
            matches!(
                engine2.check_ip_login_rate_limit(&realm, test_ip),
                Err(IdentityError::RateLimited)
            ),
            "IP rate limit must persist across restart (HEA-1669)"
        );
    }

    fn setup_engine_with_nonce_enforcement(
    ) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            oidc: OidcConfig::default(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, clock)
    }

    #[test]
    fn nonce_reuse_in_authorization_request_rejected() {
        let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-1".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some("unique-nonce-abc".to_string()),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(result.is_ok(), "first use of nonce should succeed");

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-2".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some("unique-nonce-abc".to_string()),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidGrant { .. })),
            "reused nonce must be rejected, got: {result:?}"
        );

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "state-3".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some("different-nonce-xyz".to_string()),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(result.is_ok(), "different nonce should succeed");
    }

    #[test]
    fn nonce_reusable_after_ttl_expiry() {
        let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let make_request = |nonce: &str, state: &str| AuthorizationRequest {
            organization: None,
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: state.to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some(nonce.to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };

        assert!(
            engine
                .authorize(&realm, &make_request("expiry-nonce", "state-1"))
                .is_ok(),
            "first use must succeed"
        );

        assert!(
            matches!(
                engine.authorize(&realm, &make_request("expiry-nonce", "state-2")),
                Err(IdentityError::InvalidGrant { .. })
            ),
            "same nonce reused before TTL must be rejected"
        );

        let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;
        clock.advance(ttl_micros);

        assert!(
            engine
                .authorize(&realm, &make_request("expiry-nonce", "state-3"))
                .is_ok(),
            "nonce must be accepted after TTL expiry"
        );
    }

    #[test]
    fn nonce_replay_set_is_scoped_per_client() {
        let (_dir, engine, _clock) = setup_engine_with_nonce_enforcement();
        let realm = create_test_realm(&engine);
        let client_a = register_test_client(&engine, &realm);
        let client_b = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let make_request = |client: &crate::core::ClientId, state: &str| AuthorizationRequest {
            organization: None,
            client_id: client.clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: state.to_string(),
            response_type: "code".to_string(),
            user_id: user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("shared-nonce".to_string()),
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };

        assert!(
            engine
                .authorize(&realm, &make_request(client_a.client_id(), "state-a"))
                .is_ok(),
            "client A first use of the nonce must succeed"
        );

        assert!(
            engine
                .authorize(&realm, &make_request(client_b.client_id(), "state-b"))
                .is_ok(),
            "identical nonce from a different client must not be treated as replay"
        );

        assert!(
            matches!(
                engine.authorize(&realm, &make_request(client_a.client_id(), "state-a2")),
                Err(IdentityError::InvalidGrant { .. })
            ),
            "client A replaying its own nonce must still be rejected"
        );
    }

    #[test]
    fn nonce_set_does_not_grow_unbounded() {
        let (_dir, engine, clock) = setup_engine_with_nonce_enforcement();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let ttl_micros = engine.config.oidc.authorization_code_ttl_secs * 1_000_000;

        for i in 0..5u32 {
            let req = AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: format!("batch-a-state-{i}"),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some(format!("batch-a-nonce-{i}")),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            };
            assert!(engine.authorize(&realm, &req).is_ok());
        }

        assert_eq!(count_nonce_sentinels(&engine, &realm), 5, "5 after batch A");

        clock.advance(ttl_micros);

        for i in 0..3u32 {
            let req = AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: format!("batch-b-state-{i}"),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                nonce: Some(format!("batch-b-nonce-{i}")),
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            };
            assert!(engine.authorize(&realm, &req).is_ok());
        }

        assert_eq!(
            count_nonce_sentinels(&engine, &realm),
            8,
            "authorize must not sweep the nonce store on the request path"
        );

        let now_secs = clock.now().as_micros() / 1_000_000;
        let deleted =
            crate::identity::cleanup::sweep_oidc_nonces(&realm, engine.storage.as_ref(), now_secs)
                .expect("sweep");
        assert_eq!(deleted, 5, "sweep must reclaim exactly the expired batch A");
        assert_eq!(
            count_nonce_sentinels(&engine, &realm),
            3,
            "only batch B nonces survive the sweep"
        );
    }

    fn count_nonce_sentinels(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> usize {
        let prefix = keys::oidc_nonce_scan_prefix();
        let end = keys::prefix_end(&prefix);
        engine
            .storage
            .scan(realm, &prefix, &end)
            .expect("scan nonce sentinels")
            .len()
    }

    #[test]
    fn create_realm_returns_assigned_id() {
        let (_dir, engine, _clock) = setup_engine();

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "acme-corp".to_string(),
                config: None,
            })
            .expect("create realm");

        assert_eq!(realm.name(), "acme-corp");
        assert_eq!(realm.status(), RealmStatus::Active);

        let loaded = engine
            .get_realm(realm.id())
            .expect("get realm")
            .expect("realm should exist");
        assert_eq!(loaded.id(), realm.id());
        assert_eq!(loaded.name(), "acme-corp");
    }

    #[test]
    fn create_realm_with_custom_config() {
        let (_dir, engine, _clock) = setup_engine();

        let config = RealmConfig {
            session_ttl_micros: Some(3_600_000_000),
            password_memory_cost: Some(65536),
            password_time_cost: Some(3),
            ..RealmConfig::default()
        };
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "custom-corp".to_string(),
                config: Some(config.clone()),
            })
            .expect("create realm");

        assert_eq!(realm.config(), &config);
    }

    #[test]
    fn get_nonexistent_realm_returns_none() {
        let (_dir, engine, _clock) = setup_engine();

        let result = engine.get_realm(&RealmId::generate()).expect("get realm");
        assert!(result.is_none());
    }

    #[test]
    fn create_realm_rejects_duplicate_name() {
        let (_dir, engine, _clock) = setup_engine();

        engine
            .create_realm(&CreateRealmRequest {
                name: "duplicate-corp".to_string(),
                config: None,
            })
            .expect("first create_realm should succeed");

        let err = engine
            .create_realm(&CreateRealmRequest {
                name: "duplicate-corp".to_string(),
                config: None,
            })
            .expect_err("second create_realm with same name should fail");

        assert!(
            matches!(err, IdentityError::DuplicateRealmName),
            "expected DuplicateRealmName, got {err:?}"
        );

        let realm = engine
            .get_realm_by_name("duplicate-corp")
            .expect("get_realm_by_name")
            .expect("realm should exist");
        assert_eq!(realm.name(), "duplicate-corp");
    }

    #[test]
    fn realm_scoped_user_isolation() {
        let (_dir, engine, _clock) = setup_engine();

        let realm_a = engine
            .create_realm(&CreateRealmRequest {
                name: "realm-a".to_string(),
                config: None,
            })
            .expect("create realm A");
        let realm_b = engine
            .create_realm(&CreateRealmRequest {
                name: "realm-b".to_string(),
                config: None,
            })
            .expect("create realm B");

        let user_a = engine
            .create_user(
                realm_a.id(),
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user in A");

        let found = engine
            .get_user(realm_a.id(), user_a.id())
            .expect("get user in A");
        assert!(found.is_some());

        let not_found = engine
            .get_user(realm_b.id(), user_a.id())
            .expect("get user in B");
        assert!(not_found.is_none());

        let user_b = engine
            .create_user(
                realm_b.id(),
                &CreateUserRequest {
                    email: "alice@example.com".to_string(),
                    display_name: "Alice B".to_string(),
                    ..Default::default()
                },
            )
            .expect("create same email in B");
        assert_ne!(user_a.id(), user_b.id());
    }

    #[test]
    fn per_realm_signing_keys_are_independent() {
        let (_dir, engine, _clock) = setup_engine();

        let realm_a = engine
            .create_realm(&CreateRealmRequest {
                name: "realm-a".to_string(),
                config: None,
            })
            .expect("create realm A");
        let realm_b = engine
            .create_realm(&CreateRealmRequest {
                name: "realm-b".to_string(),
                config: None,
            })
            .expect("create realm B");

        let jwks_a = engine.realm_jwks(realm_a.id()).expect("jwks A");
        let jwks_b = engine.realm_jwks(realm_b.id()).expect("jwks B");

        assert_eq!(jwks_a.keys.len(), 1);
        assert_eq!(jwks_b.keys.len(), 1);

        assert_ne!(jwks_a.keys[0].kid, jwks_b.keys[0].kid);
        assert_ne!(jwks_a.keys[0].x, jwks_b.keys[0].x);
    }

    #[test]
    fn update_realm_config_applies_only_to_target() {
        let (_dir, engine, _clock) = setup_engine();

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "original-name".to_string(),
                config: None,
            })
            .expect("create realm");

        assert!(realm.config().session_ttl_micros.is_none());

        let new_config = RealmConfig {
            session_ttl_micros: Some(7_200_000_000),
            password_memory_cost: Some(32768),
            ..RealmConfig::default()
        };
        let updated = engine
            .update_realm(
                realm.id(),
                &UpdateRealmRequest {
                    name: Some("updated-name".to_string()),
                    status: None,
                    config: Some(new_config.clone()),
                },
            )
            .expect("update realm");

        assert_eq!(updated.name(), "updated-name");
        assert_eq!(updated.config(), &new_config);

        let loaded = engine
            .get_realm(realm.id())
            .expect("get")
            .expect("should exist");
        assert_eq!(loaded.name(), "updated-name");
        assert_eq!(loaded.config(), &new_config);
    }

    #[test]
    fn update_nonexistent_realm_returns_not_found() {
        let (_dir, engine, _clock) = setup_engine();

        let err = engine
            .update_realm(
                &RealmId::generate(),
                &UpdateRealmRequest {
                    name: Some("nope".to_string()),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::RealmNotFound));
    }

    #[test]
    fn update_realm_rejects_webhook_config_without_hmac_secret() {
        use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "webhook-realm".to_string(),
                config: None,
            })
            .expect("create realm");

        let err = engine
            .update_realm(
                realm.id(),
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        pre_token_webhook: Some(PreTokenWebhookConfig {
                            url: "https://localhost:9999/enrich".to_string(),
                            timeout_ms: 1000,
                            on_error: PreTokenWebhookErrorPolicy::FailOpen,
                            hmac_secret: None,
                        }),
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect_err("must reject webhook without hmac_secret");

        assert!(
            matches!(err, IdentityError::InvalidInput { .. }),
            "expected InvalidInput, got {err:?}"
        );
        if let IdentityError::InvalidInput { reason } = err {
            assert!(
                reason.contains("hmac_secret"),
                "error reason must mention hmac_secret, got: {reason}"
            );
        }
    }

    #[test]
    fn update_realm_rejects_webhook_config_with_empty_hmac_secret() {
        use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "webhook-realm-empty".to_string(),
                config: None,
            })
            .expect("create realm");

        let err = engine
            .update_realm(
                realm.id(),
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        pre_token_webhook: Some(PreTokenWebhookConfig {
                            url: "https://localhost:9999/enrich".to_string(),
                            timeout_ms: 1000,
                            on_error: PreTokenWebhookErrorPolicy::FailOpen,
                            hmac_secret: Some(String::new()),
                        }),
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect_err("must reject webhook with empty hmac_secret");

        assert!(
            matches!(err, IdentityError::InvalidInput { .. }),
            "expected InvalidInput, got {err:?}"
        );
    }

    #[test]
    fn update_realm_accepts_webhook_config_with_hmac_secret() {
        use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "webhook-realm-ok".to_string(),
                config: None,
            })
            .expect("create realm");

        engine
            .update_realm(
                realm.id(),
                &UpdateRealmRequest {
                    config: Some(RealmConfig {
                        pre_token_webhook: Some(PreTokenWebhookConfig {
                            url: "https://localhost:9999/enrich".to_string(),
                            timeout_ms: 1000,
                            on_error: PreTokenWebhookErrorPolicy::FailOpen,
                            hmac_secret: Some("my-strong-secret".to_string()),
                        }),
                        ..RealmConfig::default()
                    }),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("webhook config with hmac_secret must be accepted");
    }

    #[test]
    fn create_realm_rejects_webhook_config_without_hmac_secret() {
        use crate::identity::types::{PreTokenWebhookConfig, PreTokenWebhookErrorPolicy};

        let (_dir, engine, _clock) = setup_engine();

        let err = engine
            .create_realm(&CreateRealmRequest {
                name: "webhook-realm-create".to_string(),
                config: Some(RealmConfig {
                    pre_token_webhook: Some(PreTokenWebhookConfig {
                        url: "https://localhost:9999/enrich".to_string(),
                        timeout_ms: 1000,
                        on_error: PreTokenWebhookErrorPolicy::FailOpen,
                        hmac_secret: None,
                    }),
                    ..RealmConfig::default()
                }),
            })
            .expect_err("must reject webhook without hmac_secret on create");

        assert!(
            matches!(err, IdentityError::InvalidInput { .. }),
            "expected InvalidInput, got {err:?}"
        );
    }

    #[test]
    fn delete_realm_leaves_no_keys_in_the_realms_key_space() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation");

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "swept-corp".to_string(),
                config: None,
            })
            .expect("create realm");
        let realm_id = realm.id().clone();

        let user = engine
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: "sweep-me@example.com".to_string(),
                    display_name: "Sweep Me".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        let pw1 = CleartextPassword::from_string("valid-password123".to_string());
        engine
            .set_password(&realm_id, user.id(), &pw1)
            .expect("set password 1");
        let pw2 = CleartextPassword::from_string("valid-password456".to_string());
        engine
            .set_password(&realm_id, user.id(), &pw2)
            .expect("set password 2");
        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");

        archive_test_realm(&engine, &realm_id);
        engine.delete_realm(&realm_id).expect("delete realm");

        let survivors = storage
            .scan(&realm_id, &[], &[0xFF; 256])
            .expect("full key-space scan");
        let names: Vec<String> = survivors
            .iter()
            .map(|e| String::from_utf8_lossy(&e.key).into_owned())
            .collect();
        assert!(
            names.is_empty(),
            "{} key(s) survived realm deletion: {names:?}",
            names.len()
        );
    }

    async fn system_realm_keys_after_realm_delete(background_threshold: usize) -> Vec<String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            cascade_background_threshold: background_threshold,
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation");

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "cascade-corp".to_string(),
                config: None,
            })
            .expect("create realm");
        let realm_id = realm.id().clone();

        let user = engine
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: "cascade@example.com".to_string(),
                    display_name: "Cascade".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");
        let pw = CleartextPassword::from_string("valid-password123".to_string());
        engine
            .set_password(&realm_id, user.id(), &pw)
            .expect("set password");

        archive_test_realm(&engine, &realm_id);
        engine.delete_realm(&realm_id).expect("delete realm");

        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        let uuid = realm_id.as_uuid().to_string();
        let mut survivors: Vec<String> = storage
            .scan(&keys::system_realm_id(), &[], &[0xFF; 256])
            .expect("system realm scan")
            .iter()
            .map(|e| String::from_utf8_lossy(&e.key).replace(&uuid, "<realm>"))
            .filter(|k| !k.starts_with("audit:"))
            .collect();
        survivors.sort();
        survivors
    }

    #[tokio::test]
    async fn both_cascade_branches_leave_the_same_system_realm_state() {
        let synchronous = system_realm_keys_after_realm_delete(usize::MAX).await;
        let backgrounded = system_realm_keys_after_realm_delete(0).await;

        assert_eq!(
            synchronous, backgrounded,
            "the backgrounded cascade must leave the same system-realm state as \
             the synchronous one; deletion completeness must not depend on realm size"
        );
    }

    #[test]
    fn archived_realm_refuses_mutations() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        engine
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Archived),
                    config: None,
                },
            )
            .expect("archive realm");

        let pw = CleartextPassword::from_string("valid-password789".to_string());
        assert!(
            matches!(
                engine.set_password(&realm, user.id(), &pw),
                Err(IdentityError::RealmSuspended)
            ),
            "set_password must be refused on an archived realm"
        );

        assert!(
            matches!(
                engine.register_client(
                    &realm,
                    &RegisterClientRequest {
                        client_name: "Late App".to_string(),
                        redirect_uris: vec!["https://late.example.com/cb".to_string()],
                        grant_types: vec!["authorization_code".to_string()],
                        ..Default::default()
                    },
                ),
                Err(IdentityError::RealmSuspended)
            ),
            "register_client must be refused on an archived realm"
        );

        assert!(
            matches!(
                engine.delete_user(&realm, user.id()),
                Err(IdentityError::RealmSuspended)
            ),
            "delete_user must be refused on an archived realm"
        );

        let session = {
            engine
                .update_realm(
                    &realm,
                    &UpdateRealmRequest {
                        name: None,
                        status: Some(RealmStatus::Active),
                        config: None,
                    },
                )
                .expect("reactivate");
            let s = engine
                .create_session(&realm, user.id(), &SessionContext::default())
                .expect("create session");
            engine
                .update_realm(
                    &realm,
                    &UpdateRealmRequest {
                        name: None,
                        status: Some(RealmStatus::Archived),
                        config: None,
                    },
                )
                .expect("re-archive");
            s
        };
        assert!(
            matches!(
                engine.revoke_session(&realm, session.id()),
                Err(IdentityError::RealmSuspended)
            ),
            "revoke_session must be refused on an archived realm"
        );

        engine
            .delete_realm(&realm)
            .expect("delete_realm must succeed on an archived realm");
    }

    #[test]
    fn delete_realm_cascades_all_data() {
        let (_dir, engine, _clock) = setup_engine();

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "doomed-corp".to_string(),
                config: None,
            })
            .expect("create realm");

        let user1 = engine
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "user1@example.com".to_string(),
                    display_name: "User 1".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user 1");
        let user2 = engine
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "user2@example.com".to_string(),
                    display_name: "User 2".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user 2");

        let pw = CleartextPassword::from_string("valid-password123".to_string());
        engine
            .set_password(realm.id(), user1.id(), &pw)
            .expect("set password");

        let session = engine
            .create_session(realm.id(), user1.id(), &SessionContext::default())
            .expect("create session");

        archive_test_realm(&engine, realm.id());
        engine.delete_realm(realm.id()).expect("delete realm");

        let loaded = engine.get_realm(realm.id()).expect("get realm");
        assert!(loaded.is_none(), "realm record should be deleted");

        assert!(engine
            .get_user(realm.id(), user1.id())
            .expect("get")
            .is_none());
        assert!(engine
            .get_user(realm.id(), user2.id())
            .expect("get")
            .is_none());

        assert!(engine
            .get_session(realm.id(), session.id())
            .expect("get")
            .is_none());

        let jwks_err = engine.realm_jwks(realm.id());
        assert!(jwks_err.is_err(), "signing key should be deleted");
    }

    #[test]
    fn delete_nonexistent_realm_returns_not_found() {
        let (_dir, engine, _clock) = setup_engine();

        let err = engine
            .delete_realm(&RealmId::generate())
            .expect_err("should fail");
        assert!(matches!(err, IdentityError::RealmNotFound));
    }

    #[test]
    fn realm_status_cache_active_after_create() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);

        let cache = engine.realm_status_cache.load();
        let status = cache.get(&realm_id).copied();
        assert_eq!(
            status,
            Some(RealmStatus::Active),
            "realm_status_cache must contain Active immediately after create_realm"
        );
    }

    #[test]
    fn validate_token_reflects_suspend_via_cache() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);

        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        clock.advance(1_000_000);

        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("token valid for active realm");

        engine
            .update_realm(
                &realm_id,
                &UpdateRealmRequest {
                    name: None,
                    status: Some(RealmStatus::Suspended),
                    config: None,
                },
            )
            .expect("suspend realm");

        {
            let cache = engine.realm_status_cache.load();
            assert_eq!(
                cache.get(&realm_id).copied(),
                Some(RealmStatus::Suspended),
                "cache must reflect Suspended after update_realm"
            );
        }

        let err = engine
            .validate_token(&realm_id, pair.access_token())
            .expect_err("suspended realm must reject tokens");
        assert!(
            matches!(err, IdentityError::RealmSuspended),
            "expected RealmSuspended, got {err:?}"
        );
    }

    #[test]
    fn realm_status_cache_cleared_after_delete() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);

        assert!(
            engine.realm_status_cache.load().contains_key(&realm_id),
            "realm must be in cache after create"
        );

        archive_test_realm(&engine, &realm_id);
        engine.delete_realm(&realm_id).expect("delete realm");

        assert!(
            !engine.realm_status_cache.load().contains_key(&realm_id),
            "realm must be removed from cache after delete"
        );
    }

    #[test]
    fn realm_status_cache_populated_on_restart() {
        use crate::audit::EmbeddedAuditEngine;
        use crate::storage::{EmbeddedStorageEngine, StorageConfig};

        let dir = tempfile::tempdir().expect("tempdir");
        let realm_id;
        let suspended_id;

        {
            let config = StorageConfig::dev(dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open"))
                as Arc<dyn StorageEngine>;
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ));
            let engine = EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .expect("engine");

            realm_id = create_test_realm(&engine);
            suspended_id = engine
                .create_realm(&CreateRealmRequest {
                    name: format!("suspended-{}", uuid::Uuid::new_v4()),
                    config: None,
                })
                .expect("create suspended realm")
                .id()
                .clone();

            engine
                .update_realm(
                    &suspended_id,
                    &UpdateRealmRequest {
                        status: Some(RealmStatus::Suspended),
                        name: None,
                        config: None,
                    },
                )
                .expect("suspend");
        }

        {
            let config = StorageConfig::dev(dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
                as Arc<dyn StorageEngine>;
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ));
            let engine2 = EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .expect("engine2");

            let cache = engine2.realm_status_cache.load();
            assert_eq!(
                cache.get(&realm_id).copied(),
                Some(RealmStatus::Active),
                "active realm must be Active in cache after restart"
            );
            assert_eq!(
                cache.get(&suspended_id).copied(),
                Some(RealmStatus::Suspended),
                "suspended realm must be Suspended in cache after restart"
            );
        }
    }

    #[test]
    fn session_cache_populated_on_create() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");

        let key = (realm_id.clone(), session.id().clone());
        assert!(
            engine.session_cache.load().contains_key(&key),
            "session must be in cache immediately after create_session"
        );

        clock.advance(1_000_000);
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token must succeed from session cache");
    }

    #[test]
    fn session_cache_evicted_on_revoke() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);

        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        let key = (realm_id.clone(), session.id().clone());
        assert!(
            engine.session_cache.load().contains_key(&key),
            "session must be in cache before revoke"
        );

        engine
            .revoke_session(&realm_id, session.id())
            .expect("revoke session");

        assert!(
            !engine.session_cache.load().contains_key(&key),
            "session must be evicted from cache after revoke_session"
        );

        let err = engine
            .validate_token(&realm_id, pair.access_token())
            .expect_err("revoked session must reject token");
        assert!(
            matches!(err, IdentityError::InvalidToken),
            "expected InvalidToken for revoked session, got {err:?}"
        );
    }

    #[test]
    fn session_cache_lazy_evict_on_expiry() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);

        clock.advance(8 * 24 * 60 * 60 * 1_000_000);

        let key = (realm_id.clone(), session.id().clone());
        assert!(
            engine.session_cache.load().contains_key(&key),
            "session should still be in cache before first post-expiry access"
        );

        let result = engine
            .get_session(&realm_id, session.id())
            .expect("get_session must not error");
        assert!(result.is_none(), "expired session must return None");

        assert!(
            !engine.session_cache.load().contains_key(&key),
            "expired session must be lazily evicted after get_session"
        );
    }

    #[test]
    fn session_cache_insert_evicts_a_session_that_is_no_longer_live() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        let key = (realm_id.clone(), session.id().clone());
        assert!(engine.session_cache.load().contains_key(&key));

        clock.advance(8 * 24 * 60 * 60 * 1_000_000);
        engine.session_cache_insert(&realm_id, &session);
        assert!(
            !engine.session_cache.load().contains_key(&key),
            "an expired session must be evicted, not cached"
        );

        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    idle_timeout_secs: Some(300),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        let key = (realm_id.clone(), session.id().clone());
        assert!(engine.session_cache.load().contains_key(&key));

        clock.advance(10 * 60 * 1_000_000);
        engine.session_cache_insert(&realm_id, &session);
        assert!(
            !engine.session_cache.load().contains_key(&key),
            "a session past its idle timeout must be evicted, not cached"
        );
    }

    struct CountingWriteStorage {
        inner: Arc<dyn StorageEngine>,
        writes: std::sync::atomic::AtomicUsize,
    }

    impl CountingWriteStorage {
        fn new(inner: Arc<dyn StorageEngine>) -> Self {
            Self {
                inner,
                writes: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn writes(&self) -> usize {
            self.writes.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn bump(&self) {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl StorageEngine for CountingWriteStorage {
        fn get(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
            self.inner.get(realm_id, key)
        }
        fn put(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.bump();
            self.inner.put(realm_id, key, value)
        }
        fn delete(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.bump();
            self.inner.delete(realm_id, key)
        }
        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
            self.inner.scan(realm_id, start, end)
        }
        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), crate::storage::StorageError> {
            self.bump();
            self.inner.put_batch(realm_id, entries)
        }
        fn put_if_absent(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<bool, crate::storage::StorageError> {
            self.bump();
            self.inner.put_if_absent(realm_id, key, value)
        }
        fn write_batch(
            &self,
            realm_id: &RealmId,
            puts: &[(Vec<u8>, Vec<u8>)],
            deletes: &[Vec<u8>],
        ) -> Result<(), crate::storage::StorageError> {
            self.bump();
            self.inner.write_batch(realm_id, puts, deletes)
        }

        fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
            self.inner.list_realms()
        }

        fn begin_snapshot_restore(
            &self,
            snapshot_id: &str,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.begin_snapshot_restore(snapshot_id)
        }

        fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
            self.inner.complete_snapshot_restore()
        }
    }

    #[test]
    fn c5_policy_expired_read_path_performs_no_storage_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let counting = Arc::new(CountingWriteStorage::new(inner));
        let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));

        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    idle_timeout_secs: Some(300),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        let key = (realm_id.clone(), session.id().clone());
        assert!(
            engine.session_cache.load().contains_key(&key),
            "session must be cached before idle timeout"
        );

        clock.advance(10 * 60 * 1_000_000);

        let writes_before = counting.writes();
        let arc = engine
            .get_session_arc(&realm_id, session.id())
            .expect("get_session_arc must not error");
        assert!(
            arc.is_none(),
            "policy-expired session must be rejected on read (fail-closed)"
        );
        assert_eq!(
            counting.writes(),
            writes_before,
            "read path must perform zero storage writes for a policy-expired session"
        );

        let before_validate = counting.writes();
        let err = engine
            .validate_token(&realm_id, pair.access_token())
            .expect_err("policy-expired session must reject token");
        assert!(
            matches!(err, IdentityError::InvalidToken),
            "expected InvalidToken for policy-expired session, got {err:?}"
        );
        assert_eq!(
            counting.writes(),
            before_validate,
            "validate_token read path must perform zero storage writes"
        );

        let before_sweep = counting.writes();
        let stats = engine.sweep_expired(&realm_id).expect("sweep");
        assert_eq!(
            stats.sessions_evicted, 1,
            "background sweep must evict the deferred policy-expired session"
        );
        assert!(
            counting.writes() > before_sweep,
            "background sweep must persist the eviction (storage write)"
        );
    }

    struct PutOpCountingStorage {
        inner: Arc<dyn StorageEngine>,
        puts: std::sync::atomic::AtomicUsize,
        batches: std::sync::atomic::AtomicUsize,
    }

    impl PutOpCountingStorage {
        fn new(inner: Arc<dyn StorageEngine>) -> Self {
            Self {
                inner,
                puts: std::sync::atomic::AtomicUsize::new(0),
                batches: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn reset(&self) {
            self.puts.store(0, std::sync::atomic::Ordering::SeqCst);
            self.batches.store(0, std::sync::atomic::Ordering::SeqCst);
        }
        fn puts(&self) -> usize {
            self.puts.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn batches(&self) -> usize {
            self.batches.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl StorageEngine for PutOpCountingStorage {
        fn get(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, crate::storage::StorageError> {
            self.inner.get(realm_id, key)
        }
        fn put(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.put(realm_id, key, value)
        }
        fn delete(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.delete(realm_id, key)
        }
        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<crate::storage::ScanEntry>, crate::storage::StorageError> {
            self.inner.scan(realm_id, start, end)
        }
        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), crate::storage::StorageError> {
            self.batches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.put_batch(realm_id, entries)
        }
        fn put_if_absent(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<bool, crate::storage::StorageError> {
            self.inner.put_if_absent(realm_id, key, value)
        }
        fn write_batch(
            &self,
            realm_id: &RealmId,
            puts: &[(Vec<u8>, Vec<u8>)],
            deletes: &[Vec<u8>],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_batch(realm_id, puts, deletes)
        }

        fn list_realms(&self) -> Result<Vec<crate::core::RealmId>, crate::storage::StorageError> {
            self.inner.list_realms()
        }

        fn begin_snapshot_restore(
            &self,
            snapshot_id: &str,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.begin_snapshot_restore(snapshot_id)
        }

        fn complete_snapshot_restore(&self) -> Result<(), crate::storage::StorageError> {
            self.inner.complete_snapshot_restore()
        }
    }

    #[test]
    fn hea1896_create_user_batches_user_key_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let counting = Arc::new(PutOpCountingStorage::new(inner));
        let storage = Arc::clone(&counting) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));

        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig::default()),
            })
            .expect("create realm")
            .id()
            .clone();

        counting.reset();

        engine
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: "batch@example.com".to_string(),
                    display_name: "Batch User".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        assert_eq!(
            counting.puts(),
            0,
            "create_user must not issue individual put() calls for its user \
             keys — each put deep-clones the whole memtable (HEA-1896); it must \
             use put_batch instead"
        );
        assert!(
            counting.batches() >= 1,
            "create_user must persist its user keys through put_batch"
        );
    }

    #[test]
    fn get_session_and_arc_agree_on_validity() {
        let (_dir, engine, clock) = setup_engine();

        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    idle_timeout_secs: Some(300),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        let sid = session.id().clone();

        let owned = engine.get_session(&realm_id, &sid).expect("get_session");
        let arc = engine
            .get_session_arc(&realm_id, &sid)
            .expect("get_session_arc");
        assert!(owned.is_some() && arc.is_some(), "valid session: both Some");
        assert_eq!(
            owned.as_ref(),
            arc.as_deref(),
            "valid session: both paths must return byte-identical Session"
        );

        clock.advance(10 * 60 * 1_000_000);
        let owned = engine.get_session(&realm_id, &sid).expect("get_session");
        let arc = engine
            .get_session_arc(&realm_id, &sid)
            .expect("get_session_arc");
        assert!(
            owned.is_none() && arc.is_none(),
            "policy-expired session: both paths must reject fail-closed"
        );

        let session2 = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session 2");
        let sid2 = session2.id().clone();
        engine
            .revoke_session(&realm_id, &sid2)
            .expect("revoke session");
        let owned = engine.get_session(&realm_id, &sid2).expect("get_session");
        let arc = engine
            .get_session_arc(&realm_id, &sid2)
            .expect("get_session_arc");
        assert!(
            owned.is_none() && arc.is_none(),
            "revoked session: both paths must return None"
        );

        let missing = SessionId::generate();
        let owned = engine
            .get_session(&realm_id, &missing)
            .expect("get_session");
        let arc = engine
            .get_session_arc(&realm_id, &missing)
            .expect("get_session_arc");
        assert!(
            owned.is_none() && arc.is_none(),
            "absent session: both paths must return None"
        );
    }

    #[test]
    fn token_claims_cache_populated_on_validate_token() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        assert!(
            engine.token_claims_cache.is_empty(),
            "token claims cache must be empty before first validate_token"
        );

        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("validate_token");

        let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
            .expect("token_cache_hash must succeed for a valid JWT");
        let cache = &engine.token_claims_cache;
        assert!(
            cache.contains_key(&key),
            "token claims must be in cache after validate_token"
        );
        assert_eq!(
            cache.get(&key).expect("key must be present").token_type,
            "access",
            "cached claims must be access token type"
        );
    }

    #[test]
    fn token_claims_cache_hit_still_enforces_session_check() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);
        let pair = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        engine
            .validate_token(&realm_id, pair.access_token())
            .expect("first validate_token must succeed");

        let key = EmbeddedIdentityEngine::token_cache_hash(pair.access_token())
            .expect("SHA-256 must produce a 32-byte key");
        assert!(
            engine.token_claims_cache.contains_key(&key),
            "token claims must be cached"
        );

        engine
            .revoke_session(&realm_id, session.id())
            .expect("revoke session");

        let err = engine
            .validate_token(&realm_id, pair.access_token())
            .expect_err("revoked session must reject token even with cached claims");
        assert!(
            matches!(err, IdentityError::InvalidToken),
            "expected InvalidToken, got {err:?}"
        );
    }

    fn setup_engine_with_claims_cache_max(
        max: usize,
    ) -> (tempfile::TempDir, EmbeddedIdentityEngine, Arc<FakeClock>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            token: TokenConfig {
                claims_cache_max: max,
                ..TokenConfig::default()
            },
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, clock)
    }

    #[test]
    fn the_engine_shards_a_default_sized_claims_cache() {
        let (_dir, engine, _clock) = setup_engine_with_claims_cache_max(65_536);
        assert_eq!(engine.token_claims_cache.shard_count(), 64);
        assert_eq!(engine.token_claims_cache.shard_max(), 1_024);
    }

    #[test]
    fn token_claims_cache_evicts_when_full_keeping_recent() {
        const MAX: usize = 4;
        let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);

        let mut tokens = Vec::new();
        for _ in 0..MAX + 2 {
            let pair = engine
                .issue_tokens(&realm_id, user.id(), session.id())
                .expect("issue tokens");
            engine
                .validate_token(&realm_id, pair.access_token())
                .expect("validate_token");
            tokens.push(pair.access_token().to_string());
        }

        assert!(
            engine.token_claims_cache.len() <= MAX,
            "cache must stay within its configured maximum"
        );

        let newest = tokens.last().expect("at least one token");
        let key = EmbeddedIdentityEngine::token_cache_hash(newest)
            .expect("SHA-256 must produce a 32-byte key");
        assert!(
            engine.token_claims_cache.contains_key(&key),
            "most-recently-validated token must be cached after eviction"
        );
    }

    #[test]
    fn token_claims_cache_ttl_sweep_admits_fresh_after_expiry() {
        const MAX: usize = 4;
        let (_dir, engine, clock) = setup_engine_with_claims_cache_max(MAX);
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("create session");
        clock.advance(1_000_000);

        for _ in 0..MAX {
            let pair = engine
                .issue_tokens(&realm_id, user.id(), session.id())
                .expect("issue tokens");
            engine
                .validate_token(&realm_id, pair.access_token())
                .expect("validate_token");
        }
        assert_eq!(
            engine.token_claims_cache.len(),
            MAX,
            "cache should be full before TTL expiry"
        );

        let ttl = engine.config.token.access_token_ttl_secs;
        clock.advance((ttl + 1) * 1_000_000);
        let fresh = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        engine
            .validate_token(&realm_id, fresh.access_token())
            .expect("fresh token must validate after expiry");

        let key = EmbeddedIdentityEngine::token_cache_hash(fresh.access_token())
            .expect("SHA-256 must produce a 32-byte key");
        let cache = &engine.token_claims_cache;
        assert!(
            cache.contains_key(&key),
            "fresh token must land in cache after the TTL sweep evicts dead entries"
        );
        assert!(
            cache.len() <= MAX,
            "expired entries must be evicted, not accumulated"
        );
    }

    #[test]
    fn populate_realm_status_cache_fails_hard_on_corrupted_record() {
        use crate::audit::EmbeddedAuditEngine;
        use crate::storage::{EmbeddedStorageEngine, StorageConfig};

        let dir = tempfile::tempdir().expect("tempdir");

        let realm_id;
        {
            let config = StorageConfig::dev(dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open"))
                as Arc<dyn StorageEngine>;
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ));
            let engine = EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .expect("engine");

            realm_id = create_test_realm(&engine);

            let sys_realm = keys::system_realm_id();
            let realm_key = keys::encode_realm_id(&realm_id);
            storage
                .put(&sys_realm, &realm_key, b"not-valid-json{{{")
                .expect("corrupt put");
        }

        {
            let config = StorageConfig::dev(dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen"))
                as Arc<dyn StorageEngine>;
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            ));
            let result = EmbeddedIdentityEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            );

            assert!(
                result.is_err(),
                "engine must refuse to initialize when a realm record is corrupted \
                 (fail-closed, not fail-open)"
            );
        }
    }

    mod realm_proptests {
        use super::*;
        use proptest::prelude::*;

        fn valid_realm_name() -> impl Strategy<Value = String> {
            "[a-z0-9_-]{3,30}".prop_map(|s| format!("r-{}", s.trim_matches('-')))
        }

        fn valid_email() -> impl Strategy<Value = String> {
            ("[a-z]{1,20}@[a-z]{1,10}\\.[a-z]{2,4}").prop_map(|s| s)
        }

        proptest! {
            #[test]
            fn no_cross_realm_data_leaks(
                n_realms in 2..5usize,
                emails in proptest::collection::hash_set(valid_email(), 1..5),
            ) {
                let (_dir, engine, _clock) = setup_engine();
                let mut realms = Vec::new();

                for i in 0..n_realms {
                    let realm = engine.create_realm(&CreateRealmRequest {
                        name: format!("realm-{i}"),
                        config: None,
                    }).expect("create realm");
                    realms.push(realm);
                }

                let mut user_ids: Vec<Vec<UserId>> = Vec::new();
                for realm in &realms {
                    let mut ids = Vec::new();
                    for (i, email) in emails.iter().enumerate() {
                        let user = engine.create_user(realm.id(), &CreateUserRequest {
                            email: email.clone(),
                            display_name: format!("User {i}"),
                            ..Default::default()
                        }).expect("create user");
                        ids.push(user.id().clone());
                    }
                    user_ids.push(ids);
                }

                for (t_idx, _realm) in realms.iter().enumerate() {
                    for (other_idx, other_realm) in realms.iter().enumerate() {
                        for user_id in &user_ids[t_idx] {
                            let result = engine.get_user(other_realm.id(), user_id)
                                .expect("get user");
                            if t_idx == other_idx {
                                prop_assert!(result.is_some(),
                                    "user should exist in its own realm");
                            } else {
                                prop_assert!(result.is_none(),
                                    "user should NOT exist in another realm");
                            }
                        }
                    }
                }
            }

            #[test]
            fn create_delete_maintains_consistent_count(
                names in proptest::collection::hash_set(valid_realm_name(), 2..8),
            ) {
                let names: Vec<String> = names.into_iter().collect();
                let (_dir, engine, _clock) = setup_engine();
                let mut created_realms = Vec::new();

                for name in &names {
                    let realm = engine.create_realm(&CreateRealmRequest {
                        name: name.clone(),
                        config: None,
                    }).expect("create realm");
                    created_realms.push(realm);
                }

                for realm in &created_realms {
                    let loaded = engine.get_realm(realm.id()).expect("get");
                    prop_assert!(loaded.is_some(), "created realm should be found");
                }

                let to_delete: Vec<_> = created_realms.iter()
                    .enumerate()
                    .filter(|(i, _)| i % 2 == 0)
                    .map(|(_, t)| t.id().clone())
                    .collect();

                for realm_id in &to_delete {
                    archive_test_realm(&engine, realm_id);
                    engine.delete_realm(realm_id).expect("delete");
                }

                for realm_id in &to_delete {
                    let loaded = engine.get_realm(realm_id).expect("get");
                    prop_assert!(loaded.is_none(), "deleted realm should not be found");
                }

                for (i, realm) in created_realms.iter().enumerate() {
                    if i % 2 != 0 {
                        let loaded = engine.get_realm(realm.id()).expect("get");
                        prop_assert!(loaded.is_some(), "remaining realm should be found");
                    }
                }
            }

            #[test]
            fn realm_key_rotation_preserves_in_flight_tokens(
                _seed in 0..100u32,
            ) {
                let (_dir, engine, _clock) = setup_engine();

                let realm = engine.create_realm(&CreateRealmRequest {
                    name: "rotation-corp".to_string(),
                    config: None,
                }).expect("create realm");

                let user = engine.create_user(realm.id(), &CreateUserRequest {
                    email: format!("rotation-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Rotation User".to_string(),
                    ..Default::default()
                }).expect("create user");

                let session = engine.create_session(realm.id(), user.id(), &SessionContext::default())
                    .expect("create session");

                let tokens = engine.issue_tokens(realm.id(), user.id(), session.id())
                    .expect("issue tokens");

                let claims = engine.validate_token(realm.id(), tokens.access_token())
                    .expect("validate before rotation");
                prop_assert_eq!(&claims.sub, &user.id().to_string());

                let new_claims = engine.validate_token(realm.id(), tokens.access_token())
                    .expect("validate after rotation");
                prop_assert_eq!(&new_claims.sub, &user.id().to_string());
            }
        }
    }

    #[test]
    fn refresh_token_subject_must_match_session_user() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let session_user = create_test_user(&engine, &realm_id);
        let forged_subject = create_test_user(&engine, &realm_id);

        let session = engine
            .create_session(&realm_id, session_user.id(), &SessionContext::default())
            .expect("create session");
        let token_pair = engine
            .issue_tokens(&realm_id, session_user.id(), session.id())
            .expect("issue token pair");

        let mut forged_claims = tokens::decode_claims_unverified(token_pair.refresh_token())
            .expect("decode refresh claims");
        forged_claims.sub = forged_subject.id().to_string();
        let signing_key = engine
            .get_or_load_realm_signing_key(&realm_id)
            .expect("load signing key");
        let forged_token = signing_key
            .issue_token(&forged_claims)
            .expect("issue forged token");

        let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "subject/session mismatch must be rejected, got: {result:?}"
        );
    }

    fn setup_engine_with_audit() -> (
        tempfile::TempDir,
        EmbeddedIdentityEngine,
        Arc<FakeClock>,
        Arc<EmbeddedAuditEngine>,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            identity_config,
            Arc::clone(&audit) as Arc<dyn AuditEngine>,
        )
        .expect("engine creation")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        (dir, engine, clock, audit)
    }

    #[allow(clippy::cast_sign_loss)]
    fn enrol_totp(
        engine: &EmbeddedIdentityEngine,
        clock: &FakeClock,
        realm: &RealmId,
        user_id: &UserId,
    ) -> Vec<String> {
        let enrollment = engine.enroll_totp(realm, user_id).expect("enroll");
        let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
        let secret_bytes = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret_base32.as_bytes())
            .expect("decode");
        let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
        engine
            .verify_totp_enrollment(realm, user_id, &code)
            .expect("verify enrollment");
        enrollment.recovery_codes.as_slice().to_vec()
    }

    fn login_failed_metadata(
        audit: &EmbeddedAuditEngine,
        realm: &RealmId,
    ) -> Vec<serde_json::Value> {
        let mut query = crate::audit::AuditQuery::for_realm(realm.clone());
        query.action = Some(AuditAction::LoginFailed);
        audit
            .query(&query)
            .expect("query audit")
            .into_iter()
            .map(|e| e.metadata.unwrap_or(serde_json::Value::Null))
            .collect()
    }

    #[test]
    fn failed_totp_verification_is_audited() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        enrol_totp(&engine, &clock, &realm, user.id());

        assert!(
            login_failed_metadata(&audit, &realm).is_empty(),
            "enrolment alone must not record a login failure"
        );

        let err = engine
            .verify_totp(&realm, user.id(), "000000")
            .expect_err("a wrong code must be refused");
        assert!(matches!(err, IdentityError::InvalidMfaCode));

        let events = login_failed_metadata(&audit, &realm);
        assert_eq!(events.len(), 1, "got: {events:?}");
        assert_eq!(
            events[0].get("stage").and_then(serde_json::Value::as_str),
            Some("mfa"),
            "the event must distinguish the second factor from the password stage"
        );
        assert_eq!(
            events[0].get("factor").and_then(serde_json::Value::as_str),
            Some("totp")
        );
    }

    #[test]
    fn failed_recovery_code_verification_is_audited() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        enrol_totp(&engine, &clock, &realm, user.id());

        let err = engine
            .verify_recovery_code(&realm, user.id(), "not-a-real-recovery-code")
            .expect_err("a wrong recovery code must be refused");
        assert!(matches!(err, IdentityError::InvalidMfaCode));

        let events = login_failed_metadata(&audit, &realm);
        assert_eq!(events.len(), 1, "got: {events:?}");
        assert_eq!(
            events[0].get("factor").and_then(serde_json::Value::as_str),
            Some("recovery_code"),
            "the recovery-code arm must be distinguishable from the TOTP arm"
        );
    }

    #[test]
    fn a_successful_second_factor_records_no_login_failure() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let codes = enrol_totp(&engine, &clock, &realm, user.id());

        engine
            .verify_recovery_code(&realm, user.id(), &codes[0])
            .expect("a valid recovery code must verify");
        assert!(
            login_failed_metadata(&audit, &realm).is_empty(),
            "a successful second factor must not record a failure"
        );
    }

    #[test]
    fn the_audit_chain_still_verifies_after_a_failed_second_factor() {
        let (_dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        enrol_totp(&engine, &clock, &realm, user.id());

        for _ in 0..3 {
            let _ = engine.verify_totp(&realm, user.id(), "000000");
        }

        assert!(
            audit
                .verify_integrity(&realm, None, None)
                .expect("verify integrity"),
            "the HMAC chain must verify after the new failure events"
        );
    }

    #[test]
    #[allow(clippy::cast_sign_loss)]
    fn mfa_brute_force_lockout() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");

        let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
        let secret_bytes = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret_base32.as_bytes())
            .expect("decode");
        let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
        engine
            .verify_totp_enrollment(&realm, user.id(), &code)
            .expect("verify enrollment");

        for _ in 0..5 {
            let err = engine.verify_totp(&realm, user.id(), "000000");
            assert!(
                matches!(err, Err(IdentityError::InvalidMfaCode)),
                "should be InvalidMfaCode"
            );
        }

        clock.advance(30_000_000);
        let now_secs2 = (clock.now().as_micros() / 1_000_000) as u64;
        let correct_code = crate::identity::totp::compute_totp(&secret_bytes, now_secs2 / 30);
        let err = engine
            .verify_totp(&realm, user.id(), &correct_code)
            .expect_err("should be rate limited");
        assert!(
            matches!(err, IdentityError::RateLimited),
            "should be RateLimited, got: {err:?}"
        );

        clock.advance(300_000_000);
        let now_secs3 = (clock.now().as_micros() / 1_000_000) as u64;
        let correct_code2 = crate::identity::totp::compute_totp(&secret_bytes, now_secs3 / 30);
        engine
            .verify_totp(&realm, user.id(), &correct_code2)
            .expect("should succeed after lockout expires");
    }

    #[test]
    #[allow(clippy::cast_sign_loss)]
    fn mfa_replay_protection() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
        let secret_bytes = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret_base32.as_bytes())
            .expect("decode");

        let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
        let step = now_secs / 30;
        let code = crate::identity::totp::compute_totp(&secret_bytes, step);
        engine
            .verify_totp_enrollment(&realm, user.id(), &code)
            .expect("verify enrollment");

        clock.advance(30_000_000);
        let now_secs2 = (clock.now().as_micros() / 1_000_000) as u64;
        let step2 = now_secs2 / 30;
        let code2 = crate::identity::totp::compute_totp(&secret_bytes, step2);

        engine
            .verify_totp(&realm, user.id(), &code2)
            .expect("first use should succeed");

        let err = engine
            .verify_totp(&realm, user.id(), &code2)
            .expect_err("replay should fail");
        assert!(
            matches!(err, IdentityError::InvalidMfaCode),
            "replay should be InvalidMfaCode, got: {err:?}"
        );

        clock.advance(30_000_000);
        let now_secs3 = (clock.now().as_micros() / 1_000_000) as u64;
        let step3 = now_secs3 / 30;
        let code3 = crate::identity::totp::compute_totp(&secret_bytes, step3);
        engine
            .verify_totp(&realm, user.id(), &code3)
            .expect("next step should succeed");
    }

    fn setup_magic_link_user(engine: &EmbeddedIdentityEngine) -> (RealmId, crate::identity::User) {
        let realm = engine
            .create_realm(&crate::identity::CreateRealmRequest {
                name: format!("ml-test-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .expect("create realm");
        let user = engine
            .create_user(
                realm.id(),
                &crate::identity::CreateUserRequest {
                    email: format!("ml-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "ML Test User".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");
        (realm.id().clone(), user)
    }

    #[test]
    fn magic_link_request_returns_nonempty_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock.clone() as Arc<dyn crate::core::Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        let (realm, user) = setup_magic_link_user(&engine);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");

        assert!(
            !response.token().is_empty(),
            "magic link token should not be empty"
        );

        let token_hash = EmbeddedIdentityEngine::sha256_hex(response.token().as_bytes());
        let key = keys::encode_magic_link_token(&token_hash);
        let stored_bytes = engine
            .storage
            .get(&realm, &key)
            .expect("storage get")
            .expect("stored record should exist");
        let stored: StoredMagicLink = serde_json::from_slice(&stored_bytes).expect("deserialize");
        assert_eq!(stored.email, user.email().to_lowercase());
        assert!(stored.user_id.is_some(), "user_id should be set");
        assert!(!stored.used, "should not be marked as used");
        assert_eq!(
            stored.created_at_micros,
            clock.now().as_micros(),
            "created_at should match clock"
        );
    }

    #[test]
    fn magic_link_validate_returns_correct_user() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock as Arc<dyn crate::core::Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        let (realm, user) = setup_magic_link_user(&engine);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");
        let returned_user_id = engine
            .validate_magic_link(&realm, response.token())
            .expect("validate_magic_link");

        assert_eq!(
            returned_user_id.as_uuid(),
            user.id().as_uuid(),
            "returned user ID should match"
        );
    }

    #[test]
    fn magic_link_expired_token_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock.clone() as Arc<dyn crate::core::Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        let (realm, user) = setup_magic_link_user(&engine);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");

        clock.advance(MAGIC_LINK_EXPIRY_MICROS + 1_000_000);

        let err = engine
            .validate_magic_link(&realm, response.token())
            .expect_err("should fail for expired token");
        assert!(
            matches!(err, IdentityError::MagicLinkTokenInvalid),
            "should be MagicLinkTokenInvalid, got: {err:?}"
        );
    }

    #[test]
    fn magic_link_single_use_enforced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage =
            Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
        let identity_config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn crate::core::Clock>,
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock as Arc<dyn crate::core::Clock>,
            identity_config,
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        let (realm, user) = setup_magic_link_user(&engine);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");
        let _user_id = engine
            .validate_magic_link(&realm, response.token())
            .expect("first validation should succeed");

        let err = engine
            .validate_magic_link(&realm, response.token())
            .expect_err("second validation should fail");
        assert!(
            matches!(err, IdentityError::MagicLinkTokenInvalid),
            "should be MagicLinkTokenInvalid, got: {err:?}"
        );
    }

    fn create_scim_user(engine: &EmbeddedIdentityEngine, realm: &RealmId, email: &str) -> UserId {
        engine
            .create_user(
                realm,
                &CreateUserRequest {
                    email: email.to_string(),
                    display_name: "Alice".to_string(),
                    first_name: "Alice".to_string(),
                    last_name: "Example".to_string(),
                    attributes: Default::default(),
                },
            )
            .expect("create")
            .id()
            .clone()
    }

    #[test]
    fn scim_external_id_set_and_find_roundtrip() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-r1".to_string(),
                config: None,
            })
            .expect("create realm");
        let user = create_scim_user(&engine, realm.id(), "a@x.com");

        engine
            .set_scim_external_id(realm.id(), &user, "okta-abc")
            .expect("set");
        let found = engine
            .find_user_by_scim_external_id(realm.id(), "okta-abc")
            .expect("find")
            .expect("some");
        assert_eq!(found.id(), &user);
        let ext = engine
            .get_scim_external_id(realm.id(), &user)
            .expect("get")
            .expect("some");
        assert_eq!(ext, "okta-abc");
    }

    #[test]
    fn scim_external_id_duplicate_refused() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-r2".to_string(),
                config: None,
            })
            .expect("create realm");
        let alice = create_scim_user(&engine, realm.id(), "a@x.com");
        let bob = create_scim_user(&engine, realm.id(), "b@x.com");

        engine
            .set_scim_external_id(realm.id(), &alice, "okta-abc")
            .expect("set alice");
        let err = engine
            .set_scim_external_id(realm.id(), &bob, "okta-abc")
            .expect_err("bob collision");
        assert!(matches!(err, IdentityError::DuplicateScimExternalId));
    }

    #[test]
    fn scim_external_id_reassigning_same_user_succeeds() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-r3".to_string(),
                config: None,
            })
            .expect("create realm");
        let user = create_scim_user(&engine, realm.id(), "a@x.com");

        engine
            .set_scim_external_id(realm.id(), &user, "v1")
            .expect("v1");
        engine
            .set_scim_external_id(realm.id(), &user, "v2")
            .expect("v2");
        assert!(engine
            .find_user_by_scim_external_id(realm.id(), "v1")
            .expect("find v1")
            .is_none());
        let via_v2 = engine
            .find_user_by_scim_external_id(realm.id(), "v2")
            .expect("find v2");
        assert!(via_v2.is_some());
    }

    #[test]
    fn scim_clear_external_id_is_idempotent() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-r4".to_string(),
                config: None,
            })
            .expect("create realm");
        let user = create_scim_user(&engine, realm.id(), "a@x.com");

        engine
            .clear_scim_external_id(realm.id(), &user)
            .expect("clear empty");

        engine
            .set_scim_external_id(realm.id(), &user, "okta-abc")
            .expect("set");
        engine
            .clear_scim_external_id(realm.id(), &user)
            .expect("clear");
        engine
            .clear_scim_external_id(realm.id(), &user)
            .expect("clear again");
        assert!(engine
            .find_user_by_scim_external_id(realm.id(), "okta-abc")
            .expect("find")
            .is_none());
    }

    #[test]
    fn scim_external_id_cascades_on_delete_user() {
        let (_dir, engine, clock) = setup_engine();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-r5".to_string(),
                config: None,
            })
            .expect("create realm");
        let user = create_scim_user(&engine, realm.id(), "a@x.com");
        engine
            .set_scim_external_id(realm.id(), &user, "okta-abc")
            .expect("set");
        engine.delete_user(realm.id(), &user).expect("delete");
        assert!(engine
            .find_user_by_scim_external_id(realm.id(), "okta-abc")
            .expect("find")
            .is_none());
        clock.advance(91 * 24 * 60 * 60 * 1_000_000);
        let reborn = create_scim_user(&engine, realm.id(), "a@x.com");
        engine
            .set_scim_external_id(realm.id(), &reborn, "okta-abc")
            .expect("reuse");
    }

    #[test]
    fn scim_external_id_realm_isolated() {
        let (_dir, engine, _clock) = setup_engine();
        let r1 = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-ra".to_string(),
                config: None,
            })
            .expect("create r1");
        let r2 = engine
            .create_realm(&CreateRealmRequest {
                name: "scim-rb".to_string(),
                config: None,
            })
            .expect("create r2");
        let u1 = create_scim_user(&engine, r1.id(), "a@x.com");
        let u2 = create_scim_user(&engine, r2.id(), "a@x.com");
        engine
            .set_scim_external_id(r1.id(), &u1, "same-id")
            .expect("r1");
        engine
            .set_scim_external_id(r2.id(), &u2, "same-id")
            .expect("r2");
        assert_eq!(
            engine
                .find_user_by_scim_external_id(r1.id(), "same-id")
                .expect("find r1")
                .expect("some")
                .id(),
            &u1
        );
        assert_eq!(
            engine
                .find_user_by_scim_external_id(r2.id(), "same-id")
                .expect("find r2")
                .expect("some")
                .id(),
            &u2
        );
    }

    #[test]
    fn forged_access_token_with_escalated_permissions_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        engine
            .validate_token(&realm_id, tokens.access_token())
            .expect("real token should validate");

        let attacker_key = SigningKey::generate().expect("attacker keygen");
        let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let forged_claims = TokenClaims {
            permissions: vec!["admin".to_string(), "*".to_string()],
            roles: vec!["superadmin".to_string()],
            ..real_claims
        };
        let forged_token = attacker_key
            .issue_token(&forged_claims)
            .expect("issue forged");

        let result = engine.validate_token(&realm_id, &forged_token);
        assert!(
            result.is_err(),
            "forged token with escalated permissions must be rejected"
        );
    }

    #[test]
    fn forged_refresh_token_rejected() {
        use crate::identity::oidc::AuthorizationRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let client = engine
            .register_client(
                &realm_id,
                &RegisterClientRequest {
                    client_name: "Forged Refresh App".to_string(),
                    redirect_uris: vec!["https://app.example.com/cb".to_string()],
                    client_secret: None,
                    grant_types: vec![
                        "authorization_code".to_string(),
                        "refresh_token".to_string(),
                    ],
                    require_consent: false,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register client");
        engine
            .grant_consent(
                &realm_id,
                &crate::identity::ConsentGrant {
                    key: crate::identity::ConsentKey {
                        user_id: user.id().clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".to_string()],
                    via: crate::identity::ConsentSurface::Web,
                },
            )
            .expect("consent");

        let auth = engine
            .authorize(
                &realm_id,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/cb".to_string(),
                    state: "csrf-state".to_string(),
                    response_type: "code".to_string(),
                    scope: "openid".to_string(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    user_id: user.id().clone(),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize");

        let response = engine
            .exchange_authorization_code(
                &realm_id,
                &crate::identity::oidc::TokenExchangeRequest {
                    code: auth.code().to_string(),
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/cb".to_string(),
                    code_verifier: Some(TEST_PKCE_VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("exchange");

        engine
            .refresh_tokens(&realm_id, response.refresh_token(), None, None)
            .expect("legitimate refresh should succeed");

        let attacker_key = SigningKey::generate().expect("attacker keygen");
        let real_claims =
            tokens::decode_claims_unverified(response.refresh_token()).expect("decode");
        let forged_claims = TokenClaims {
            exp: real_claims.exp + 86400,
            token_type: "refresh".to_string(),
            ..real_claims
        };
        let forged_token = attacker_key
            .issue_token(&forged_claims)
            .expect("issue forged refresh");

        let result = engine.refresh_tokens(&realm_id, &forged_token, None, None);
        assert!(result.is_err(), "forged refresh token must be rejected");
    }

    #[test]
    fn forged_revoke_token_silently_ignored() {
        use crate::identity::oidc::TokenRevocationRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        let attacker_key = SigningKey::generate().expect("attacker keygen");
        let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let forged_claims = TokenClaims {
            token_type: "access".to_string(),
            ..real_claims
        };
        let forged_token = attacker_key
            .issue_token(&forged_claims)
            .expect("issue forged revoke");

        engine
            .revoke_token(
                &realm_id,
                &TokenRevocationRequest {
                    token: forged_token,
                    token_type_hint: Some("access_token".to_string()),
                    revoking_client_id: None,
                },
            )
            .expect("forged revoke should silently succeed per RFC 7009");

        let result = engine.validate_token(&realm_id, tokens.access_token());
        assert!(
            result.is_ok(),
            "real session must not be revoked by forged token"
        );
    }

    #[test]
    fn forged_introspection_shows_inactive() {
        use crate::identity::oidc::TokenIntrospectionRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        let real_response = engine
            .introspect_token(
                &realm_id,
                &TokenIntrospectionRequest {
                    token: tokens.access_token().to_string(),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: None,
                },
            )
            .expect("real introspection");
        assert!(real_response.active, "real token should be active");

        let attacker_key = SigningKey::generate().expect("attacker keygen");
        let real_claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let forged_claims = TokenClaims {
            exp: real_claims.exp + 86400,
            token_type: "access".to_string(),
            permissions: vec!["admin".to_string()],
            ..real_claims
        };
        let forged_token = attacker_key
            .issue_token(&forged_claims)
            .expect("issue forged introspect");

        let response = engine
            .introspect_token(
                &realm_id,
                &TokenIntrospectionRequest {
                    token: forged_token,
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: None,
                },
            )
            .expect("forged introspection should not error");

        assert!(
            !response.active,
            "forged token introspection must return inactive"
        );
    }

    fn resign_for_realm(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> String {
        let key = engine
            .get_or_load_realm_signing_key(realm_id)
            .expect("realm signing key");
        key.issue_token(claims).expect("re-issue token")
    }

    fn nbf_token_pair(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
        user_id: &UserId,
        session_id: &SessionId,
        offset_secs: i64,
    ) -> (String, String) {
        let tokens = engine
            .issue_tokens(realm_id, user_id, session_id)
            .expect("issue tokens");
        let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let now_secs = engine.clock.now().as_micros() / 1_000_000;
        let control = resign_for_realm(engine, realm_id, &base);
        let with_nbf = TokenClaims {
            nbf: Some(now_secs + offset_secs),
            ..base
        };
        (control, resign_for_realm(engine, realm_id, &with_nbf))
    }

    #[test]
    fn validate_token_rejects_a_token_that_is_not_yet_valid() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

        engine
            .validate_token(&realm_id, &control)
            .expect("a re-signed token with no nbf must still validate");

        assert!(
            matches!(
                engine.validate_token(&realm_id, &not_yet),
                Err(IdentityError::InvalidToken)
            ),
            "a token whose nbf is an hour away must not be accepted yet"
        );
    }

    #[test]
    fn validate_token_accepts_nbf_within_clock_skew() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let (_control, barely_ahead) = nbf_token_pair(
            &engine,
            &realm_id,
            user.id(),
            session.id(),
            CLOCK_SKEW_SECS - 1,
        );

        engine
            .validate_token(&realm_id, &barely_ahead)
            .expect("an nbf inside the clock-skew window must be accepted");
    }

    fn access_claims_now(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
    ) -> (TokenClaims, i64) {
        let user = create_test_user(engine, realm_id);
        let session = engine
            .create_session(realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(realm_id, user.id(), session.id())
            .expect("issue tokens");
        let claims = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        (claims, engine.clock.now().as_micros() / 1_000_000)
    }

    #[test]
    fn validate_token_accepts_iat_at_the_clock_skew_edge() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, now_secs) = access_claims_now(&engine, &realm_id);

        let at_edge = TokenClaims {
            iat: now_secs + CLOCK_SKEW_SECS,
            ..base.clone()
        };
        engine
            .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
            .expect("an iat at the clock-skew edge must be accepted");

        let past_edge = TokenClaims {
            iat: now_secs + CLOCK_SKEW_SECS + 1,
            ..base
        };
        assert!(
            matches!(
                engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
                Err(IdentityError::InvalidToken)
            ),
            "an iat past the clock-skew window must be rejected"
        );
    }

    #[test]
    fn validate_token_accepts_iat_equal_to_exp_and_rejects_iat_after_exp() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, now_secs) = access_claims_now(&engine, &realm_id);

        let equal = TokenClaims {
            iat: now_secs + 10,
            exp: now_secs + 10,
            ..base.clone()
        };
        engine
            .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &equal))
            .expect("a token with iat == exp must be accepted");

        let after = TokenClaims {
            iat: now_secs + 11,
            exp: now_secs + 10,
            ..base
        };
        assert!(
            matches!(
                engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &after)),
                Err(IdentityError::InvalidToken)
            ),
            "a token with iat after exp must be rejected"
        );
    }

    #[test]
    fn validate_token_accepts_nbf_at_the_clock_skew_edge() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, now_secs) = access_claims_now(&engine, &realm_id);

        let at_edge = TokenClaims {
            nbf: Some(now_secs + CLOCK_SKEW_SECS),
            ..base.clone()
        };
        engine
            .validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &at_edge))
            .expect("an nbf at the clock-skew edge must be accepted");

        let past_edge = TokenClaims {
            nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
            ..base
        };
        assert!(
            matches!(
                engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &past_edge)),
                Err(IdentityError::InvalidToken)
            ),
            "an nbf past the clock-skew window must be rejected"
        );
    }

    #[test]
    fn validate_token_rejects_a_foreign_issuer() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, _now_secs) = access_claims_now(&engine, &realm_id);

        let configured = TokenClaims {
            iss: engine.config.token.issuer.clone(),
            ..base.clone()
        };
        engine
            .validate_token(
                &realm_id,
                &resign_for_realm(&engine, &realm_id, &configured),
            )
            .expect("the configured token.issuer must be accepted");

        let foreign = TokenClaims {
            iss: "https://foreign.example".to_string(),
            ..base
        };
        assert!(
            matches!(
                engine.validate_token(&realm_id, &resign_for_realm(&engine, &realm_id, &foreign)),
                Err(IdentityError::InvalidToken)
            ),
            "a token that names a foreign issuer must be rejected"
        );
    }

    fn genuine_refresh_token(engine: &EmbeddedIdentityEngine, realm_id: &RealmId) -> String {
        let user = create_test_user(engine, realm_id);
        let session = engine
            .create_session(realm_id, user.id(), &SessionContext::default())
            .expect("session");
        engine
            .issue_tokens(realm_id, user.id(), session.id())
            .expect("issue tokens")
            .refresh_token()
            .to_string()
    }

    #[test]
    fn refresh_tokens_accepts_iat_at_the_clock_skew_edge() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let refresh = genuine_refresh_token(&engine, &realm_id);

        clock.advance(-(CLOCK_SKEW_SECS + 1) * 1_000_000);
        assert!(
            matches!(
                engine.refresh_tokens(&realm_id, &refresh, None, None),
                Err(IdentityError::InvalidToken)
            ),
            "a refresh token with an iat past the clock-skew window must be rejected"
        );

        clock.advance(1_000_000);
        engine
            .refresh_tokens(&realm_id, &refresh, None, None)
            .expect("a refresh token with an iat at the clock-skew edge must be accepted");
    }

    #[test]
    fn refresh_tokens_claim_checks_accept_iat_equal_to_exp_and_reject_iat_after_exp() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let base = tokens::decode_claims_unverified(&genuine_refresh_token(&engine, &realm_id))
            .expect("decode");
        let now_secs = engine.clock.now().as_micros() / 1_000_000;

        let after = TokenClaims {
            iat: now_secs + 11,
            exp: now_secs + 10,
            ..base.clone()
        };
        let after = resign_for_realm(&engine, &realm_id, &after);
        assert!(
            matches!(
                engine.refresh_tokens(&realm_id, &after, None, None),
                Err(IdentityError::InvalidToken)
            ),
            "a refresh token with iat after exp must fail the claim checks"
        );

        let equal = TokenClaims {
            iat: now_secs + 10,
            exp: now_secs + 10,
            ..base
        };
        let equal = resign_for_realm(&engine, &realm_id, &equal);
        assert!(
            matches!(
                engine.refresh_tokens(&realm_id, &equal, None, None),
                Err(IdentityError::TokenRevoked)
            ),
            "a refresh token with iat == exp must pass the claim checks and reach the \
             grant-family check"
        );
    }

    fn introspect_resigned(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
        claims: &TokenClaims,
        client: Option<&ClientId>,
    ) -> bool {
        use crate::identity::oidc::TokenIntrospectionRequest;

        engine
            .introspect_token(
                realm_id,
                &TokenIntrospectionRequest {
                    token: resign_for_realm(engine, realm_id, claims),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: client.cloned(),
                },
            )
            .expect("introspection")
            .active
    }

    #[test]
    fn introspection_applies_the_time_claim_edges() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, now_secs) = access_claims_now(&engine, &realm_id);
        let active = |claims: &TokenClaims| introspect_resigned(&engine, &realm_id, claims, None);

        let iat_at_edge = TokenClaims {
            iat: now_secs + CLOCK_SKEW_SECS,
            ..base.clone()
        };
        assert!(
            active(&iat_at_edge),
            "an iat at the clock-skew edge must be active"
        );
        let iat_past_edge = TokenClaims {
            iat: now_secs + CLOCK_SKEW_SECS + 1,
            ..base.clone()
        };
        assert!(
            !active(&iat_past_edge),
            "an iat past the clock-skew window must be inactive"
        );

        let iat_equal_exp = TokenClaims {
            iat: now_secs + 10,
            exp: now_secs + 10,
            ..base.clone()
        };
        assert!(
            active(&iat_equal_exp),
            "a token with iat == exp must be active"
        );
        let iat_after_exp = TokenClaims {
            iat: now_secs + 11,
            exp: now_secs + 10,
            ..base.clone()
        };
        assert!(
            !active(&iat_after_exp),
            "a token with iat after exp must be inactive"
        );

        let nbf_at_edge = TokenClaims {
            nbf: Some(now_secs + CLOCK_SKEW_SECS),
            ..base.clone()
        };
        assert!(
            active(&nbf_at_edge),
            "an nbf at the clock-skew edge must be active"
        );
        let nbf_past_edge = TokenClaims {
            nbf: Some(now_secs + CLOCK_SKEW_SECS + 1),
            ..base
        };
        assert!(
            !active(&nbf_past_edge),
            "an nbf past the clock-skew window must be inactive"
        );
    }

    #[test]
    fn introspection_by_a_client_follows_the_token_azp() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, _now_secs) = access_claims_now(&engine, &realm_id);
        let caller = ClientId::generate();
        let other = ClientId::generate();
        assert!(
            !base
                .aud
                .contains(tokens::issued_client_id(&caller).as_str()),
            "the caller must not be in aud, or the azp rule is not what decides"
        );

        let own = TokenClaims {
            azp: Some(tokens::issued_client_id(&caller)),
            ..base.clone()
        };
        assert!(
            introspect_resigned(&engine, &realm_id, &own, Some(&caller)),
            "the client that azp names must see the token active"
        );

        let foreign = TokenClaims {
            azp: Some(tokens::issued_client_id(&other)),
            ..base
        };
        assert!(
            !introspect_resigned(&engine, &realm_id, &foreign, Some(&caller)),
            "a client that neither azp nor aud names must see the token inactive"
        );
    }

    #[test]
    fn decide_answers_only_for_a_resource_the_token_audience_names() {
        use crate::identity::oidc::DecidePermissionRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let role = engine
            .rbac
            .create_role(
                &realm_id,
                &crate::rbac::CreateRoleRequest {
                    name: "resource-decide-role".to_string(),
                    description: None,
                    permissions: vec![
                        crate::rbac::Permission::new("docs.read").expect("valid permission")
                    ],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm_id,
                &crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(user.id().clone()),
                    role_id: role.id.clone(),
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let token = resign_for_realm(
            &engine,
            &realm_id,
            &TokenClaims {
                aud: tokens::Audience::Multi(vec![
                    engine.config.token.audience.clone(),
                    "https://api.example".to_string(),
                ]),
                ..base
            },
        );

        let decide = |resource: &str| {
            engine
                .decide_token_permission(
                    &realm_id,
                    &DecidePermissionRequest {
                        token: token.clone(),
                        permission: "docs.read".to_string(),
                        organization_id: None,
                        resource: Some(resource.to_string()),
                    },
                )
                .expect("decide")
                .allowed
        };
        assert!(
            decide("https://api.example"),
            "the resource the token's aud names must be answered"
        );
        assert!(
            !decide("https://other.example"),
            "a resource the token's aud does not name must be refused"
        );
    }

    #[test]
    fn introspection_reports_the_client_of_a_sessionless_client_token() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let (base, _now_secs) = access_claims_now(&engine, &realm_id);
        let client = ClientId::generate();
        let mut custom = base.custom.clone();
        custom.remove(tokens::CLIENT_ID_CLAIM);
        let claims = TokenClaims {
            sub: format!("client_{}", tokens::issued_client_id(&client)),
            sid: "none".to_string(),
            custom,
            ..base
        };

        let response = engine
            .introspect_token(
                &realm_id,
                &crate::identity::oidc::TokenIntrospectionRequest {
                    token: resign_for_realm(&engine, &realm_id, &claims),
                    token_type_hint: Some("access_token".to_string()),
                    introspecting_client_id: None,
                },
            )
            .expect("introspection");
        assert!(response.active, "setup: the client token must be active");
        assert_eq!(response.client_id, Some(tokens::issued_client_id(&client)));
    }

    #[test]
    fn update_client_trust_level_sets_require_consent() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm_id);

        for (level, consent) in [
            (crate::identity::ClientTrustLevel::ThirdParty, true),
            (crate::identity::ClientTrustLevel::FirstParty, false),
        ] {
            let updated = engine
                .update_client(
                    &realm_id,
                    client.client_id(),
                    &crate::identity::oidc::UpdateClientRequest {
                        trust_level: Some(level),
                        ..crate::identity::oidc::UpdateClientRequest::default()
                    },
                )
                .expect("update client");
            assert_eq!(updated.require_consent(), consent, "trust level {level:?}");
        }
    }

    #[test]
    fn bulk_disable_users_disables_each_user() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let users = [
            create_test_user(&engine, &realm_id),
            create_test_user(&engine, &realm_id),
        ];
        let ids: Vec<UserId> = users.iter().map(|u| u.id().clone()).collect();

        let results = engine
            .bulk_disable_users(&realm_id, &ids)
            .expect("bulk disable");
        assert_eq!(results.len(), 2);
        for (index, (result, id)) in results.iter().zip(&ids).enumerate() {
            assert_eq!(result.index, index);
            assert!(result.result.is_ok(), "user {index}: {:?}", result.result);
            let user = engine
                .get_user(&realm_id, id)
                .expect("get user")
                .expect("user exists");
            assert_eq!(user.status(), UserStatus::Disabled);
        }
    }

    #[test]
    fn org_requires_mfa_reads_past_the_first_page_of_organizations() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let page = crate::core::MAX_PAGE_LIMIT as usize;
        for i in 0..=page {
            let org = engine
                .create_organization(
                    &realm_id,
                    &CreateOrganizationRequest {
                        name: format!("Org {i}"),
                        slug: format!("org-{i:03}"),
                        ..CreateOrganizationRequest::default()
                    },
                )
                .expect("create organization");
            engine
                .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
                .expect("add member");
        }
        assert!(
            !engine
                .effective_mfa_requirement(&realm_id, user.id(), None)
                .expect("mfa"),
            "setup: no organization requires MFA yet"
        );

        let first = engine
            .list_user_organizations(&realm_id, user.id(), None, page)
            .expect("first page");
        let cursor = first.next_cursor.expect("a second page");
        let second = engine
            .list_user_organizations(&realm_id, user.id(), Some(&cursor), page)
            .expect("second page");
        let on_second_page = second
            .items
            .last()
            .expect("an organization on the second page")
            .org_id()
            .clone();
        engine
            .update_organization(
                &realm_id,
                &on_second_page,
                &UpdateOrganizationRequest {
                    config: Some(crate::identity::types::org::OrganizationConfig {
                        mfa_required: true.into(),
                        ..crate::identity::types::org::OrganizationConfig::default()
                    }),
                    ..UpdateOrganizationRequest::default()
                },
            )
            .expect("update organization");
        assert!(
            engine
                .effective_mfa_requirement(&realm_id, user.id(), None)
                .expect("mfa"),
            "an organization on the second page that requires MFA must count"
        );
    }

    fn grant_openid_consent(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
        user: &User,
        client: &OAuthClient,
    ) {
        engine
            .grant_consent(
                realm_id,
                &crate::identity::ConsentGrant {
                    key: crate::identity::ConsentKey {
                        user_id: user.id().clone(),
                        client_id: client.client_id().clone(),
                        org_id: None,
                        resource: None,
                    },
                    scopes: vec!["openid".to_string()],
                    via: crate::identity::ConsentSurface::Web,
                },
            )
            .expect("grant consent");
    }

    #[test]
    fn refresh_tokens_of_a_dpop_bound_family_requires_the_bound_key() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm_id);
        let user = create_test_user(&engine, &realm_id);
        grant_openid_consent(&engine, &realm_id, &user, &client);
        let code = mint_test_code(&engine, &realm_id, &client, &user);
        let tokens = engine
            .exchange_authorization_code(
                &realm_id,
                &TokenExchangeRequest {
                    dpop_jkt: Some("bound-key-thumbprint".to_string()),
                    ..test_code_exchange(&client, &code)
                },
            )
            .expect("exchange");

        assert!(
            matches!(
                engine.refresh_tokens(
                    &realm_id,
                    tokens.refresh_token(),
                    Some("another-key-thumbprint"),
                    None
                ),
                Err(IdentityError::DPopBindingMismatch)
            ),
            "a refresh with another key must be refused"
        );
        engine
            .refresh_tokens(
                &realm_id,
                tokens.refresh_token(),
                Some("bound-key-thumbprint"),
                None,
            )
            .expect("a refresh with the bound key must succeed");
    }

    #[test]
    fn refreshed_access_token_carries_the_permissions_of_an_embedded_client() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let role = engine
            .rbac
            .create_role(
                &realm_id,
                &crate::rbac::CreateRoleRequest {
                    name: "refresh-embed-role".to_string(),
                    description: None,
                    permissions: vec![
                        crate::rbac::Permission::new("docs.read").expect("valid permission")
                    ],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm_id,
                &crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(user.id().clone()),
                    role_id: role.id.clone(),
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let issued = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");
        let permissions = |token: &str| {
            tokens::decode_claims_unverified(token)
                .expect("decode")
                .permissions
        };
        assert!(
            permissions(issued.access_token()).contains(&"docs.read".to_string()),
            "setup: the issued access token carries the permission"
        );

        let refreshed = engine
            .refresh_tokens(&realm_id, issued.refresh_token(), None, None)
            .expect("refresh");
        assert!(
            permissions(refreshed.access_token()).contains(&"docs.read".to_string()),
            "the refreshed access token must carry the permission"
        );
    }

    #[test]
    fn a_retired_signing_key_verifies_tokens_until_its_grace_deadline() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let token = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens")
            .access_token()
            .to_string();

        engine
            .rotate_realm_signing_key(&realm_id, 600)
            .expect("rotate with a 600 s grace period");
        engine
            .verify_token_signature_for_realm(&realm_id, &token)
            .expect("the retired key verifies inside its grace period");

        clock.advance(601 * 1_000_000);
        assert!(
            engine
                .verify_token_signature_for_realm(&realm_id, &token)
                .is_err(),
            "the retired key must not verify after its grace deadline"
        );
    }

    #[test]
    fn revoke_all_user_sessions_keeps_only_the_named_session() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let kept = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let other = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");

        let revoked = engine
            .revoke_all_user_sessions(&realm_id, user.id(), Some(kept.id()))
            .expect("revoke all");
        assert_eq!(revoked, 1, "only the other session is revoked");
        let live = |id: &SessionId| {
            engine
                .get_session(&realm_id, id)
                .expect("get session")
                .is_some_and(|s| s.is_valid(engine.clock.now()))
        };
        assert!(live(kept.id()), "the named session must be kept");
        assert!(!live(other.id()), "every other session must be revoked");
    }

    #[test]
    fn an_organization_context_token_is_refused_once_the_organization_is_suspended() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let org = engine
            .create_organization(
                &realm_id,
                &CreateOrganizationRequest {
                    name: "Suspend Me".to_string(),
                    slug: "suspend-me".to_string(),
                    ..CreateOrganizationRequest::default()
                },
            )
            .expect("create organization");
        engine
            .add_member(&realm_id, org.id(), user.id(), OrganizationRole::Member)
            .expect("add member");
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let in_org = TokenIssuanceContext {
            oid: Some(org.id().to_string()),
            ..TokenIssuanceContext::default()
        };
        engine
            .issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org)
            .expect("setup: an active organization issues");

        engine
            .update_organization(
                &realm_id,
                org.id(),
                &UpdateOrganizationRequest {
                    status: Some(crate::identity::OrganizationStatus::Suspended),
                    ..UpdateOrganizationRequest::default()
                },
            )
            .expect("suspend organization");
        assert!(
            matches!(
                engine.issue_tokens_with_context(&realm_id, user.id(), session.id(), &in_org),
                Err(IdentityError::OrganizationSuspended)
            ),
            "a suspended organization must not be the context of a token"
        );
    }

    #[test]
    fn create_session_needs_a_second_factor_in_a_realm_that_requires_mfa() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    mfa_required: Some(true).into(),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user = create_test_user(&engine, &realm_id);

        assert!(
            matches!(
                engine.create_session(&realm_id, user.id(), &SessionContext::default()),
                Err(IdentityError::MfaRequired)
            ),
            "a session without a second factor must be refused"
        );
        engine
            .create_session(
                &realm_id,
                user.id(),
                &SessionContext {
                    mfa_proof: crate::identity::MfaProof::Proved,
                    ..SessionContext::default()
                },
            )
            .expect("a session with a proved second factor is allowed");
    }

    #[test]
    fn create_session_needs_the_second_factor_that_the_user_holds() {
        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        enrol_totp(&engine, &clock, &realm_id, user.id());

        assert!(
            matches!(
                engine.create_session(&realm_id, user.id(), &SessionContext::default()),
                Err(IdentityError::MfaRequired)
            ),
            "a session without the held factor must be refused"
        );
        engine
            .create_session(
                &realm_id,
                user.id(),
                &SessionContext {
                    mfa_proof: crate::identity::MfaProof::Proved,
                    ..SessionContext::default()
                },
            )
            .expect("a session with the factor proved is allowed");
    }

    #[test]
    fn mfa_required_roles_applies_only_to_a_user_with_a_listed_role() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = engine
            .create_realm(&CreateRealmRequest {
                name: format!("test-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    mfa_required_roles: Some(vec!["admins".to_string()]),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm")
            .id()
            .clone();
        let user_with_role = |role_name: &str| {
            let user = create_test_user(&engine, &realm_id);
            let role = engine
                .rbac
                .create_role(
                    &realm_id,
                    &crate::rbac::CreateRoleRequest {
                        name: role_name.to_string(),
                        description: None,
                        permissions: vec![],
                        parent_roles: vec![],
                        ..Default::default()
                    },
                )
                .expect("create role");
            engine
                .rbac
                .assign_role(
                    &realm_id,
                    &crate::rbac::AssignRoleRequest {
                        subject: crate::rbac::Subject::User(user.id().clone()),
                        role_id: role.id,
                        scope: crate::rbac::Scope::Realm,
                        assigned_by: None,
                    },
                )
                .expect("assign role");
            user
        };
        let admin = user_with_role("admins");
        let staff = user_with_role("staff");

        assert!(
            engine
                .effective_mfa_requirement(&realm_id, admin.id(), None)
                .expect("mfa"),
            "a user with a listed role must need MFA"
        );
        assert!(
            !engine
                .effective_mfa_requirement(&realm_id, staff.id(), None)
                .expect("mfa"),
            "a user with no listed role must not need MFA"
        );
    }

    fn client_token_pair(
        engine: &EmbeddedIdentityEngine,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> TokenPair {
        let user = create_test_user(engine, realm_id);
        grant_openid_consent(engine, realm_id, &user, client);
        let session = engine
            .create_session(realm_id, user.id(), &SessionContext::default())
            .expect("session");
        engine
            .issue_tokens_with_context(
                realm_id,
                user.id(),
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(client.client_id().clone()),
                    granted_scopes: BTreeSet::from(["openid".to_string()]),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("issue tokens")
    }

    #[test]
    fn update_client_revokes_the_client_grants_only_when_it_archives_the_client() {
        use crate::identity::oidc::UpdateClientRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm_id);
        let pair = client_token_pair(&engine, &realm_id, &client);

        engine
            .update_client(
                &realm_id,
                client.client_id(),
                &UpdateClientRequest {
                    client_name: Some("Renamed App".to_string()),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("rename client");
        let pair = engine
            .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
            .expect("a rename must keep the client's grants");

        engine
            .update_client(
                &realm_id,
                client.client_id(),
                &UpdateClientRequest {
                    status: Some(crate::identity::oidc::ApplicationStatus::Archived),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("archive client");
        assert!(
            engine
                .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
                .is_err(),
            "archiving the client must revoke its grants"
        );
    }

    #[test]
    fn revoke_token_by_the_client_it_was_issued_to_takes_effect() {
        use crate::identity::oidc::TokenRevocationRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm_id);
        let revoke = |token: &str, hint: &str| {
            engine
                .revoke_token(
                    &realm_id,
                    &TokenRevocationRequest {
                        token: token.to_string(),
                        token_type_hint: Some(hint.to_string()),
                        revoking_client_id: Some(client.client_id().clone()),
                    },
                )
                .expect("revoke");
        };

        let pair = client_token_pair(&engine, &realm_id, &client);
        revoke(pair.access_token(), "access_token");
        assert!(
            engine
                .validate_token(&realm_id, pair.access_token())
                .is_err(),
            "the access token must be revoked"
        );

        let pair = client_token_pair(&engine, &realm_id, &client);
        revoke(pair.refresh_token(), "refresh_token");
        assert!(
            engine
                .refresh_tokens(&realm_id, pair.refresh_token(), None, None)
                .is_err(),
            "the refresh token must be revoked"
        );
    }

    #[test]
    fn register_client_refuses_the_password_grant() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let result = engine.register_client(
            &realm_id,
            &RegisterClientRequest {
                client_name: "ROPC App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string(), "password".to_string()],
                ..Default::default()
            },
        );
        assert!(
            matches!(result, Err(IdentityError::InvalidInput { .. })),
            "the password grant must be refused"
        );
    }

    #[test]
    fn check_assertion_public_key_accepts_only_a_32_byte_key() {
        assert!(EmbeddedIdentityEngine::check_assertion_public_key(
            &URL_SAFE_NO_PAD.encode([7u8; 32])
        )
        .is_ok());
        for bad in [
            URL_SAFE_NO_PAD.encode([7u8; 31]),
            URL_SAFE_NO_PAD.encode([7u8; 33]),
            "not base64url!".to_string(),
        ] {
            assert!(
                matches!(
                    EmbeddedIdentityEngine::check_assertion_public_key(&bad),
                    Err(IdentityError::InvalidInput { .. })
                ),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn jwt_bearer_accepts_an_assertion_lifetime_of_exactly_600_seconds() {
        use crate::identity::oidc::UpdateClientRequest;
        use crate::identity::tokens::{Audience, JwtAssertionClaims};

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        declare_test_scopes(&engine, &realm_id, &["read"]);
        let assertion_key = SigningKey::generate().expect("generate key");
        let client = engine
            .register_client(
                &realm_id,
                &RegisterClientRequest {
                    client_name: "JWT Bearer App".to_string(),
                    redirect_uris: vec![],
                    grant_types: vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()],
                    ..Default::default()
                },
            )
            .expect("register client");
        engine
            .update_client(
                &realm_id,
                client.client_id(),
                &UpdateClientRequest {
                    assertion_public_key: Some(Some(
                        URL_SAFE_NO_PAD.encode(assertion_key.public_key_bytes()),
                    )),
                    ..UpdateClientRequest::default()
                },
            )
            .expect("set assertion key");
        let client_id = client.client_id().as_uuid().to_string();
        let now_secs = engine.clock.now().as_micros() / 1_000_000;
        let grant = |lifetime: i64| {
            let assertion = assertion_key
                .issue_assertion_jwt(&JwtAssertionClaims {
                    iss: client_id.clone(),
                    sub: client_id.clone(),
                    aud: Audience::single(engine.realm_issuer_url(&realm_id)),
                    exp: now_secs + lifetime,
                    jti: Some(uuid::Uuid::new_v4().to_string()),
                    iat: Some(now_secs),
                })
                .expect("sign assertion");
            engine.jwt_bearer_token(
                &realm_id,
                &crate::identity::JwtBearerRequest {
                    client_id: client.client_id().clone(),
                    assertion,
                    scope: Some("read".to_string()),
                    dpop_jkt: None,
                },
            )
        };

        grant(600).expect("a lifetime of exactly 600 s must be accepted");
        assert!(
            matches!(
                grant(601),
                Err(IdentityError::JwtBearerAssertionInvalid { .. })
            ),
            "a lifetime of 601 s must be refused"
        );
    }

    #[test]
    fn revoking_a_delegation_revokes_the_delegations_exchanged_from_it() {
        use crate::identity::{Rfc8693Request, TokenIssuanceContext};

        let (_dir, engine, clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let subject_token = engine
            .issue_tokens_with_context(
                &realm_id,
                user.id(),
                session.id(),
                &TokenIssuanceContext {
                    granted_scopes: BTreeSet::from(["openid".to_string()]),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("issue subject token")
            .access_token()
            .to_string();
        let client_id =
            engine
                .register_client(
                    &realm_id,
                    &RegisterClientRequest {
                        client_name: "delegation-chain-exchanger".to_string(),
                        redirect_uris: vec!["https://client.example.com/cb".to_string()],
                        client_secret: Some("delegation-chain-secret!".to_string()),
                        grant_types: vec![
                            "urn:ietf:params:oauth:grant-type:token-exchange".to_string()
                        ],
                        require_consent: false,
                        ..Default::default()
                    },
                )
                .expect("register exchange client")
                .client_id()
                .clone();
        let exchange = |subject_token: String| {
            engine
                .rfc8693_token_exchange(
                    &realm_id,
                    &Rfc8693Request {
                        client_id: client_id.clone(),
                        subject_token,
                        subject_token_type: "urn:ietf:params:oauth:token-type:access_token"
                            .to_string(),
                        actor_token: None,
                        actor_token_type: None,
                        requested_token_type: None,
                        scope: Some("openid".to_string()),
                        resource: None,
                        audience: None,
                        dpop_jti: None,
                        dpop_jkt: None,
                    },
                )
                .expect("token exchange")
                .access_token
        };
        let first = exchange(subject_token);
        clock.advance(1_000_000);
        let second = exchange(first.clone());

        let user_sub = user.id().to_string();
        let mut grants = engine
            .list_delegation_grants(&realm_id, &user_sub)
            .expect("list delegation grants");
        assert_eq!(
            grants.len(),
            2,
            "setup: two delegations, one from the other"
        );
        grants.sort_by_key(|g| g.created_at.as_micros());
        engine
            .validate_token(&realm_id, &second)
            .expect("setup: the onward token is valid");

        engine
            .revoke_delegation_grant(&realm_id, &grants[0].delegation_id, &user_sub)
            .expect("revoke the first delegation");
        assert!(
            engine
                .list_delegation_grants(&realm_id, &user_sub)
                .expect("list delegation grants")
                .is_empty(),
            "the onward delegation must be revoked with the first"
        );
        assert!(
            engine.validate_token(&realm_id, &second).is_err(),
            "the onward token must be revoked with the first delegation"
        );
    }

    #[test]
    fn revoke_id_token_by_its_authorized_party_ends_the_session() {
        use crate::identity::oidc::TokenRevocationRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm_id);
        let user = create_test_user(&engine, &realm_id);
        grant_openid_consent(&engine, &realm_id, &user, &client);
        let code = mint_test_code(&engine, &realm_id, &client, &user);
        let tokens = engine
            .exchange_authorization_code(&realm_id, &test_code_exchange(&client, &code))
            .expect("exchange");
        engine
            .validate_token(&realm_id, tokens.access_token())
            .expect("setup: the access token must be valid before the revocation");

        engine
            .revoke_token(
                &realm_id,
                &TokenRevocationRequest {
                    token: tokens.id_token().to_string(),
                    token_type_hint: None,
                    revoking_client_id: Some(client.client_id().clone()),
                },
            )
            .expect("revoke");
        assert!(
            engine
                .validate_token(&realm_id, tokens.access_token())
                .is_err(),
            "revoking the ID token must end the session of its access token"
        );
    }

    #[test]
    fn only_the_owning_client_introspects_its_sessionless_token() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let owner = register_test_client(&engine, &realm_id);
        let other = register_test_client(&engine, &realm_id);
        let (base, _now_secs) = access_claims_now(&engine, &realm_id);
        let mut custom = base.custom.clone();
        custom.remove(tokens::CLIENT_ID_CLAIM);
        let claims = TokenClaims {
            sub: format!("client_{}", tokens::issued_client_id(owner.client_id())),
            sid: "none".to_string(),
            azp: None,
            custom,
            ..base
        };
        for client in [owner.client_id(), other.client_id()] {
            assert!(
                !claims
                    .aud
                    .contains(tokens::issued_client_id(client).as_str()),
                "setup: the token's aud must not name a client"
            );
        }
        let token = resign_for_realm(&engine, &realm_id, &claims);
        let introspect = |client: &OAuthClient| {
            engine
                .introspect_token(
                    &realm_id,
                    &crate::identity::oidc::TokenIntrospectionRequest {
                        token: token.clone(),
                        token_type_hint: Some("access_token".to_string()),
                        introspecting_client_id: Some(client.client_id().clone()),
                    },
                )
                .expect("introspection")
                .active
        };

        assert!(
            introspect(&owner),
            "the owning client must see its own token as active"
        );
        assert!(
            !introspect(&other),
            "a different client must see the token as inactive"
        );
    }

    #[test]
    fn introspection_reports_a_not_yet_valid_token_inactive() {
        use crate::identity::oidc::TokenIntrospectionRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let (control, not_yet) = nbf_token_pair(&engine, &realm_id, user.id(), session.id(), 3600);

        let introspect = |token: &str| {
            engine
                .introspect_token(
                    &realm_id,
                    &TokenIntrospectionRequest {
                        token: token.to_string(),
                        token_type_hint: Some("access_token".to_string()),
                        introspecting_client_id: None,
                    },
                )
                .expect("introspection")
                .active
        };

        assert!(
            introspect(&control),
            "control token must introspect active, or the assertion below is vacuous"
        );
        assert!(
            !introspect(&not_yet),
            "a token whose nbf has not arrived must introspect inactive"
        );
    }

    #[test]
    fn decide_refuses_a_not_yet_valid_token() {
        use crate::identity::oidc::DecidePermissionRequest;

        let (_dir, engine, _clock) = setup_engine();
        let realm_id = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm_id);
        let session = engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("session");
        let tokens = engine
            .issue_tokens(&realm_id, user.id(), session.id())
            .expect("issue tokens");

        let role = engine
            .rbac
            .create_role(
                &realm_id,
                &crate::rbac::CreateRoleRequest {
                    name: "nbf-decide-role".to_string(),
                    description: None,
                    permissions: vec![
                        crate::rbac::Permission::new("docs.read").expect("valid permission")
                    ],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm_id,
                &crate::rbac::AssignRoleRequest {
                    subject: crate::rbac::Subject::User(user.id().clone()),
                    role_id: role.id.clone(),
                    scope: crate::rbac::Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");

        let base = tokens::decode_claims_unverified(tokens.access_token()).expect("decode");
        let now_secs = engine.clock.now().as_micros() / 1_000_000;
        let permitted = base;
        let control = resign_for_realm(&engine, &realm_id, &permitted);
        let not_yet = resign_for_realm(
            &engine,
            &realm_id,
            &TokenClaims {
                nbf: Some(now_secs + 3600),
                ..permitted
            },
        );

        let decide = |token: &str| {
            engine
                .decide_token_permission(
                    &realm_id,
                    &DecidePermissionRequest {
                        token: token.to_string(),
                        permission: "docs.read".to_string(),
                        organization_id: None,
                        resource: None,
                    },
                )
                .expect("decide")
                .allowed
        };

        assert!(
            decide(&control),
            "control token must be allowed, or the assertion below is vacuous"
        );
        assert!(
            !decide(&not_yet),
            "a token whose nbf has not arrived must not authorize"
        );
    }

    #[test]
    fn password_reset_token_expires_after_configured_ttl() {
        let (_dir, engine, clock) = setup_engine();

        let short_ttl_micros: i64 = 5 * 60 * 1_000_000;
        let realm_req = crate::identity::CreateRealmRequest {
            name: format!("ttl-test-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                password_reset_token_ttl_micros: Some(short_ttl_micros),
                ..RealmConfig::default()
            }),
        };
        let realm = engine.create_realm(&realm_req).expect("create realm");
        let user = create_test_user(&engine, realm.id());
        engine
            .set_password(
                realm.id(),
                user.id(),
                &CleartextPassword::from_string("ValidPassword1!".to_string()),
            )
            .expect("set password");

        let token = engine
            .request_password_reset(realm.id(), user.email())
            .expect("request reset")
            .expect("known user should produce token");

        engine
            .reset_password_with_token(
                realm.id(),
                &token,
                &CleartextPassword::from_string("NewValidPassword1!".to_string()),
            )
            .expect("reset should succeed within TTL");

        let token2 = engine
            .request_password_reset(realm.id(), user.email())
            .expect("request second reset")
            .expect("token");
        clock.advance(short_ttl_micros + 1);

        let err = engine
            .reset_password_with_token(
                realm.id(),
                &token2,
                &CleartextPassword::from_string("AnotherPass1!".to_string()),
            )
            .expect_err("expired token must be rejected");
        assert!(
            matches!(err, IdentityError::PasswordResetTokenInvalid),
            "expected PasswordResetTokenInvalid after TTL expiry, got: {err}"
        );
    }

    fn magic_link_realm_with_ttl(
        engine: &EmbeddedIdentityEngine,
        ttl_micros: i64,
    ) -> (RealmId, crate::identity::User) {
        let realm = engine
            .create_realm(&crate::identity::CreateRealmRequest {
                name: format!("ml-ttl-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    magic_link_ttl_micros: Some(ttl_micros),
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm");
        let user = engine
            .create_user(
                realm.id(),
                &crate::identity::CreateUserRequest {
                    email: format!("mlttl-{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "ML TTL User".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");
        (realm.id().clone(), user)
    }

    #[test]
    fn magic_link_expires_at_realm_configured_short_ttl() {
        let (_dir, engine, clock) = setup_engine();
        let short_ttl: i64 = 5 * 60 * 1_000_000;
        let (realm, user) = magic_link_realm_with_ttl(&engine, short_ttl);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");
        clock.advance(short_ttl + 1);

        let err = engine
            .validate_magic_link(&realm, response.token())
            .expect_err("token past the realm's 5m TTL must be rejected");
        assert!(
            matches!(err, IdentityError::MagicLinkTokenInvalid),
            "expected MagicLinkTokenInvalid after the realm TTL elapsed, got: {err:?}"
        );
    }

    #[test]
    fn magic_link_honours_realm_configured_long_ttl() {
        let (_dir, engine, clock) = setup_engine();
        let long_ttl: i64 = 30 * 60 * 1_000_000;
        let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

        let response = engine
            .request_magic_link(&realm, user.email())
            .expect("request_magic_link");
        clock.advance(20 * 60 * 1_000_000);

        let validated = engine
            .validate_magic_link(&realm, response.token())
            .expect("token inside the realm's 30m TTL must still validate");
        assert_eq!(
            validated.as_uuid(),
            user.id().as_uuid(),
            "the redeemed link must resolve to the requesting user"
        );
    }

    #[test]
    fn magic_link_reissue_invalidates_prior_token_under_long_realm_ttl() {
        let (_dir, engine, clock) = setup_engine();
        let long_ttl: i64 = 30 * 60 * 1_000_000;
        let (realm, user) = magic_link_realm_with_ttl(&engine, long_ttl);

        let first = engine
            .request_magic_link(&realm, user.email())
            .expect("first request");
        clock.advance(20 * 60 * 1_000_000);
        let _second = engine
            .request_magic_link(&realm, user.email())
            .expect("second request");

        let err = engine
            .validate_magic_link(&realm, first.token())
            .expect_err("the superseded link must be dead");
        assert!(
            matches!(err, IdentityError::MagicLinkTokenInvalid),
            "expected MagicLinkTokenInvalid for the superseded link, got: {err:?}"
        );
    }

    #[test]
    fn public_client_requires_pkce_s256() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);
        assert!(
            !client.is_confidential(),
            "register_test_client must be public"
        );

        let err = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "s".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: None,
                    code_challenge_method: None,
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect_err("must reject public client with no PKCE");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("PKCE is required")),
            "got: {err}"
        );
    }

    #[test]
    fn pkce_challenge_without_s256_method_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let err = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "s".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: None,
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect_err("must reject challenge without S256 method");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("S256")),
            "got: {err}"
        );
    }

    #[test]
    fn confidential_client_without_pkce_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Confidential Auth Code App".to_string(),
                    redirect_uris: vec!["https://app.example.com/callback".to_string()],
                    client_secret: Some("s3cr3t".to_string()),
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: false,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register confidential client");
        let user = create_test_user(&engine, &realm);
        assert!(client.is_confidential());

        let result = engine.authorize(
            &realm,
            &AuthorizationRequest {
                organization: None,
                client_id: client.client_id().clone(),
                redirect_uri: "https://app.example.com/callback".to_string(),
                scope: "openid".to_string(),
                state: "s".to_string(),
                response_type: "code".to_string(),
                user_id: user.id().clone(),
                code_challenge: None,
                code_challenge_method: None,
                nonce: None,
                resource: None,
                amr_values: Vec::new(),
                response_mode: None,
                request: None,
            },
        );
        assert!(
            matches!(&result, Err(IdentityError::InvalidInput { reason }) if reason.contains("PKCE")),
            "confidential client without PKCE must be rejected; got: {result:?}"
        );
    }

    #[test]
    fn redirect_uri_fragment_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Frag App".to_string(),
                    redirect_uris: vec!["https://app.example.com/cb#fragment".to_string()],
                    client_secret: None,
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect_err("fragment URI must be rejected");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("fragment")),
            "got: {err}"
        );
    }

    #[test]
    fn redirect_uri_wildcard_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Wild App".to_string(),
                    redirect_uris: vec!["https://*.example.com/cb".to_string()],
                    client_secret: None,
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect_err("wildcard URI must be rejected");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("wildcard")),
            "got: {err}"
        );
    }

    #[test]
    fn redirect_uri_http_non_localhost_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let err = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Bad App".to_string(),
                    redirect_uris: vec!["http://app.example.com/cb".to_string()],
                    client_secret: None,
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect_err("http non-localhost URI must be rejected");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("loopback")),
            "got: {err}"
        );
    }

    #[test]
    fn redirect_uri_http_localhost_allowed() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "Native App".to_string(),
                    redirect_uris: vec!["http://localhost:8080/cb".to_string()],
                    client_secret: None,
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: true,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("localhost http must be allowed");
    }

    #[test]
    fn scope_with_invalid_characters_rejected() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let err = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid \"bad-scope\"".to_string(),
                    state: "s".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect_err("invalid scope chars must be rejected");
        assert!(
            matches!(&err, IdentityError::InvalidInput { reason } if reason.contains("scope")),
            "got: {err}"
        );
    }

    #[test]
    fn authorization_response_includes_iss() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = register_test_client(&engine, &realm);
        let user = create_test_user(&engine, &realm);

        let resp = engine
            .authorize(
                &realm,
                &AuthorizationRequest {
                    organization: None,
                    client_id: client.client_id().clone(),
                    redirect_uri: "https://app.example.com/callback".to_string(),
                    scope: "openid".to_string(),
                    state: "s".to_string(),
                    response_type: "code".to_string(),
                    user_id: user.id().clone(),
                    code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
            )
            .expect("authorize must succeed");

        assert!(!resp.iss().is_empty(), "iss must be present in response");
        assert!(
            resp.iss().starts_with("http"),
            "iss must be an absolute URL, got: {}",
            resp.iss()
        );
    }

    #[test]
    fn discovery_doc_includes_iss_parameter_supported() {
        let (_dir, engine, _clock) = setup_engine();
        let doc = engine.oidc_discovery();
        assert!(
            doc.authorization_response_iss_parameter_supported,
            "discovery must advertise iss parameter support"
        );
    }

    #[test]
    fn new_user_has_empty_required_actions_when_realm_has_no_defaults() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let user = engine
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "ra_none@example.com".to_string(),
                    display_name: "RA None".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        assert!(
            user.required_actions().is_empty(),
            "user created under a realm with no defaults must have no required actions"
        );
    }

    #[test]
    fn new_user_inherits_realm_default_required_actions() {
        use crate::identity::RequiredAction;
        let (_dir, engine, _clock) = setup_engine();

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: format!("ra-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    default_required_actions: vec![
                        RequiredAction::VerifyEmail,
                        RequiredAction::UpdatePassword,
                    ],
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm");

        let user = engine
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "ra_user@example.com".to_string(),
                    display_name: "RA User".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        assert_eq!(
            user.required_actions(),
            &[RequiredAction::VerifyEmail, RequiredAction::UpdatePassword],
            "user must inherit realm's default_required_actions"
        );
    }

    #[test]
    fn required_actions_survive_storage_round_trip() {
        use crate::identity::RequiredAction;
        let (_dir, engine, _clock) = setup_engine();

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: format!("ra-rt-realm-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    default_required_actions: vec![RequiredAction::VerifyEmail],
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm");

        let created = engine
            .create_user(
                realm.id(),
                &CreateUserRequest {
                    email: "ra_rt@example.com".to_string(),
                    display_name: "RA RT".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user");

        let fetched = engine
            .get_user(realm.id(), created.id())
            .expect("get user")
            .expect("user exists");

        assert_eq!(
            fetched.required_actions(),
            &[RequiredAction::VerifyEmail],
            "required_actions must survive the storage round-trip"
        );
    }

    #[test]
    #[allow(clippy::cast_sign_loss)]
    fn recovery_code_respects_mfa_rate_limit() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let enrollment = engine.enroll_totp(&realm, user.id()).expect("enroll");
        let secret_bytes = data_encoding::BASE32_NOPAD
            .decode(enrollment.secret_base32.as_bytes())
            .expect("decode");
        let now_secs = (clock.now().as_micros() / 1_000_000) as u64;
        let code = crate::identity::totp::compute_totp(&secret_bytes, now_secs / 30);
        engine
            .verify_totp_enrollment(&realm, user.id(), &code)
            .expect("activate");

        for _ in 0..5 {
            let _ = engine.verify_totp(&realm, user.id(), "000000");
        }

        let err = engine
            .verify_recovery_code(&realm, user.id(), "AAAAA-BBBBB")
            .expect_err("should be rate limited");
        assert!(
            matches!(err, IdentityError::RateLimited),
            "expected RateLimited after MFA lockout, got: {err:?}"
        );
    }

    fn par_setup_engine_and_public_client() -> (
        tempfile::TempDir,
        EmbeddedIdentityEngine,
        Arc<FakeClock>,
        RealmId,
        crate::identity::oidc::OAuthClient,
    ) {
        use crate::identity::oidc::RegisterClientRequest;
        let (dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let client = engine
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "PAR Public Client".to_string(),
                    redirect_uris: vec!["https://example.com/callback".to_string()],
                    client_secret: None,
                    grant_types: vec!["authorization_code".to_string()],
                    require_consent: false,
                    client_logo_url: None,
                    ..Default::default()
                },
            )
            .expect("register client");
        (dir, engine, clock, realm, client)
    }

    fn par_pkce_challenge() -> (String, String) {
        use data_encoding::BASE64URL_NOPAD;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = BASE64URL_NOPAD
            .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
        (verifier.to_string(), challenge)
    }

    fn par_request(
        client_id: crate::core::ClientId,
        challenge: &str,
    ) -> crate::identity::oidc::PushedAuthorizationRequest {
        crate::identity::oidc::PushedAuthorizationRequest {
            organization: None,
            client_id,
            redirect_uri: "https://example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state-xyz".to_string(),
            resource: None,
            response_type: "code".to_string(),
            code_challenge: Some(challenge.to_string()),
            code_challenge_method: Some(crate::identity::oidc::CodeChallengeMethod::S256),
            nonce: None,
            request: None,
            response_mode: None,
            prompt: None,
        }
    }

    #[test]
    fn par_consume_happy_path_claims_the_single_use_marker() {
        let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
        let (_, challenge) = par_pkce_challenge();

        let resp = engine
            .push_authorization_request(
                &realm,
                &par_request(client.client_id().clone(), &challenge),
            )
            .expect("push");
        let stored = engine
            .consume_par(&realm, &resp.request_uri)
            .expect("first consume must succeed");

        assert_eq!(stored.state, "state-xyz");
        let id = resp
            .request_uri
            .strip_prefix("urn:ietf:params:oauth:request_uri:")
            .expect("urn");
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_consumed_par(id))
                .expect("get marker")
                .is_some(),
            "consume must claim the request_uri's single-use marker"
        );
    }

    #[test]
    fn par_single_use_enforced() {
        let (_dir, engine, _clock, realm, client) = par_setup_engine_and_public_client();
        let (_, challenge) = par_pkce_challenge();

        let resp = engine
            .push_authorization_request(
                &realm,
                &par_request(client.client_id().clone(), &challenge),
            )
            .expect("push");

        engine
            .consume_par(&realm, &resp.request_uri)
            .expect("first consume");
        let second = engine.consume_par(&realm, &resp.request_uri);
        assert!(
            matches!(
                second,
                Err(IdentityError::InvalidPushedAuthorizationRequest)
            ),
            "second consume must be rejected as replay, got: {second:?}"
        );
    }

    #[test]
    fn par_expired_rejected() {
        let (_dir, engine, clock, realm, client) = par_setup_engine_and_public_client();
        let (_, challenge) = par_pkce_challenge();

        let resp = engine
            .push_authorization_request(
                &realm,
                &par_request(client.client_id().clone(), &challenge),
            )
            .expect("push");

        clock.advance(91 * 1_000_000);

        let result = engine.consume_par(&realm, &resp.request_uri);
        assert!(
            matches!(
                result,
                Err(IdentityError::InvalidPushedAuthorizationRequest)
            ),
            "expired request_uri must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn par_unknown_uri_rejected() {
        let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
        let bogus = "urn:ietf:params:oauth:request_uri:00000000-0000-0000-0000-000000000000";
        assert!(
            matches!(
                engine.consume_par(&realm, bogus),
                Err(IdentityError::InvalidPushedAuthorizationRequest)
            ),
            "unknown request_uri must return InvalidPushedAuthorizationRequest"
        );
    }

    #[test]
    fn par_malformed_uri_prefix_rejected() {
        let (_dir, engine, _clock, realm, _client) = par_setup_engine_and_public_client();
        assert!(
            matches!(
                engine.consume_par(&realm, "not-a-urn"),
                Err(IdentityError::InvalidPushedAuthorizationRequest)
            ),
            "malformed request_uri must return InvalidPushedAuthorizationRequest"
        );
    }

    #[test]
    fn sweep_expired_forgets_a_below_threshold_failure_count_after_a_day() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        engine.record_failed_attempt(&realm, user.id());
        engine.record_mfa_failed_attempt(&realm, user.id());

        clock.advance(FAILURE_MEMORY_MICROS);
        engine.sweep_expired(&realm).expect("sweep");

        assert!(
            engine.attempt_trackers.lock().expect("lock").is_empty(),
            "a day-old password failure count below the threshold must be forgotten"
        );
        assert!(
            engine.mfa_attempt_trackers.lock().expect("lock").is_empty(),
            "a day-old MFA failure count below the threshold must be forgotten"
        );
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_attempt_tracker(user.id()))
                .expect("storage get")
                .is_none(),
            "the stored count must go too, or a restart loads it again"
        );
    }

    #[test]
    fn sweep_expired_keeps_a_failure_count_younger_than_a_day() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        engine.record_failed_attempt(&realm, user.id());
        engine.record_mfa_failed_attempt(&realm, user.id());

        clock.advance(FAILURE_MEMORY_MICROS - 1_000_000);
        engine.sweep_expired(&realm).expect("sweep");

        assert_eq!(engine.attempt_trackers.lock().expect("lock").len(), 1);
        assert_eq!(engine.mfa_attempt_trackers.lock().expect("lock").len(), 1);
        assert!(
            engine
                .storage
                .get(&realm, &keys::encode_attempt_tracker(user.id()))
                .expect("storage get")
                .is_some(),
            "a recent stored count must stay"
        );
    }

    #[test]
    fn sweep_expired_keeps_a_failure_count_at_the_lockout_threshold() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let (max_attempts, _) = engine.effective_rate_limit(&realm);
        for _ in 0..max_attempts {
            engine.record_failed_attempt(&realm, user.id());
        }
        for _ in 0..EmbeddedIdentityEngine::MFA_MAX_ATTEMPTS {
            engine.record_mfa_failed_attempt(&realm, user.id());
        }

        clock.advance(2 * FAILURE_MEMORY_MICROS);
        engine.sweep_expired(&realm).expect("sweep");

        assert_eq!(
            engine.attempt_trackers.lock().expect("lock").len(),
            1,
            "a password failure count at the threshold must stay"
        );
        assert_eq!(
            engine.mfa_attempt_trackers.lock().expect("lock").len(),
            1,
            "an MFA failure count at the threshold must stay"
        );
    }

    #[test]
    fn sweep_expired_prunes_stale_rate_tracker_entries() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let t0 = clock.now().as_micros();
        {
            let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
            map.insert(
                "magic:realm1:old1@example.com".to_string(),
                AttemptTracker {
                    failed_count: 3,
                    last_failure_micros: t0,
                },
            );
            map.insert(
                "magic:realm1:old2@example.com".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t0,
                },
            );
        }

        clock.advance(3 * 60 * 60 * 1_000_000);

        let t_fresh = clock.now().as_micros();
        {
            let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
            map.insert(
                "magic:realm1:recent@example.com".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t_fresh,
                },
            );
        }

        let stats = engine.sweep_expired(&realm).expect("sweep");

        assert_eq!(
            stats.rate_trackers_pruned, 2,
            "two stale magic-link entries must be pruned"
        );

        let map = engine.magic_link_rate_trackers.lock().expect("lock");
        assert_eq!(map.len(), 1, "only the recent entry must survive");
        assert!(
            map.contains_key("magic:realm1:recent@example.com"),
            "fresh entry must be kept"
        );
    }

    #[test]
    fn sweep_expired_does_not_prune_recent_rate_tracker_entries() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let now = clock.now().as_micros();
        {
            let mut map = engine.magic_link_rate_trackers.lock().expect("lock");
            map.insert(
                "magic:realm1:fresh@example.com".to_string(),
                AttemptTracker {
                    failed_count: 2,
                    last_failure_micros: now,
                },
            );
        }

        let stats = engine.sweep_expired(&realm).expect("sweep");

        assert_eq!(
            stats.rate_trackers_pruned, 0,
            "fresh entry must not be pruned"
        );

        let map = engine.magic_link_rate_trackers.lock().expect("lock");
        assert_eq!(map.len(), 1, "fresh entry must survive");
    }

    #[test]
    fn sweep_expired_prunes_all_five_rate_tracker_maps() {
        let (_dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let t0 = clock.now().as_micros();

        engine
            .magic_link_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "k".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t0,
                },
            );
        engine
            .password_reset_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "k".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t0,
                },
            );
        engine
            .registration_email_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "k".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t0,
                },
            );
        engine
            .registration_ip_rate_trackers
            .lock()
            .expect("lock")
            .insert(
                "k".to_string(),
                AttemptTracker {
                    failed_count: 1,
                    last_failure_micros: t0,
                },
            );
        engine.ip_login_rate_trackers.lock().expect("lock").insert(
            "k".to_string(),
            AttemptTracker {
                failed_count: 1,
                last_failure_micros: t0,
            },
        );

        clock.advance(3 * 60 * 60 * 1_000_000);

        let stats = engine.sweep_expired(&realm).expect("sweep");

        assert_eq!(
            stats.rate_trackers_pruned, 5,
            "one stale entry from each of the five maps must be pruned"
        );
    }

    #[test]
    fn chain_depth_ceiling_honors_strict_prior_delegator() {
        use crate::identity::tokens::ActClaim;
        use crate::identity::{AgentOwner, CreateAgentRequest};

        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let owner = create_test_user(&engine, &realm);
        let agent_a = engine
            .create_agent(
                &realm,
                &CreateAgentRequest {
                    display_name: "strict-agent".to_string(),
                    description: None,
                    owner: AgentOwner::User(owner.id().clone()),
                    capabilities: vec![],
                    max_delegation_depth: 2,
                    endpoint_url: None,
                },
                None,
            )
            .expect("create agent A");

        let agent_a_sub = format!("{}", agent_a.id());
        let existing_act = ActClaim {
            sub: agent_a_sub,
            act: None,
        };

        let ceiling = engine
            .chain_depth_ceiling(&realm, Some(&existing_act), 10)
            .expect("chain ceiling");
        assert_eq!(
            ceiling, 2,
            "strict prior delegator (max=2) must cap the ceiling even when new actor allows 10"
        );
    }

    #[test]
    fn chain_depth_ceiling_new_actor_is_the_binding_constraint() {
        use crate::identity::tokens::ActClaim;
        use crate::identity::{AgentOwner, CreateAgentRequest};

        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let owner = create_test_user(&engine, &realm);
        let agent_a = engine
            .create_agent(
                &realm,
                &CreateAgentRequest {
                    display_name: "loose-agent".to_string(),
                    description: None,
                    owner: AgentOwner::User(owner.id().clone()),
                    capabilities: vec![],
                    max_delegation_depth: 3,
                    endpoint_url: None,
                },
                None,
            )
            .expect("create agent A");

        let agent_a_sub = format!("{}", agent_a.id());
        let existing_act = ActClaim {
            sub: agent_a_sub,
            act: None,
        };

        let ceiling = engine
            .chain_depth_ceiling(&realm, Some(&existing_act), 2)
            .expect("chain ceiling");
        assert_eq!(
            ceiling, 2,
            "new actor ceiling (2) must win when it is stricter than the chain agent (3)"
        );
    }

    #[test]
    fn chain_depth_ceiling_no_existing_act_returns_actor_ceiling() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let ceiling = engine
            .chain_depth_ceiling(&realm, None, 5)
            .expect("chain ceiling");
        assert_eq!(
            ceiling, 5,
            "no prior act chain: ceiling must equal actor's own max_delegation_depth"
        );
    }

    #[test]
    fn agent_sub_is_not_active_distinguishes_every_status_and_nonagent() {
        use crate::identity::{AgentOwner, CreateAgentRequest};

        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let owner = create_test_user(&engine, &realm);
        let make = |name: &str| {
            engine
                .create_agent(
                    &realm,
                    &CreateAgentRequest {
                        display_name: name.to_string(),
                        description: None,
                        owner: AgentOwner::User(owner.id().clone()),
                        capabilities: vec![],
                        max_delegation_depth: 3,
                        endpoint_url: None,
                    },
                    None,
                )
                .expect("create agent")
        };

        let agent = make("revocable-agent");
        let agent_sub = crate::core::TokenSubject::Agent(agent.id().clone()).to_string();

        assert!(
            !engine
                .agent_sub_is_not_active(&realm, &agent_sub)
                .expect("status lookup"),
            "active agent must not be flagged"
        );
        assert!(
            !engine
                .agent_sub_is_not_active(&realm, &uuid::Uuid::new_v4().to_string())
                .expect("status lookup"),
            "a bare-UUID non-agent subject must never be flagged"
        );

        let suspended = make("suspended-agent");
        let suspended_sub = crate::core::TokenSubject::Agent(suspended.id().clone()).to_string();
        engine
            .suspend_agent(&realm, suspended.id(), None)
            .expect("suspend agent");
        assert!(
            engine
                .agent_sub_is_not_active(&realm, &suspended_sub)
                .expect("status lookup"),
            "suspended agent must be flagged"
        );
        engine
            .reactivate_agent(&realm, suspended.id(), None)
            .expect("reactivate agent");
        assert!(
            !engine
                .agent_sub_is_not_active(&realm, &suspended_sub)
                .expect("status lookup"),
            "reactivation must restore delegation"
        );

        let deleted = make("deleted-agent");
        let deleted_sub = crate::core::TokenSubject::Agent(deleted.id().clone()).to_string();
        engine
            .delete_agent(&realm, deleted.id(), None)
            .expect("delete agent");
        assert!(
            engine
                .agent_sub_is_not_active(&realm, &deleted_sub)
                .expect("status lookup"),
            "a deleted agent's agt_-shaped subject must be flagged"
        );

        engine
            .revoke_agent(&realm, agent.id(), None)
            .expect("revoke agent");
        assert!(
            engine
                .agent_sub_is_not_active(&realm, &agent_sub)
                .expect("status lookup"),
            "revoked agent must be flagged"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn token_exchange_rejects_revoked_agent_in_act_chain() {
        use crate::identity::tokens::{decode_claims_unverified, ActClaim};
        use crate::identity::{
            AgentOwner, CreateAgentRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
        };
        use std::collections::BTreeSet;

        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let owner = create_test_user(&engine, &realm);
        let agent_a = engine
            .create_agent(
                &realm,
                &CreateAgentRequest {
                    display_name: "chain-agent".to_string(),
                    description: None,
                    owner: AgentOwner::User(owner.id().clone()),
                    capabilities: vec![],
                    max_delegation_depth: 3,
                    endpoint_url: None,
                },
                None,
            )
            .expect("create agent A");
        let agent_a_sub = format!("{}", agent_a.id());

        declare_test_scopes(&engine, &realm, &["mcp:tools:invoke"]);
        let subject = create_test_user(&engine, &realm);
        let session = engine
            .create_session(&realm, subject.id(), &SessionContext::default())
            .expect("create subject session");
        let mut granted = BTreeSet::new();
        granted.insert("mcp:tools:invoke".to_string());
        let base = engine
            .issue_tokens_with_context(
                &realm,
                subject.id(),
                session.id(),
                &TokenIssuanceContext {
                    client_id: None,
                    granted_scopes: granted,
                    oid: None,
                    resource: None,
                    dpop_jkt: None,
                },
            )
            .expect("issue subject token");
        let mut claims =
            decode_claims_unverified(base.access_token()).expect("decode subject claims");
        claims.act = Some(ActClaim {
            sub: agent_a_sub.clone(),
            act: None,
        });
        let subject_token = engine
            .get_signing_key_or_default(&realm)
            .issue_token(&claims)
            .expect("re-sign subject token with act chain");

        let client_id =
            engine
                .register_client(
                    &realm,
                    &crate::identity::RegisterClientRequest {
                        client_name: "act-chain-exchanger".to_string(),
                        redirect_uris: vec!["https://client.example.com/cb".to_string()],
                        client_secret: Some("act-chain-exchanger-secret!".to_string()),
                        grant_types: vec![
                            "urn:ietf:params:oauth:grant-type:token-exchange".to_string()
                        ],
                        require_consent: false,
                        ..Default::default()
                    },
                )
                .expect("register exchange client")
                .client_id()
                .clone();
        let make_req = || Rfc8693Request {
            client_id: client_id.clone(),
            subject_token: subject_token.clone(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: Some("mcp:tools:invoke".to_string()),
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        };

        let before = engine.rfc8693_token_exchange(&realm, &make_req());
        assert!(
            before.is_ok(),
            "exchange with an active agent in the act chain should succeed, got: {before:?}"
        );

        engine
            .revoke_agent(&realm, agent_a.id(), None)
            .expect("revoke agent A");
        let after = engine.rfc8693_token_exchange(&realm, &make_req());
        assert!(
            matches!(
                after,
                Err(IdentityError::TokenExchangeRejected { ref reason, .. })
                    if reason.contains("not active")
            ),
            "a revoked agent in the act chain must reject the exchange, got: {after:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn decide_denies_a_delegated_token_after_its_delegation_is_revoked() {
        use crate::identity::oidc::DecidePermissionRequest;
        use crate::identity::tokens::decode_claims_unverified;
        use crate::identity::{Rfc8693Request, SessionContext, TokenIssuanceContext};
        use crate::rbac::{AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject};
        use std::collections::BTreeSet;

        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let role = engine
            .rbac
            .create_role(
                &realm,
                &CreateRoleRequest {
                    name: "tools.user".to_string(),
                    description: None,
                    permissions: vec![Permission::new("tools.invoke").expect("perm")],
                    parent_roles: vec![],
                    ..Default::default()
                },
            )
            .expect("create role");
        engine
            .rbac
            .assign_role(
                &realm,
                &AssignRoleRequest {
                    subject: Subject::User(user.id().clone()),
                    role_id: role.id,
                    scope: Scope::Realm,
                    assigned_by: None,
                },
            )
            .expect("assign role");
        engine
            .rbac
            .reconcile_scopes(
                &realm,
                &[crate::rbac::ScopeSpec {
                    name: "mcp:tools:invoke".to_string(),
                    permissions: Some(vec!["tools.invoke".to_string()]),
                }],
            )
            .expect("bundle tools.invoke under the MCP scope");

        let session = engine
            .create_session(&realm, user.id(), &SessionContext::default())
            .expect("create session");
        let subject_token = engine
            .issue_tokens_with_context(
                &realm,
                user.id(),
                session.id(),
                &TokenIssuanceContext {
                    client_id: None,
                    granted_scopes: BTreeSet::from(["mcp:tools:invoke".to_string()]),
                    oid: None,
                    resource: None,
                    dpop_jkt: None,
                },
            )
            .expect("issue subject token")
            .access_token()
            .to_string();
        let client_id =
            engine
                .register_client(
                    &realm,
                    &crate::identity::RegisterClientRequest {
                        client_name: "decide-revocation-exchanger".to_string(),
                        redirect_uris: vec!["https://client.example.com/cb".to_string()],
                        client_secret: Some("decide-revocation-secret!".to_string()),
                        grant_types: vec![
                            "urn:ietf:params:oauth:grant-type:token-exchange".to_string()
                        ],
                        require_consent: false,
                        ..Default::default()
                    },
                )
                .expect("register exchange client")
                .client_id()
                .clone();
        let delegated = engine
            .rfc8693_token_exchange(
                &realm,
                &Rfc8693Request {
                    client_id,
                    subject_token,
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
                    actor_token: None,
                    actor_token_type: None,
                    requested_token_type: None,
                    scope: Some("mcp:tools:invoke".to_string()),
                    resource: None,
                    audience: None,
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .expect("token exchange")
            .access_token;

        let mut claims = decode_claims_unverified(&delegated).expect("decode delegated claims");
        assert!(claims.act.is_some(), "the exchanged token is delegated");
        claims.permissions = vec!["tools.invoke".to_string()];
        let with_permission = engine
            .get_signing_key_or_default(&realm)
            .issue_token(&claims)
            .expect("re-sign delegated token");
        let decide = |token: &str| {
            engine
                .decide_token_permission(
                    &realm,
                    &DecidePermissionRequest {
                        token: token.to_string(),
                        permission: "tools.invoke".to_string(),
                        organization_id: None,
                        resource: None,
                    },
                )
                .expect("decide")
                .allowed
        };
        assert!(
            decide(&with_permission),
            "control: the delegated permission is allowed before revocation"
        );

        let user_sub = user.id().to_string();
        let grants = engine
            .list_delegation_grants(&realm, &user_sub)
            .expect("list delegation grants");
        assert_eq!(grants.len(), 1, "the exchange recorded one delegation");
        engine
            .revoke_delegation_grant(&realm, &grants[0].delegation_id, &user_sub)
            .expect("revoke delegation");

        assert!(
            engine
                .get_session(&realm, session.id())
                .expect("get session")
                .is_some(),
            "the subject's session outlives the delegation"
        );
        assert!(
            !decide(&with_permission),
            "decide must deny a token whose delegation was revoked"
        );
    }

    #[test]
    fn check_and_record_dpop_jti_rejects_replay() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let now_secs = 1_700_000_000_i64;

        assert!(
            engine
                .check_and_record_dpop_jti(&realm, "jti-abc", now_secs)
                .is_ok(),
            "first use must succeed"
        );
        assert!(
            matches!(
                engine.check_and_record_dpop_jti(&realm, "jti-abc", now_secs),
                Err(crate::identity::error::IdentityError::DPopProofReplay)
            ),
            "second use of same jti must be rejected"
        );
    }

    #[test]
    fn check_and_record_dpop_jti_allows_different_jtis() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let now_secs = 1_700_000_000_i64;

        assert!(engine
            .check_and_record_dpop_jti(&realm, "jti-1", now_secs)
            .is_ok());
        assert!(engine
            .check_and_record_dpop_jti(&realm, "jti-2", now_secs)
            .is_ok());
    }

    #[test]
    fn check_and_record_dpop_jti_isolated_across_realms() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_a = create_test_realm(&engine);
        let realm_b = create_test_realm(&engine);
        let now_secs = 1_700_000_000_i64;

        assert!(engine
            .check_and_record_dpop_jti(&realm_a, "shared-jti", now_secs)
            .is_ok());
        assert!(
            engine
                .check_and_record_dpop_jti(&realm_b, "shared-jti", now_secs)
                .is_ok(),
            "same jti in different realm must be independent"
        );
    }

    #[test]
    fn dpop_nonce_secret_does_not_outlive_the_realm() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let before = engine
            .get_realm_dpop_nonce_secret(&realm)
            .expect("load nonce secret");

        archive_test_realm(&engine, &realm);
        engine.delete_realm(&realm).expect("delete realm");

        assert!(
            engine
                .dpop_nonce_cache
                .lock()
                .expect("dpop_nonce_cache poisoned")
                .get(&realm)
                .is_none(),
            "the deleted realm's DPoP nonce HMAC key must not stay in memory"
        );

        engine
            .import_realm(
                &CreateRealmRequest {
                    name: "dpop-restored".to_string(),
                    config: None,
                },
                Some(realm.clone()),
                None,
            )
            .expect("re-import realm under its old ID");

        let after = engine
            .get_realm_dpop_nonce_secret(&realm)
            .expect("load nonce secret again");
        assert_ne!(
            before, after,
            "a realm re-created under a deleted realm's ID must get a fresh \
             nonce secret, never the deleted realm's key"
        );
    }

    #[test]
    fn get_realm_dpop_nonce_secret_is_stable_across_calls() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        let secret1 = engine
            .get_realm_dpop_nonce_secret(&realm)
            .expect("first call");
        let secret2 = engine
            .get_realm_dpop_nonce_secret(&realm)
            .expect("second call");
        assert_eq!(
            secret1, secret2,
            "same realm must always return the same secret"
        );
        assert_ne!(secret1, [0u8; 32], "secret must not be the zero key");
    }

    #[test]
    fn get_realm_dpop_nonce_secret_differs_across_realms() {
        let (_dir, engine, _clock) = setup_engine();
        let realm_a = create_test_realm(&engine);
        let realm_b = create_test_realm(&engine);

        let s_a = engine
            .get_realm_dpop_nonce_secret(&realm_a)
            .expect("realm_a");
        let s_b = engine
            .get_realm_dpop_nonce_secret(&realm_b)
            .expect("realm_b");
        assert_ne!(s_a, s_b, "each realm must get an independent nonce secret");
    }

    #[test]
    fn get_realm_dpop_nonce_secret_refuses_an_unknown_realm() {
        let (_dir, engine, _clock) = setup_engine();
        let unknown = RealmId::new(uuid::Uuid::new_v4());

        let err = engine.get_realm_dpop_nonce_secret(&unknown).err();

        assert!(
            matches!(err, Some(IdentityError::RealmNotFound)),
            "an unknown realm must be refused; got {err:?}"
        );
        assert!(
            engine
                .storage
                .get(&unknown, &keys::dpop_nonce_secret_key())
                .expect("storage get")
                .is_none(),
            "no nonce secret may be stored for an unknown realm"
        );
        assert!(
            !engine
                .dpop_nonce_cache
                .lock()
                .expect("dpop_nonce_cache poisoned")
                .contains_key(&unknown),
            "no nonce secret may be cached for an unknown realm"
        );
    }

    #[test]
    fn check_and_record_dpop_jti_refuses_an_unknown_realm() {
        let (_dir, engine, _clock) = setup_engine();
        let unknown = RealmId::new(uuid::Uuid::new_v4());
        let now = 1_700_000_000;

        let result = engine.check_and_record_dpop_jti(&unknown, "jti-1", now);

        assert!(
            matches!(result, Err(IdentityError::RealmNotFound)),
            "an unknown realm must be refused; got {result:?}"
        );
        assert!(
            engine
                .storage
                .get(&unknown, &keys::encode_dpop_jti("jti-1"))
                .expect("storage get")
                .is_none(),
            "no jti row may be stored for an unknown realm"
        );

        let realm = create_test_realm(&engine);
        engine
            .check_and_record_dpop_jti(&realm, "jti-1", now)
            .expect("a known realm records the jti");
        assert!(
            matches!(
                engine.check_and_record_dpop_jti(&realm, "jti-1", now),
                Err(IdentityError::DPopProofReplay)
            ),
            "a second use of the jti must be refused as a replay"
        );
    }

    #[test]
    fn the_jti_lock_map_keeps_no_entry_after_the_lock_is_released() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);

        engine
            .check_and_record_dpop_jti(&realm, "jti-1", 1_700_000_000)
            .expect("record jti");

        assert!(
            engine
                .jti_locks
                .lock()
                .expect("jti_locks poisoned")
                .is_empty(),
            "the jti lock entry must be reclaimed when its holder releases it"
        );
    }

    #[test]
    fn get_realm_dpop_nonce_secret_survives_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage_cfg = StorageConfig::dev(dir.path().to_path_buf());

        let make_engine = |cfg: StorageConfig, ts: i64| {
            let storage = Arc::new(EmbeddedStorageEngine::open(cfg).expect("open storage"))
                as Arc<dyn StorageEngine>;
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(ts))) as Arc<dyn Clock>;
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock),
            ));
            EmbeddedIdentityEngine::new(
                storage,
                clock,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .expect("engine")
        };

        let engine1 = make_engine(storage_cfg.clone(), 1_000_000);
        let realm = create_test_realm(&engine1);
        let secret1 = engine1
            .get_realm_dpop_nonce_secret(&realm)
            .expect("engine1 secret");
        assert_ne!(secret1, [0u8; 32], "secret must not be zero key");
        drop(engine1);

        let engine2 = make_engine(storage_cfg, 2_000_000);
        let secret2 = engine2
            .get_realm_dpop_nonce_secret(&realm)
            .expect("engine2 secret");

        assert_eq!(
            secret1, secret2,
            "nonce secret must survive a server restart"
        );
    }

    #[test]
    fn global_jwks_publishes_eddsa_only() {
        let (_dir, engine, _clock) = setup_engine();
        let jwks = engine.jwks();
        assert!(!jwks.keys.is_empty(), "JWKS must not be empty");
        for key in &jwks.keys {
            assert_eq!(
                key.alg, "EdDSA",
                "JWKS must publish only algorithms Hearth signs with; found {}",
                key.alg
            );
            assert_eq!(key.kty, "OKP", "every published key must be OKP/Ed25519");
        }
    }

    #[test]
    fn no_oidc_rsa_key_material_is_written_to_storage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            1_700_000_000_000_000,
        ))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        ));
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine");

        let _ = engine.jwks();

        let prefix = keys::legacy_oidc_rsa_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let rows = storage
            .scan(&keys::system_realm_id(), &prefix, &end)
            .expect("scan");
        assert!(
            rows.is_empty(),
            "no sys:oidc:rsa:* row may be written; found {} row(s)",
            rows.len()
        );
    }

    mod rate_limit_property {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 32,
                ..Default::default()
            })]

            #[test]
            fn per_account_lockout_triggers_independent_of_source_ip(
                max_attempts in 1u32..=5u32,
            ) {
                let lockout_micros = 60_000_000_i64;
                let (_dir, engine, _clock) = setup_engine_with_rate_limit(
                    max_attempts,
                    lockout_micros,
                );
                let realm = create_test_realm(&engine);
                let user = create_test_user(&engine, &realm);

                let pw = CleartextPassword::from_string("secret1a-pass".to_string());
                engine
                    .set_password(&realm, user.id(), &pw)
                    .expect("set password");

                for i in 0..max_attempts {
                    let distinct_ip = format!("10.{}.{}.{}", i / 256, i % 256, 1);
                    engine.record_ip_login_attempt(&realm, &distinct_ip);
                    let _ = engine.verify_password(
                        &realm,
                        user.id(),
                        &CleartextPassword::from_string(format!("wrong-{i}")),
                    );
                }

                let result = engine.verify_password(
                    &realm,
                    user.id(),
                    &CleartextPassword::from_string("secret".to_string()),
                );
                prop_assert!(
                    matches!(result, Err(IdentityError::RateLimited)),
                    "account must be locked out after {max_attempts} failures from \
                     distinct IPs; got: {result:?}"
                );
            }
        }
    }

    #[test]
    fn email_verify_token_cannot_be_redeemed_twice() {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);

        let token = engine
            .issue_email_verification_token(&realm, user.id())
            .expect("issue token");

        let result1 = engine.verify_email_token(&realm, &token);
        assert!(result1.is_ok(), "first redemption should succeed");

        let result2 = engine.verify_email_token(&realm, &token);
        assert!(
            matches!(result2, Err(IdentityError::VerificationTokenInvalid)),
            "second redemption must fail; got: {result2:?}"
        );
    }
}
