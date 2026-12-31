use serde::Serialize;

use crate::identity::types::ToolCaller;

#[derive(Serialize)]
pub(super) struct Change<T> {
    pub old: T,
    pub new: T,
}

#[derive(Serialize)]
pub(super) struct IpAttempts<'a> {
    pub ip: &'a str,
    pub attempt_count: u32,
}

#[derive(Serialize)]
pub(super) struct SessionPolicyEviction<'a> {
    pub user_id: String,
    pub session_id: String,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct LoginAttempts {
    pub method: &'static str,
    pub attempt_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_recorded: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct LoginLockout {
    pub attempt_count: u32,
    pub lockout_duration_micros: i64,
}

#[derive(Serialize)]
pub(super) struct MfaFailure<'a> {
    pub stage: &'static str,
    pub factor: &'a str,
}

#[derive(Serialize)]
pub(super) struct RealmStatusChange {
    pub previous_status: &'static str,
    pub status: &'static str,
}

#[derive(Serialize)]
pub(super) struct SessionsRevoked {
    pub user_id: String,
    pub count: u32,
}

#[derive(Serialize)]
pub(super) struct ClientOrigin<'a> {
    pub ip: Option<&'a str>,
    pub ua: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct NewSession<'a> {
    pub ip: Option<&'a str>,
    pub ua: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_factor: Option<&'static str>,
}

#[derive(Serialize)]
pub(super) struct SilentAuthProbe<'a> {
    pub user_id: String,
    pub client_id: &'a str,
    pub outcome: &'a str,
    pub probe_count: u32,
}

#[derive(Serialize)]
pub(super) struct InvitationCreated<'a> {
    pub org_id: String,
    pub email: &'a str,
    pub role: String,
    pub expires_at_micros: i64,
}

#[derive(Serialize)]
pub(super) struct InvitationAccepted {
    pub org_id: String,
    pub role: String,
    pub user_id: String,
    pub user_created: bool,
}

#[derive(Serialize)]
pub(super) struct OfOrganization {
    pub org_id: String,
}

#[derive(Serialize)]
pub(super) struct InvitationRole {
    pub org_id: String,
    pub role: String,
}

#[derive(Serialize)]
pub(super) struct Approval<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    pub tool: &'a str,
    pub action: &'a str,
}

pub(super) fn agent_id(caller: &ToolCaller) -> Option<String> {
    match caller {
        ToolCaller::Agent(id) => Some(id.to_string()),
        ToolCaller::App(_) => None,
    }
}

pub(super) fn client_id(caller: &ToolCaller) -> Option<String> {
    match caller {
        ToolCaller::Agent(_) => None,
        ToolCaller::App(id) => Some(id.as_uuid().to_string()),
    }
}

#[derive(Serialize)]
pub(super) struct ToolInvocation<'a> {
    pub actor: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub on_behalf_of: Option<&'a str>,
    pub delegation_chain: Vec<String>,
    pub tool: &'a str,
    pub action: &'a str,
    pub outcome: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<&'a str>,
    pub token_jti: Option<&'a str>,
    pub dpop_jkt: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct AgentOwnerChange {
    pub old_owner: String,
    pub new_owner: String,
}

#[derive(Serialize)]
pub(super) struct AgentChange<'a> {
    pub changed: &'a [&'static str],
}

#[derive(Serialize)]
pub(super) struct AbuseSignal {
    pub signal: &'static str,
}

#[derive(Serialize)]
pub(super) struct CleanupCounts {
    pub auth_codes_deleted: u64,
    pub device_codes_deleted: u64,
    pub pending_tickets_deleted: u64,
    pub grant_families_deleted: u64,
    pub rate_trackers_pruned: u64,
    pub sessions_evicted: u64,
    pub sessions_deleted: u64,
    pub errors: u64,
}

#[derive(Serialize)]
pub(super) struct ResourceServerRegistered<'a> {
    pub resource_id: String,
    pub resource_uri: &'a str,
    pub display_name: &'a str,
}

#[derive(Serialize)]
pub(super) struct ResourceServerRemoved<'a> {
    pub resource_id: String,
    pub resource_uri: &'a str,
}

#[derive(Serialize)]
pub(super) struct TokenExchanged<'a> {
    pub actor: &'a str,
    pub on_behalf_of: &'a str,
    pub delegation_chain: Vec<String>,
    pub delegation_depth: usize,
    pub effective_scope: &'a str,
    pub token_jti: &'a str,
    pub dpop_jkt: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct UserReason<'a> {
    pub user_id: String,
    pub reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct SignInMethodsRemoved<'a> {
    pub user_id: String,
    pub reason: &'a str,
    pub removed: &'a [String],
}

#[derive(Serialize)]
pub(super) struct SessionLimitReached {
    pub user_id: String,
    pub evicted: u32,
    pub policy: &'static str,
    pub limit: u32,
}

#[derive(Serialize)]
pub(super) struct NoFields {}

#[derive(Serialize)]
pub(super) struct OrphanedReference<'a> {
    pub kind: &'static str,
    pub reference: &'a str,
}

#[derive(Serialize)]
pub(super) struct DelegationRevoked<'a> {
    pub delegation_id: &'a str,
    pub actor_sub: &'a str,
    pub via: &'a str,
    pub parent_delegation_id: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct GrantedVia<T> {
    pub granted_via: T,
}

#[derive(Serialize)]
pub(super) struct ConsentRow<'a> {
    pub client_id: String,
    pub context_oid: Option<String>,
    pub resource_uri: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct ConsentRevoked<'a> {
    pub client_id: String,
    pub target_user: String,
    pub context_oid: Option<String>,
    pub resource_uri: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct OperatorTokenIssued {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_session_id: Option<String>,
    pub issued_via: &'static str,
    pub operator_user_id: String,
    pub ttl_secs: u64,
    pub jti: Option<String>,
}

#[derive(Serialize)]
pub(super) struct ImportedPassword {
    pub password: &'static str,
}

#[derive(Serialize)]
pub(super) struct ClientChange {
    pub change: &'static str,
}
