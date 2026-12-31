use crate::core::{AuditEventId, RealmId, Timestamp};
use serde::{Deserialize, Serialize};

macro_rules! audit_actions {
    ($($variant:ident => $wire:literal, per_token: $per_token:literal;)+) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[non_exhaustive]
        pub enum AuditAction {
            $($variant,)+
        }

        impl AuditAction {
            #[must_use]
            pub fn all() -> Vec<Self> {
                let mut v = vec![$(Self::$variant,)+];
                v.sort_by_key(|a| a.as_str());
                v
            }

            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }

            #[must_use]
            pub fn is_per_token(&self) -> bool {
                match self {
                    $(Self::$variant => $per_token,)+
                }
            }
        }

        impl std::str::FromStr for AuditAction {
            type Err = String;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $(if s == $wire || s == stringify!($variant) {
                    return Ok(Self::$variant);
                })+
                Err(format!("unknown audit action: {s}"))
            }
        }
    };
}

audit_actions! {
    UserCreated => "user_created", per_token: false;
    UserUpdated => "user_updated", per_token: false;
    UserDeleted => "user_deleted", per_token: false;
    CredentialSet => "credential_set", per_token: false;
    CredentialChanged => "credential_changed", per_token: false;
    CredentialVerified => "credential_verified", per_token: false;
    SessionCreated => "session_created", per_token: false;
    SessionRevoked => "session_revoked", per_token: false;
    SessionsRevoked => "sessions_revoked", per_token: false;
    SessionEvicted => "session_evicted", per_token: false;
    TokenIssued => "token_issued", per_token: true;
    TokenRefreshed => "token_refreshed", per_token: true;
    RealmCreated => "realm_created", per_token: false;
    RealmUpdated => "realm_updated", per_token: false;
    RealmDeleted => "realm_deleted", per_token: false;
    ClientRegistered => "client_registered", per_token: false;
    AuthorizationCodeIssued => "authz_code_issued", per_token: false;
    AuthorizationCodeExchanged => "authz_code_exchanged", per_token: false;
    TupleWritten => "tuple_written", per_token: false;
    TupleDeleted => "tuple_deleted", per_token: false;
    ClientUpdated => "client_updated", per_token: false;
    ClientDeleted => "client_deleted", per_token: false;
    BulkUsersCreated => "bulk_users_created", per_token: false;
    BulkUsersDisabled => "bulk_users_disabled", per_token: false;
    OrgCreated => "org_created", per_token: false;
    OrgUpdated => "org_updated", per_token: false;
    OrgDeleted => "org_deleted", per_token: false;
    GroupCreated => "group_created", per_token: false;
    GroupUpdated => "group_updated", per_token: false;
    GroupDeleted => "group_deleted", per_token: false;
    GroupMemberAdded => "group_member_added", per_token: false;
    GroupMemberRemoved => "group_member_removed", per_token: false;
    GroupMemberRoleChanged => "group_member_role_changed", per_token: false;
    RoleAssigned => "role_assigned", per_token: false;
    RoleRevoked => "role_revoked", per_token: false;
    ConsentGranted => "consent_granted", per_token: false;
    ConsentDenied => "consent_denied", per_token: false;
    ConsentRevoked => "consent_revoked", per_token: false;
    FederationLoginStarted => "federation_login_started", per_token: false;
    FederationLoginCompleted => "federation_login_completed", per_token: false;
    FederationAccountLinked => "federation_account_linked", per_token: false;
    FederationAccountUnlinked => "federation_account_unlinked", per_token: false;
    FederationJitProvisioned => "federation_jit_provisioned", per_token: false;
    SamlLoginInitiated => "saml_login_initiated", per_token: false;
    SamlLoginCompleted => "saml_login_completed", per_token: false;
    SamlLoginFailed => "saml_login_failed", per_token: false;
    SamlIdpAuthnRequestReceived => "saml_idp_authn_request_received", per_token: false;
    SamlIdpResponseIssued => "saml_idp_response_issued", per_token: false;
    SamlIdpInitiatedSso => "saml_idp_initiated_sso", per_token: false;
    SamlSloRequested => "saml_slo_requested", per_token: false;
    SamlSloCompleted => "saml_slo_completed", per_token: false;
    ScimUserCreated => "scim_user_created", per_token: false;
    ScimUserUpdated => "scim_user_updated", per_token: false;
    ScimUserDeleted => "scim_user_deleted", per_token: false;
    ScimGroupCreated => "scim_group_created", per_token: false;
    ScimGroupUpdated => "scim_group_updated", per_token: false;
    ScimGroupDeleted => "scim_group_deleted", per_token: false;
    OrphanedReferenceSkipped => "orphaned_reference_skipped", per_token: false;
    UserPermissionGranted => "user_permission_granted", per_token: false;
    UserPermissionRevoked => "user_permission_revoked", per_token: false;
    ClientConsentGranted => "client_consent_granted", per_token: false;
    ClientConsentRevoked => "client_consent_revoked", per_token: false;
    ConsentRequiredOnRefresh => "consent_required_on_refresh", per_token: false;
    Cleanup => "cleanup", per_token: false;
    LoginFailed => "login_failed", per_token: false;
    LoginLocked => "login_locked", per_token: false;
    IpLoginLimitExceeded => "ip_login_limit_exceeded", per_token: false;
    BackupCreated => "backup_created", per_token: false;
    BackupRestored => "backup_restored", per_token: false;
    RealmExportWatermarked => "realm_export_watermarked", per_token: false;
    AgentCreated => "agent_created", per_token: false;
    AgentUpdated => "agent_updated", per_token: false;
    AgentSuspended => "agent_suspended", per_token: false;
    AgentReactivated => "agent_reactivated", per_token: false;
    AgentRevoked => "agent_revoked", per_token: false;
    AgentDeleted => "agent_deleted", per_token: false;
    AgentCredentialCreated => "agent_credential_created", per_token: false;
    AgentCredentialRevoked => "agent_credential_revoked", per_token: false;
    RequiredActionAssigned => "required_action_assigned", per_token: false;
    RequiredActionRemoved => "required_action_removed", per_token: false;
    RequiredActionCompleted => "required_action_completed", per_token: false;
    RequiredActionAutoCleared => "required_action_auto_cleared", per_token: false;
    PasswordCompromisedRejected => "password_compromised_rejected", per_token: false;
    BreachCheckUnavailable => "breach_check_unavailable", per_token: false;
    SessionLimitEnforced => "session_limit_enforced", per_token: false;
    AbuseDetected => "abuse_detected", per_token: false;
    EmailChangeInitiated => "email_change_initiated", per_token: false;
    EmailChangeConfirmed => "email_change_confirmed", per_token: false;
    OidcSilentAuthProbed => "oidc_silent_auth_probed", per_token: false;
    AgentDelegation => "agent_delegation", per_token: true;
    AgentToolInvocation => "agent_tool_invocation", per_token: false;
    ApprovalRequested => "approval_requested", per_token: false;
    ApprovalGranted => "approval_granted", per_token: false;
    ApprovalDenied => "approval_denied", per_token: false;
    AgentTokenRevoked => "agent_token_revoked", per_token: false;
    CrossRealmTrustCreated => "cross_realm_trust_created", per_token: false;
    CrossRealmTrustRevoked => "cross_realm_trust_revoked", per_token: false;
    ProtectedResourceRegistered => "protected_resource_registered", per_token: false;
    ProtectedResourceUpdated => "protected_resource_updated", per_token: false;
    ProtectedResourceDeleted => "protected_resource_deleted", per_token: false;
    AatIssued => "aat_issued", per_token: true;
    AatRevoked => "aat_revoked", per_token: false;
    TransactionTokenIssued => "transaction_token_issued", per_token: true;
    CrossRealmTokenIssued => "cross_realm_token_issued", per_token: true;
    SpiffeIdMapped => "spiffe_id_mapped", per_token: false;
    SpiffeAuthSuccess => "spiffe_auth_success", per_token: false;
    AuditLogPruned => "audit_log_pruned", per_token: false;
    MfaEnabled => "mfa_enabled", per_token: false;
    MfaDisabled => "mfa_disabled", per_token: false;
    InvitationCreated => "invitation_created", per_token: false;
    InvitationAccepted => "invitation_accepted", per_token: false;
    InvitationRevoked => "invitation_revoked", per_token: false;
    MfaRequirementChanged => "mfa_requirement_changed", per_token: false;
    ClusterMemberAdded => "cluster_member_added", per_token: false;
    ClusterMemberPromoted => "cluster_member_promoted", per_token: false;
    ClusterMemberRemoved => "cluster_member_removed", per_token: false;
    ClusterMemberReplaced => "cluster_member_replaced", per_token: false;
    RoleCreated => "role_created", per_token: false;
    RoleUpdated => "role_updated", per_token: false;
    RoleDeleted => "role_deleted", per_token: false;
    WebhookCreated => "webhook_created", per_token: false;
    WebhookUpdated => "webhook_updated", per_token: false;
    WebhookDeleted => "webhook_deleted", per_token: false;
    ConfigUpdated => "config_updated", per_token: false;
    PasswordEmailRequested => "password_email_requested", per_token: false;
    SignInNoticeFailed => "sign_in_notice_failed", per_token: false;
}

impl std::fmt::Display for AuditAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFailurePolicy {
    LogOnly,
    FailOperation,
}

impl AuditAction {
    pub(crate) fn is_a_removal(&self) -> bool {
        matches!(
            self,
            Self::UserDeleted
                | Self::SessionRevoked
                | Self::SessionsRevoked
                | Self::RealmDeleted
                | Self::ClientDeleted
                | Self::TupleDeleted
                | Self::OrgDeleted
                | Self::GroupDeleted
                | Self::GroupMemberRemoved
                | Self::InvitationRevoked
                | Self::BulkUsersDisabled
                | Self::ConsentRevoked
                | Self::ClientConsentRevoked
                | Self::FederationAccountUnlinked
                | Self::ScimUserDeleted
                | Self::ScimGroupDeleted
                | Self::RoleRevoked
                | Self::RoleDeleted
                | Self::UserPermissionRevoked
                | Self::AgentSuspended
                | Self::AgentRevoked
                | Self::AgentDeleted
                | Self::AgentCredentialRevoked
                | Self::AgentTokenRevoked
                | Self::AatRevoked
                | Self::CrossRealmTrustRevoked
                | Self::ProtectedResourceDeleted
                | Self::MfaDisabled
                | Self::WebhookDeleted
                | Self::SessionEvicted
                | Self::AuditLogPruned
                | Self::Cleanup
        )
    }

    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn failure_policy(&self) -> AuditFailurePolicy {
        use AuditFailurePolicy::{FailOperation, LogOnly};
        match self {
            Self::UserCreated
            | Self::UserUpdated
            | Self::CredentialSet
            | Self::CredentialVerified
            | Self::SessionCreated
            | Self::TokenIssued
            | Self::TokenRefreshed
            | Self::RealmCreated
            | Self::RealmUpdated
            | Self::ClientRegistered
            | Self::ClientUpdated
            | Self::AuthorizationCodeIssued
            | Self::AuthorizationCodeExchanged
            | Self::TupleWritten
            | Self::OrgCreated
            | Self::OrgUpdated
            | Self::GroupCreated
            | Self::GroupUpdated
            | Self::GroupMemberAdded
            | Self::GroupMemberRoleChanged
            | Self::InvitationCreated
            | Self::InvitationAccepted
            | Self::BulkUsersCreated
            | Self::ConsentGranted
            | Self::FederationLoginStarted
            | Self::FederationLoginCompleted
            | Self::FederationAccountLinked
            | Self::FederationJitProvisioned
            | Self::SamlLoginInitiated
            | Self::SamlLoginCompleted
            | Self::SamlIdpAuthnRequestReceived
            | Self::SamlIdpResponseIssued
            | Self::SamlIdpInitiatedSso
            | Self::SamlSloRequested
            | Self::SamlSloCompleted
            | Self::ScimUserCreated
            | Self::ScimUserUpdated
            | Self::ScimGroupCreated
            | Self::ScimGroupUpdated
            | Self::RoleAssigned
            | Self::UserPermissionGranted
            | Self::UserPermissionRevoked
            | Self::ClientConsentGranted
            | Self::OrphanedReferenceSkipped
            | Self::ConsentRequiredOnRefresh
            | Self::Cleanup
            | Self::LoginFailed
            | Self::IpLoginLimitExceeded
            | Self::BackupCreated
            | Self::BackupRestored
            | Self::RequiredActionAssigned
            | Self::RequiredActionRemoved
            | Self::RequiredActionCompleted
            | Self::RequiredActionAutoCleared
            | Self::BreachCheckUnavailable
            | Self::SignInNoticeFailed
            | Self::SessionLimitEnforced
            | Self::SessionEvicted
            | Self::AbuseDetected
            | Self::EmailChangeInitiated
            | Self::OidcSilentAuthProbed
            | Self::RealmExportWatermarked
            | Self::AgentCreated
            | Self::AgentUpdated
            | Self::AgentSuspended
            | Self::AgentReactivated
            | Self::AgentCredentialCreated
            | Self::AgentToolInvocation
            | Self::ApprovalRequested
            | Self::ApprovalGranted
            | Self::ApprovalDenied
            | Self::CrossRealmTrustCreated
            | Self::ProtectedResourceRegistered
            | Self::ProtectedResourceUpdated
            | Self::AatIssued
            | Self::TransactionTokenIssued
            | Self::CrossRealmTokenIssued
            | Self::SpiffeIdMapped
            | Self::SpiffeAuthSuccess
            | Self::AuditLogPruned
            | Self::MfaEnabled
            | Self::ClusterMemberAdded
            | Self::ClusterMemberPromoted
            | Self::RoleCreated
            | Self::RoleUpdated
            | Self::WebhookCreated
            | Self::WebhookUpdated
            | Self::ConfigUpdated
            | Self::PasswordEmailRequested => LogOnly,
            Self::UserDeleted
            | Self::CredentialChanged
            | Self::SessionRevoked
            | Self::RealmDeleted
            | Self::ClientDeleted
            | Self::TupleDeleted
            | Self::OrgDeleted
            | Self::GroupDeleted
            | Self::GroupMemberRemoved
            | Self::InvitationRevoked
            | Self::MfaRequirementChanged
            | Self::BulkUsersDisabled
            | Self::ConsentRevoked
            | Self::ConsentDenied
            | Self::FederationAccountUnlinked
            | Self::SamlLoginFailed
            | Self::ScimUserDeleted
            | Self::ScimGroupDeleted
            | Self::RoleRevoked
            | Self::ClientConsentRevoked
            | Self::LoginLocked
            | Self::PasswordCompromisedRejected
            | Self::SessionsRevoked
            | Self::EmailChangeConfirmed
            | Self::AgentRevoked
            | Self::AgentDeleted
            | Self::AgentCredentialRevoked
            | Self::AgentTokenRevoked
            | Self::CrossRealmTrustRevoked
            | Self::ProtectedResourceDeleted
            | Self::AatRevoked
            | Self::AgentDelegation
            | Self::MfaDisabled
            | Self::ClusterMemberRemoved
            | Self::ClusterMemberReplaced
            | Self::RoleDeleted
            | Self::WebhookDeleted => FailOperation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: AuditEventId,
    pub realm_id: RealmId,
    pub actor: String,
    pub action: AuditAction,
    pub resource_type: String,
    pub resource_id: String,
    pub timestamp: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub integrity_hash: String,
}

#[derive(Clone, Debug)]
pub struct CreateAuditEvent {
    pub realm_id: RealmId,
    pub actor: String,
    pub action: AuditAction,
    pub resource_type: String,
    pub resource_id: String,
    pub metadata: Option<crate::audit::AuditMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditRetentionConfig {
    pub retention_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<u64>,
}

impl Default for AuditRetentionConfig {
    fn default() -> Self {
        Self {
            retention_days: 90,
            max_rows: None,
        }
    }
}

pub(crate) fn retention_cutoff(retention_days: u32, now: Timestamp) -> Timestamp {
    let window = i64::from(retention_days).saturating_mul(86_400 * 1_000_000);
    Timestamp::from_micros(now.as_micros().saturating_sub(window).max(0))
}

#[derive(Clone, Debug)]
pub struct AuditQuery {
    pub realm_id: RealmId,
    pub start_time: Option<Timestamp>,
    pub end_time: Option<Timestamp>,
    pub actor: Option<String>,
    pub action: Option<AuditAction>,
    pub limit: Option<usize>,
    pub agent_id: Option<String>,
    pub tool: Option<String>,
}

impl AuditQuery {
    pub fn for_realm(realm_id: RealmId) -> Self {
        Self {
            realm_id,
            start_time: None,
            end_time: None,
            actor: None,
            action: None,
            limit: None,
            agent_id: None,
            tool: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_action_as_str_round_trips() {
        let actions = [
            AuditAction::UserCreated,
            AuditAction::UserUpdated,
            AuditAction::UserDeleted,
            AuditAction::CredentialSet,
            AuditAction::SessionCreated,
            AuditAction::RealmCreated,
            AuditAction::TupleWritten,
        ];
        for action in &actions {
            let s = action.as_str();
            assert!(!s.is_empty(), "action {action:?} has empty string");
        }
    }

    #[test]
    fn cluster_member_actions_round_trip_and_grade_their_loss() {
        let actions = [
            (
                AuditAction::ClusterMemberAdded,
                "cluster_member_added",
                AuditFailurePolicy::LogOnly,
            ),
            (
                AuditAction::ClusterMemberPromoted,
                "cluster_member_promoted",
                AuditFailurePolicy::LogOnly,
            ),
            (
                AuditAction::ClusterMemberRemoved,
                "cluster_member_removed",
                AuditFailurePolicy::FailOperation,
            ),
            (
                AuditAction::ClusterMemberReplaced,
                "cluster_member_replaced",
                AuditFailurePolicy::FailOperation,
            ),
            (
                AuditAction::SignInNoticeFailed,
                "sign_in_notice_failed",
                AuditFailurePolicy::LogOnly,
            ),
        ];
        for (action, name, policy) in actions {
            assert_eq!(action.as_str(), name);
            assert_eq!(name.parse::<AuditAction>(), Ok(action.clone()));
            assert_eq!(
                format!("{action:?}").parse::<AuditAction>(),
                Ok(action.clone())
            );
            assert!(AuditAction::all().contains(&action), "{name}");
            assert_eq!(action.failure_policy(), policy, "{name}");
        }
    }

    #[test]
    fn audit_action_display() {
        let action = AuditAction::UserCreated;
        assert_eq!(format!("{action}"), "user_created");
    }

    #[test]
    fn audit_action_serde_round_trip() {
        let action = AuditAction::SessionRevoked;
        let json = serde_json::to_string(&action).expect("serialize");
        let deserialized: AuditAction = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(action, deserialized);
    }

    #[test]
    fn audit_event_serde_round_trip() {
        let event = AuditEvent {
            id: AuditEventId::generate(),
            realm_id: RealmId::generate(),
            actor: "user_123".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "user_456".to_string(),
            timestamp: Timestamp::from_micros(1_700_000_000_000_000),
            metadata: Some(serde_json::json!({"ip": "127.0.0.1"})),
            integrity_hash: "abc123".to_string(),
        };
        let json = serde_json::to_string(&event).expect("serialize");
        let deserialized: AuditEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(event, deserialized);
    }

    #[test]
    fn create_audit_event_debug() {
        let req = CreateAuditEvent {
            realm_id: RealmId::generate(),
            actor: "system".to_string(),
            action: AuditAction::RealmCreated,
            resource_type: "realm".to_string(),
            resource_id: "realm_789".to_string(),
            metadata: None,
        };
        let debug = format!("{req:?}");
        assert!(debug.contains("RealmCreated"));
    }
}
