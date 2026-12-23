use crate::core::{AuditEventId, RealmId, Timestamp};
use serde::{Deserialize, Serialize};

macro_rules! audit_actions {
    ($($variant:ident => $wire:literal,)+) => {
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
        }

        impl std::str::FromStr for AuditAction {
            type Err = String;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($wire => Ok(Self::$variant),)+
                    other => Err(format!("unknown audit action: {other}")),
                }
            }
        }
    };
}

audit_actions! {
    UserCreated => "user_created",
    UserUpdated => "user_updated",
    UserDeleted => "user_deleted",
    CredentialSet => "credential_set",
    CredentialChanged => "credential_changed",
    CredentialVerified => "credential_verified",
    SessionCreated => "session_created",
    SessionRevoked => "session_revoked",
    SessionsRevoked => "sessions_revoked",
    SessionEvicted => "session_evicted",
    TokenIssued => "token_issued",
    TokenRefreshed => "token_refreshed",
    RealmCreated => "realm_created",
    RealmUpdated => "realm_updated",
    RealmDeleted => "realm_deleted",
    ClientRegistered => "client_registered",
    AuthorizationCodeIssued => "authz_code_issued",
    AuthorizationCodeExchanged => "authz_code_exchanged",
    TupleWritten => "tuple_written",
    TupleDeleted => "tuple_deleted",
    ClientUpdated => "client_updated",
    ClientDeleted => "client_deleted",
    BulkUsersCreated => "bulk_users_created",
    BulkUsersDisabled => "bulk_users_disabled",
    OrgCreated => "org_created",
    OrgUpdated => "org_updated",
    OrgDeleted => "org_deleted",
    GroupCreated => "group_created",
    GroupUpdated => "group_updated",
    GroupDeleted => "group_deleted",
    GroupMemberAdded => "group_member_added",
    GroupMemberRemoved => "group_member_removed",
    GroupMemberRoleChanged => "group_member_role_changed",
    RoleAssigned => "role_assigned",
    RoleRevoked => "role_revoked",
    ConsentGranted => "consent_granted",
    ConsentDenied => "consent_denied",
    ConsentRevoked => "consent_revoked",
    FederationLoginStarted => "federation_login_started",
    FederationLoginCompleted => "federation_login_completed",
    FederationAccountLinked => "federation_account_linked",
    FederationAccountUnlinked => "federation_account_unlinked",
    FederationJitProvisioned => "federation_jit_provisioned",
    SamlLoginInitiated => "saml_login_initiated",
    SamlLoginCompleted => "saml_login_completed",
    SamlLoginFailed => "saml_login_failed",
    SamlIdpAuthnRequestReceived => "saml_idp_authn_request_received",
    SamlIdpResponseIssued => "saml_idp_response_issued",
    SamlIdpInitiatedSso => "saml_idp_initiated_sso",
    SamlSloRequested => "saml_slo_requested",
    SamlSloCompleted => "saml_slo_completed",
    ScimUserCreated => "scim_user_created",
    ScimUserUpdated => "scim_user_updated",
    ScimUserDeleted => "scim_user_deleted",
    ScimGroupCreated => "scim_group_created",
    ScimGroupUpdated => "scim_group_updated",
    ScimGroupDeleted => "scim_group_deleted",
    OrphanedReferenceSkipped => "orphaned_reference_skipped",
    UserPermissionGranted => "user_permission_granted",
    UserPermissionRevoked => "user_permission_revoked",
    ClientConsentGranted => "client_consent_granted",
    ClientConsentRevoked => "client_consent_revoked",
    ConsentRequiredOnRefresh => "consent_required_on_refresh",
    Cleanup => "cleanup",
    LoginFailed => "login_failed",
    LoginLocked => "login_locked",
    IpLoginLimitExceeded => "ip_login_limit_exceeded",
    BackupCreated => "backup_created",
    BackupRestored => "backup_restored",
    RealmExportWatermarked => "realm_export_watermarked",
    AgentCreated => "agent_created",
    AgentUpdated => "agent_updated",
    AgentSuspended => "agent_suspended",
    AgentReactivated => "agent_reactivated",
    AgentRevoked => "agent_revoked",
    AgentDeleted => "agent_deleted",
    AgentCredentialCreated => "agent_credential_created",
    AgentCredentialRevoked => "agent_credential_revoked",
    RequiredActionAssigned => "required_action_assigned",
    RequiredActionRemoved => "required_action_removed",
    RequiredActionCompleted => "required_action_completed",
    RequiredActionAutoCleared => "required_action_auto_cleared",
    PasswordCompromisedRejected => "password_compromised_rejected",
    BreachCheckUnavailable => "breach_check_unavailable",
    SessionLimitEnforced => "session_limit_enforced",
    AbuseDetected => "abuse_detected",
    EmailChangeInitiated => "email_change_initiated",
    EmailChangeConfirmed => "email_change_confirmed",
    OidcSilentAuthProbed => "oidc_silent_auth_probed",
    AgentDelegation => "agent_delegation",
    AgentToolInvocation => "agent_tool_invocation",
    ApprovalRequested => "approval_requested",
    ApprovalGranted => "approval_granted",
    ApprovalDenied => "approval_denied",
    AgentTokenRevoked => "agent_token_revoked",
    CrossRealmTrustCreated => "cross_realm_trust_created",
    CrossRealmTrustRevoked => "cross_realm_trust_revoked",
    ProtectedResourceRegistered => "protected_resource_registered",
    ProtectedResourceUpdated => "protected_resource_updated",
    ProtectedResourceDeleted => "protected_resource_deleted",
    AatIssued => "aat_issued",
    AatRevoked => "aat_revoked",
    TransactionTokenIssued => "transaction_token_issued",
    CrossRealmTokenIssued => "cross_realm_token_issued",
    SpiffeIdMapped => "spiffe_id_mapped",
    SpiffeAuthSuccess => "spiffe_auth_success",
    AuditLogPruned => "audit_log_pruned",
    MfaEnabled => "mfa_enabled",
    MfaDisabled => "mfa_disabled",
    InvitationCreated => "invitation_created",
    InvitationAccepted => "invitation_accepted",
    InvitationRevoked => "invitation_revoked",
    MfaRequirementChanged => "mfa_requirement_changed",
    ClusterMemberAdded => "cluster_member_added",
    ClusterMemberPromoted => "cluster_member_promoted",
    ClusterMemberRemoved => "cluster_member_removed",
    ClusterMemberReplaced => "cluster_member_replaced",
    RoleCreated => "role_created",
    RoleUpdated => "role_updated",
    RoleDeleted => "role_deleted",
    WebhookCreated => "webhook_created",
    WebhookUpdated => "webhook_updated",
    WebhookDeleted => "webhook_deleted",
    ConfigUpdated => "config_updated",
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
            | Self::ConfigUpdated => LogOnly,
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
        ];
        for (action, name, policy) in actions {
            assert_eq!(action.as_str(), name);
            assert_eq!(name.parse::<AuditAction>(), Ok(action.clone()));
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
