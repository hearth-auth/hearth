use crate::core::{AuditEventId, RealmId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AuditAction {
    UserCreated,
    UserUpdated,
    UserDeleted,
    CredentialSet,
    CredentialChanged,
    CredentialVerified,
    SessionCreated,
    SessionRevoked,
    SessionsRevoked,
    SessionEvicted,
    TokenIssued,
    TokenRefreshed,
    RealmCreated,
    RealmUpdated,
    RealmDeleted,
    ClientRegistered,
    AuthorizationCodeIssued,
    AuthorizationCodeExchanged,
    TupleWritten,
    TupleDeleted,
    ClientUpdated,
    ClientDeleted,
    BulkUsersCreated,
    BulkUsersDisabled,
    OrgCreated,
    OrgUpdated,
    OrgDeleted,
    GroupCreated,
    GroupUpdated,
    GroupDeleted,
    GroupMemberAdded,
    GroupMemberRemoved,
    GroupMemberRoleChanged,
    RoleAssigned,
    RoleRevoked,
    ConsentGranted,
    ConsentDenied,
    ConsentRevoked,
    FederationLoginStarted,
    FederationLoginCompleted,
    FederationAccountLinked,
    FederationAccountUnlinked,
    FederationJitProvisioned,
    SamlLoginInitiated,
    SamlLoginCompleted,
    SamlLoginFailed,
    SamlIdpAuthnRequestReceived,
    SamlIdpResponseIssued,
    SamlIdpInitiatedSso,
    SamlSloRequested,
    SamlSloCompleted,
    ScimUserCreated,
    ScimUserUpdated,
    ScimUserDeleted,
    ScimGroupCreated,
    ScimGroupUpdated,
    ScimGroupDeleted,
    OrphanedReferenceSkipped,
    UserPermissionGranted,
    UserPermissionRevoked,
    ClientConsentGranted,
    ClientConsentRevoked,
    ConsentRequiredOnRefresh,
    Cleanup,
    LoginFailed,
    LoginLocked,
    IpLoginLimitExceeded,
    BackupCreated,
    BackupRestored,
    RealmExportWatermarked,
    AgentCreated,
    AgentUpdated,
    AgentSuspended,
    AgentReactivated,
    AgentRevoked,
    AgentDeleted,
    AgentCredentialCreated,
    AgentCredentialRevoked,
    RequiredActionAssigned,
    RequiredActionRemoved,
    RequiredActionCompleted,
    RequiredActionAutoCleared,
    PasswordCompromisedRejected,
    BreachCheckUnavailable,
    SessionLimitEnforced,
    AbuseDetected,
    EmailChangeInitiated,
    EmailChangeConfirmed,
    OidcSilentAuthProbed,
    AgentDelegation,
    AgentToolInvocation,
    ApprovalRequested,
    ApprovalGranted,
    ApprovalDenied,
    AgentTokenRevoked,
    CrossRealmTrustCreated,
    CrossRealmTrustRevoked,
    ProtectedResourceRegistered,
    ProtectedResourceUpdated,
    ProtectedResourceDeleted,

    AatIssued,
    AatRevoked,
    TransactionTokenIssued,
    CrossRealmTokenIssued,
    SpiffeIdMapped,
    SpiffeAuthSuccess,
    AuditLogPruned,
    MfaEnabled,
    MfaDisabled,
    InvitationCreated,
    InvitationAccepted,
    InvitationRevoked,
    MfaRequirementChanged,
    ClusterMemberAdded,
    ClusterMemberPromoted,
    ClusterMemberRemoved,
    ClusterMemberReplaced,
}

impl AuditAction {
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn all() -> Vec<Self> {
        let mut v = vec![
            Self::UserCreated,
            Self::UserUpdated,
            Self::UserDeleted,
            Self::CredentialSet,
            Self::CredentialChanged,
            Self::CredentialVerified,
            Self::SessionCreated,
            Self::SessionRevoked,
            Self::SessionEvicted,
            Self::TokenIssued,
            Self::TokenRefreshed,
            Self::RealmCreated,
            Self::RealmUpdated,
            Self::RealmDeleted,
            Self::ClientRegistered,
            Self::ClientUpdated,
            Self::ClientDeleted,
            Self::AuthorizationCodeIssued,
            Self::AuthorizationCodeExchanged,
            Self::TupleWritten,
            Self::TupleDeleted,
            Self::BulkUsersCreated,
            Self::BulkUsersDisabled,
            Self::OrgCreated,
            Self::OrgUpdated,
            Self::OrgDeleted,
            Self::ConsentGranted,
            Self::ConsentDenied,
            Self::ConsentRevoked,
            Self::FederationLoginStarted,
            Self::FederationLoginCompleted,
            Self::FederationAccountLinked,
            Self::FederationAccountUnlinked,
            Self::FederationJitProvisioned,
            Self::SamlLoginInitiated,
            Self::SamlLoginCompleted,
            Self::SamlLoginFailed,
            Self::SamlIdpAuthnRequestReceived,
            Self::SamlIdpResponseIssued,
            Self::SamlIdpInitiatedSso,
            Self::SamlSloRequested,
            Self::SamlSloCompleted,
            Self::ScimUserCreated,
            Self::ScimUserUpdated,
            Self::ScimUserDeleted,
            Self::ScimGroupCreated,
            Self::ScimGroupUpdated,
            Self::ScimGroupDeleted,
            Self::GroupCreated,
            Self::GroupUpdated,
            Self::GroupDeleted,
            Self::GroupMemberAdded,
            Self::GroupMemberRemoved,
            Self::GroupMemberRoleChanged,
            Self::InvitationCreated,
            Self::InvitationAccepted,
            Self::InvitationRevoked,
            Self::MfaRequirementChanged,
            Self::ClusterMemberAdded,
            Self::ClusterMemberPromoted,
            Self::ClusterMemberRemoved,
            Self::ClusterMemberReplaced,
            Self::RoleAssigned,
            Self::RoleRevoked,
            Self::OrphanedReferenceSkipped,
            Self::UserPermissionGranted,
            Self::UserPermissionRevoked,
            Self::ClientConsentGranted,
            Self::ClientConsentRevoked,
            Self::ConsentRequiredOnRefresh,
            Self::Cleanup,
            Self::LoginFailed,
            Self::LoginLocked,
            Self::IpLoginLimitExceeded,
            Self::BackupCreated,
            Self::BackupRestored,
            Self::RequiredActionAssigned,
            Self::RequiredActionRemoved,
            Self::RequiredActionCompleted,
            Self::RequiredActionAutoCleared,
            Self::PasswordCompromisedRejected,
            Self::BreachCheckUnavailable,
            Self::SessionLimitEnforced,
            Self::SessionsRevoked,
            Self::AbuseDetected,
            Self::EmailChangeInitiated,
            Self::EmailChangeConfirmed,
            Self::OidcSilentAuthProbed,
            Self::RealmExportWatermarked,
        ];
        v.extend([
            Self::AgentCreated,
            Self::AgentUpdated,
            Self::AgentSuspended,
            Self::AgentReactivated,
            Self::AgentRevoked,
            Self::AgentDeleted,
            Self::AgentCredentialCreated,
            Self::AgentCredentialRevoked,
            Self::AgentDelegation,
            Self::AgentToolInvocation,
            Self::ApprovalRequested,
            Self::ApprovalGranted,
            Self::ApprovalDenied,
            Self::AgentTokenRevoked,
            Self::CrossRealmTrustCreated,
            Self::CrossRealmTrustRevoked,
            Self::ProtectedResourceRegistered,
            Self::ProtectedResourceUpdated,
            Self::ProtectedResourceDeleted,
            Self::AatIssued,
            Self::AatRevoked,
            Self::TransactionTokenIssued,
            Self::CrossRealmTokenIssued,
            Self::SpiffeIdMapped,
            Self::SpiffeAuthSuccess,
            Self::AuditLogPruned,
            Self::MfaEnabled,
            Self::MfaDisabled,
        ]);
        v.sort_by_key(|a| a.as_str());
        v
    }

    #[allow(clippy::too_many_lines)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserCreated => "user_created",
            Self::UserUpdated => "user_updated",
            Self::UserDeleted => "user_deleted",
            Self::CredentialSet => "credential_set",
            Self::CredentialChanged => "credential_changed",
            Self::CredentialVerified => "credential_verified",
            Self::SessionCreated => "session_created",
            Self::SessionRevoked => "session_revoked",
            Self::SessionEvicted => "session_evicted",
            Self::TokenIssued => "token_issued",
            Self::TokenRefreshed => "token_refreshed",
            Self::RealmCreated => "realm_created",
            Self::RealmUpdated => "realm_updated",
            Self::RealmDeleted => "realm_deleted",
            Self::ClientRegistered => "client_registered",
            Self::AuthorizationCodeIssued => "authz_code_issued",
            Self::AuthorizationCodeExchanged => "authz_code_exchanged",
            Self::TupleWritten => "tuple_written",
            Self::TupleDeleted => "tuple_deleted",
            Self::ClientUpdated => "client_updated",
            Self::ClientDeleted => "client_deleted",
            Self::BulkUsersCreated => "bulk_users_created",
            Self::BulkUsersDisabled => "bulk_users_disabled",
            Self::OrgCreated => "org_created",
            Self::OrgUpdated => "org_updated",
            Self::OrgDeleted => "org_deleted",
            Self::InvitationCreated => "invitation_created",
            Self::InvitationAccepted => "invitation_accepted",
            Self::InvitationRevoked => "invitation_revoked",
            Self::MfaRequirementChanged => "mfa_requirement_changed",
            Self::ClusterMemberAdded => "cluster_member_added",
            Self::ClusterMemberPromoted => "cluster_member_promoted",
            Self::ClusterMemberRemoved => "cluster_member_removed",
            Self::ClusterMemberReplaced => "cluster_member_replaced",
            Self::GroupCreated => "group_created",
            Self::GroupUpdated => "group_updated",
            Self::GroupDeleted => "group_deleted",
            Self::GroupMemberAdded => "group_member_added",
            Self::GroupMemberRemoved => "group_member_removed",
            Self::GroupMemberRoleChanged => "group_member_role_changed",
            Self::ConsentGranted => "consent_granted",
            Self::ConsentDenied => "consent_denied",
            Self::ConsentRevoked => "consent_revoked",
            Self::FederationLoginStarted => "federation_login_started",
            Self::FederationLoginCompleted => "federation_login_completed",
            Self::FederationAccountLinked => "federation_account_linked",
            Self::FederationAccountUnlinked => "federation_account_unlinked",
            Self::FederationJitProvisioned => "federation_jit_provisioned",
            Self::SamlLoginInitiated => "saml_login_initiated",
            Self::SamlLoginCompleted => "saml_login_completed",
            Self::SamlLoginFailed => "saml_login_failed",
            Self::SamlIdpAuthnRequestReceived => "saml_idp_authn_request_received",
            Self::SamlIdpResponseIssued => "saml_idp_response_issued",
            Self::SamlIdpInitiatedSso => "saml_idp_initiated_sso",
            Self::SamlSloRequested => "saml_slo_requested",
            Self::SamlSloCompleted => "saml_slo_completed",
            Self::ScimUserCreated => "scim_user_created",
            Self::ScimUserUpdated => "scim_user_updated",
            Self::ScimUserDeleted => "scim_user_deleted",
            Self::ScimGroupCreated => "scim_group_created",
            Self::ScimGroupUpdated => "scim_group_updated",
            Self::ScimGroupDeleted => "scim_group_deleted",
            Self::RoleAssigned => "role_assigned",
            Self::RoleRevoked => "role_revoked",
            Self::OrphanedReferenceSkipped => "orphaned_reference_skipped",
            Self::UserPermissionGranted => "user_permission_granted",
            Self::UserPermissionRevoked => "user_permission_revoked",
            Self::ClientConsentGranted => "client_consent_granted",
            Self::ClientConsentRevoked => "client_consent_revoked",
            Self::ConsentRequiredOnRefresh => "consent_required_on_refresh",
            Self::Cleanup => "cleanup",
            Self::LoginFailed => "login_failed",
            Self::LoginLocked => "login_locked",
            Self::IpLoginLimitExceeded => "ip_login_limit_exceeded",
            Self::BackupCreated => "backup_created",
            Self::BackupRestored => "backup_restored",
            Self::RequiredActionAssigned => "required_action_assigned",
            Self::RequiredActionRemoved => "required_action_removed",
            Self::RequiredActionCompleted => "required_action_completed",
            Self::RequiredActionAutoCleared => "required_action_auto_cleared",
            Self::PasswordCompromisedRejected => "password_compromised_rejected",
            Self::BreachCheckUnavailable => "breach_check_unavailable",
            Self::SessionLimitEnforced => "session_limit_enforced",
            Self::SessionsRevoked => "sessions_revoked",
            Self::AbuseDetected => "abuse_detected",
            Self::EmailChangeInitiated => "email_change_initiated",
            Self::EmailChangeConfirmed => "email_change_confirmed",
            Self::OidcSilentAuthProbed => "oidc_silent_auth_probed",
            Self::RealmExportWatermarked => "realm_export_watermarked",
            Self::AgentCreated => "agent_created",
            Self::AgentUpdated => "agent_updated",
            Self::AgentSuspended => "agent_suspended",
            Self::AgentReactivated => "agent_reactivated",
            Self::AgentRevoked => "agent_revoked",
            Self::AgentDeleted => "agent_deleted",
            Self::AgentCredentialCreated => "agent_credential_created",
            Self::AgentCredentialRevoked => "agent_credential_revoked",
            Self::AgentDelegation => "agent_delegation",
            Self::AgentToolInvocation => "agent_tool_invocation",
            Self::ApprovalRequested => "approval_requested",
            Self::ApprovalGranted => "approval_granted",
            Self::ApprovalDenied => "approval_denied",
            Self::AgentTokenRevoked => "agent_token_revoked",
            Self::CrossRealmTrustCreated => "cross_realm_trust_created",
            Self::CrossRealmTrustRevoked => "cross_realm_trust_revoked",
            Self::ProtectedResourceRegistered => "protected_resource_registered",
            Self::ProtectedResourceUpdated => "protected_resource_updated",
            Self::ProtectedResourceDeleted => "protected_resource_deleted",
            Self::AatIssued => "aat_issued",
            Self::AatRevoked => "aat_revoked",
            Self::TransactionTokenIssued => "transaction_token_issued",
            Self::CrossRealmTokenIssued => "cross_realm_token_issued",
            Self::SpiffeIdMapped => "spiffe_id_mapped",
            Self::SpiffeAuthSuccess => "spiffe_auth_success",
            Self::AuditLogPruned => "audit_log_pruned",
            Self::MfaEnabled => "mfa_enabled",
            Self::MfaDisabled => "mfa_disabled",
        }
    }
}

impl std::str::FromStr for AuditAction {
    type Err = String;

    #[allow(clippy::too_many_lines)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "user_created" => Ok(Self::UserCreated),
            "user_updated" => Ok(Self::UserUpdated),
            "user_deleted" => Ok(Self::UserDeleted),
            "credential_set" => Ok(Self::CredentialSet),
            "credential_changed" => Ok(Self::CredentialChanged),
            "credential_verified" => Ok(Self::CredentialVerified),
            "session_created" => Ok(Self::SessionCreated),
            "session_revoked" => Ok(Self::SessionRevoked),
            "session_evicted" => Ok(Self::SessionEvicted),
            "token_issued" => Ok(Self::TokenIssued),
            "token_refreshed" => Ok(Self::TokenRefreshed),
            "realm_created" => Ok(Self::RealmCreated),
            "realm_updated" => Ok(Self::RealmUpdated),
            "realm_deleted" => Ok(Self::RealmDeleted),
            "client_registered" => Ok(Self::ClientRegistered),
            "authz_code_issued" => Ok(Self::AuthorizationCodeIssued),
            "authz_code_exchanged" => Ok(Self::AuthorizationCodeExchanged),
            "tuple_written" => Ok(Self::TupleWritten),
            "tuple_deleted" => Ok(Self::TupleDeleted),
            "client_updated" => Ok(Self::ClientUpdated),
            "client_deleted" => Ok(Self::ClientDeleted),
            "bulk_users_created" => Ok(Self::BulkUsersCreated),
            "bulk_users_disabled" => Ok(Self::BulkUsersDisabled),
            "org_created" => Ok(Self::OrgCreated),
            "org_updated" => Ok(Self::OrgUpdated),
            "org_deleted" => Ok(Self::OrgDeleted),
            "invitation_created" => Ok(Self::InvitationCreated),
            "invitation_accepted" => Ok(Self::InvitationAccepted),
            "invitation_revoked" => Ok(Self::InvitationRevoked),
            "mfa_requirement_changed" => Ok(Self::MfaRequirementChanged),
            "cluster_member_added" => Ok(Self::ClusterMemberAdded),
            "cluster_member_promoted" => Ok(Self::ClusterMemberPromoted),
            "cluster_member_removed" => Ok(Self::ClusterMemberRemoved),
            "cluster_member_replaced" => Ok(Self::ClusterMemberReplaced),
            "group_created" => Ok(Self::GroupCreated),
            "group_updated" => Ok(Self::GroupUpdated),
            "group_deleted" => Ok(Self::GroupDeleted),
            "group_member_added" => Ok(Self::GroupMemberAdded),
            "group_member_removed" => Ok(Self::GroupMemberRemoved),
            "group_member_role_changed" => Ok(Self::GroupMemberRoleChanged),
            "consent_granted" => Ok(Self::ConsentGranted),
            "consent_denied" => Ok(Self::ConsentDenied),
            "consent_revoked" => Ok(Self::ConsentRevoked),
            "federation_login_started" => Ok(Self::FederationLoginStarted),
            "federation_login_completed" => Ok(Self::FederationLoginCompleted),
            "federation_account_linked" => Ok(Self::FederationAccountLinked),
            "federation_account_unlinked" => Ok(Self::FederationAccountUnlinked),
            "federation_jit_provisioned" => Ok(Self::FederationJitProvisioned),
            "saml_login_initiated" => Ok(Self::SamlLoginInitiated),
            "saml_login_completed" => Ok(Self::SamlLoginCompleted),
            "saml_login_failed" => Ok(Self::SamlLoginFailed),
            "saml_idp_authn_request_received" => Ok(Self::SamlIdpAuthnRequestReceived),
            "saml_idp_response_issued" => Ok(Self::SamlIdpResponseIssued),
            "saml_idp_initiated_sso" => Ok(Self::SamlIdpInitiatedSso),
            "saml_slo_requested" => Ok(Self::SamlSloRequested),
            "saml_slo_completed" => Ok(Self::SamlSloCompleted),
            "scim_user_created" => Ok(Self::ScimUserCreated),
            "scim_user_updated" => Ok(Self::ScimUserUpdated),
            "scim_user_deleted" => Ok(Self::ScimUserDeleted),
            "scim_group_created" => Ok(Self::ScimGroupCreated),
            "scim_group_updated" => Ok(Self::ScimGroupUpdated),
            "scim_group_deleted" => Ok(Self::ScimGroupDeleted),
            "role_assigned" => Ok(Self::RoleAssigned),
            "role_revoked" => Ok(Self::RoleRevoked),
            "orphaned_reference_skipped" => Ok(Self::OrphanedReferenceSkipped),
            "user_permission_granted" => Ok(Self::UserPermissionGranted),
            "user_permission_revoked" => Ok(Self::UserPermissionRevoked),
            "client_consent_granted" => Ok(Self::ClientConsentGranted),
            "client_consent_revoked" => Ok(Self::ClientConsentRevoked),
            "consent_required_on_refresh" => Ok(Self::ConsentRequiredOnRefresh),
            "cleanup" => Ok(Self::Cleanup),
            "login_failed" => Ok(Self::LoginFailed),
            "login_locked" => Ok(Self::LoginLocked),
            "ip_login_limit_exceeded" => Ok(Self::IpLoginLimitExceeded),
            "backup_created" => Ok(Self::BackupCreated),
            "backup_restored" => Ok(Self::BackupRestored),
            "required_action_assigned" => Ok(Self::RequiredActionAssigned),
            "required_action_removed" => Ok(Self::RequiredActionRemoved),
            "required_action_completed" => Ok(Self::RequiredActionCompleted),
            "required_action_auto_cleared" => Ok(Self::RequiredActionAutoCleared),
            "password_compromised_rejected" => Ok(Self::PasswordCompromisedRejected),
            "breach_check_unavailable" => Ok(Self::BreachCheckUnavailable),
            "session_limit_enforced" => Ok(Self::SessionLimitEnforced),
            "sessions_revoked" => Ok(Self::SessionsRevoked),
            "abuse_detected" => Ok(Self::AbuseDetected),
            "email_change_initiated" => Ok(Self::EmailChangeInitiated),
            "email_change_confirmed" => Ok(Self::EmailChangeConfirmed),
            "oidc_silent_auth_probed" => Ok(Self::OidcSilentAuthProbed),
            "realm_export_watermarked" => Ok(Self::RealmExportWatermarked),
            "agent_created" => Ok(Self::AgentCreated),
            "agent_updated" => Ok(Self::AgentUpdated),
            "agent_suspended" => Ok(Self::AgentSuspended),
            "agent_reactivated" => Ok(Self::AgentReactivated),
            "agent_revoked" => Ok(Self::AgentRevoked),
            "agent_deleted" => Ok(Self::AgentDeleted),
            "agent_credential_created" => Ok(Self::AgentCredentialCreated),
            "agent_credential_revoked" => Ok(Self::AgentCredentialRevoked),
            "agent_delegation" => Ok(Self::AgentDelegation),
            "agent_tool_invocation" => Ok(Self::AgentToolInvocation),
            "approval_requested" => Ok(Self::ApprovalRequested),
            "approval_granted" => Ok(Self::ApprovalGranted),
            "approval_denied" => Ok(Self::ApprovalDenied),
            "agent_token_revoked" => Ok(Self::AgentTokenRevoked),
            "cross_realm_trust_created" => Ok(Self::CrossRealmTrustCreated),
            "cross_realm_trust_revoked" => Ok(Self::CrossRealmTrustRevoked),
            "protected_resource_registered" => Ok(Self::ProtectedResourceRegistered),
            "protected_resource_updated" => Ok(Self::ProtectedResourceUpdated),
            "protected_resource_deleted" => Ok(Self::ProtectedResourceDeleted),
            "aat_issued" => Ok(Self::AatIssued),
            "aat_revoked" => Ok(Self::AatRevoked),
            "transaction_token_issued" => Ok(Self::TransactionTokenIssued),
            "cross_realm_token_issued" => Ok(Self::CrossRealmTokenIssued),
            "spiffe_id_mapped" => Ok(Self::SpiffeIdMapped),
            "spiffe_auth_success" => Ok(Self::SpiffeAuthSuccess),
            "audit_log_pruned" => Ok(Self::AuditLogPruned),
            "mfa_enabled" => Ok(Self::MfaEnabled),
            "mfa_disabled" => Ok(Self::MfaDisabled),
            other => Err(format!("unknown audit action: {other}")),
        }
    }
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
            | Self::ClusterMemberPromoted => LogOnly,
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
            | Self::ClusterMemberReplaced => FailOperation,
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
