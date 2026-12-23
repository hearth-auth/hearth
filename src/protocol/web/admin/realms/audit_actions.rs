#[allow(clippy::too_many_lines)]
pub(super) fn action_label(action: &crate::audit::AuditAction) -> &'static str {
    use crate::audit::AuditAction as A;
    match action {
        A::UserCreated => "User Created",
        A::UserUpdated => "User Updated",
        A::UserDeleted => "User Deleted",
        A::CredentialSet => "Credential Set",
        A::CredentialChanged => "Credential Changed",
        A::CredentialVerified => "Credential Verified",
        A::SessionCreated => "Session Created",
        A::SessionRevoked => "Session Revoked",
        A::SessionEvicted => "Session Evicted (Policy)",
        A::AbuseDetected => "Abuse Detected",
        A::OidcSilentAuthProbed => "OidcSilentAuth Probed",
        A::EmailChangeConfirmed => "EmailChange Confirmed",
        A::EmailChangeInitiated => "EmailChange Initiated",
        A::TokenIssued => "Token Issued",
        A::TokenRefreshed => "Token Refreshed",
        A::RealmCreated => "Realm Created",
        A::RealmUpdated => "Realm Updated",
        A::RealmDeleted => "Realm Deleted",
        A::ClientRegistered => "Client Registered",
        A::AuthorizationCodeIssued => "Authorization Code Issued",
        A::AuthorizationCodeExchanged => "Authorization Code Exchanged",
        A::TupleWritten => "Tuple Written",
        A::TupleDeleted => "Tuple Deleted",
        A::ClientUpdated => "Client Updated",
        A::ClientDeleted => "Client Deleted",
        A::BulkUsersCreated => "Bulk Users Created",
        A::BulkUsersDisabled => "Bulk Users Disabled",
        A::OrgCreated => "Organization Created",
        A::OrgUpdated => "Organization Updated",
        A::OrgDeleted => "Organization Deleted",
        A::InvitationCreated => "Invitation Created",
        A::InvitationAccepted => "Invitation Accepted",
        A::InvitationRevoked => "Invitation Revoked",
        A::MfaRequirementChanged => "MFA Requirement Changed",
        A::ClusterMemberAdded => "Cluster Member Added",
        A::ClusterMemberPromoted => "Cluster Member Promoted",
        A::ClusterMemberRemoved => "Cluster Member Removed",
        A::ClusterMemberReplaced => "Cluster Member Replaced",
        A::RoleCreated => "Role Created",
        A::RoleUpdated => "Role Updated",
        A::RoleDeleted => "Role Deleted",
        A::WebhookCreated => "Webhook Created",
        A::WebhookUpdated => "Webhook Updated",
        A::WebhookDeleted => "Webhook Deleted",
        A::ConfigUpdated => "Configuration Updated",
        A::PasswordEmailRequested => "Password Email Requested",
        A::SignInNoticeFailed => "Sign-in Notice Failed",
        A::GroupCreated => "Group Created",
        A::GroupUpdated => "Group Updated",
        A::GroupDeleted => "Group Deleted",
        A::GroupMemberAdded => "Group Member Added",
        A::GroupMemberRemoved => "Group Member Removed",
        A::GroupMemberRoleChanged => "Group Member Role Changed",
        A::ConsentGranted => "Consent Granted",
        A::ConsentDenied => "Consent Denied",
        A::ConsentRevoked => "Consent Revoked",
        A::FederationLoginStarted => "Federation Login Started",
        A::FederationLoginCompleted => "Federation Login Completed",
        A::FederationAccountLinked => "Federation Account Linked",
        A::FederationAccountUnlinked => "Federation Account Unlinked",
        A::FederationJitProvisioned => "Federation User JIT Provisioned",
        A::SamlLoginInitiated => "SAML Login Initiated",
        A::SamlLoginCompleted => "SAML Login Completed",
        A::SamlLoginFailed => "SAML Login Failed",
        A::SamlIdpAuthnRequestReceived => "SAML AuthnRequest Received",
        A::SamlIdpResponseIssued => "SAML Response Issued",
        A::SamlIdpInitiatedSso => "SAML IdP-Initiated SSO",
        A::SamlSloRequested => "SAML Single Logout Requested",
        A::SamlSloCompleted => "SAML Single Logout Completed",
        A::ScimUserCreated => "SCIM User Created",
        A::ScimUserUpdated => "SCIM User Updated",
        A::ScimUserDeleted => "SCIM User Deleted",
        A::ScimGroupCreated => "SCIM Group Created",
        A::ScimGroupUpdated => "SCIM Group Updated",
        A::ScimGroupDeleted => "SCIM Group Deleted",
        A::RoleAssigned => "Role Assigned",
        A::RoleRevoked => "Role Revoked",
        A::OrphanedReferenceSkipped => "Orphaned Reference Skipped",
        A::UserPermissionGranted => "User Permission Granted",
        A::UserPermissionRevoked => "User Permission Revoked",
        A::ClientConsentGranted => "Client Consent Granted",
        A::ClientConsentRevoked => "Client Consent Revoked",
        A::ConsentRequiredOnRefresh => "Consent Required on Refresh",
        A::Cleanup => "Cleanup",
        A::LoginFailed => "Login Failed",
        A::LoginLocked => "Login Locked",
        A::IpLoginLimitExceeded => "IP Login Limit Exceeded",
        A::BackupCreated => "Backup Created",
        A::BackupRestored => "Backup Restored",
        A::RequiredActionAssigned => "Required Action Assigned",
        A::RequiredActionRemoved => "Required Action Removed",
        A::RequiredActionCompleted => "Required Action Completed",
        A::RequiredActionAutoCleared => "Required Action Auto-Cleared",
        A::PasswordCompromisedRejected => "Password Compromised Rejected",
        A::BreachCheckUnavailable => "Breach Check Unavailable",
        A::MfaEnabled => "MFA Enabled",
        A::MfaDisabled => "MFA Disabled",
        A::SessionLimitEnforced => "Session Limit Enforced",
        A::SessionsRevoked => "All Sessions Revoked",
        A::RealmExportWatermarked => "Realm Export (Watermarked)",
        A::AgentCreated => "Agent Created",
        A::AgentUpdated => "Agent Updated",
        A::AgentSuspended => "Agent Suspended",
        A::AgentReactivated => "Agent Reactivated",
        A::AgentRevoked => "Agent Revoked",
        A::AgentDeleted => "Agent Deleted",
        A::AgentCredentialCreated => "Agent Credential Created",
        A::AgentCredentialRevoked => "Agent Credential Revoked",
        A::AgentDelegation => "Agent Delegation",
        A::AgentToolInvocation => "Agent Tool Invocation",
        A::ApprovalRequested => "Approval Requested",
        A::ApprovalGranted => "Approval Granted",
        A::ApprovalDenied => "Approval Denied",
        A::AgentTokenRevoked => "Agent Token Revoked",
        A::CrossRealmTrustCreated => "Cross-Realm Trust Created",
        A::CrossRealmTrustRevoked => "Cross-Realm Trust Revoked",
        A::ProtectedResourceRegistered => "Protected Resource Registered",
        A::ProtectedResourceUpdated => "Protected Resource Updated",
        A::ProtectedResourceDeleted => "Protected Resource Deleted",
        A::AatIssued => "AAT Issued",
        A::AatRevoked => "AAT Revoked",
        A::TransactionTokenIssued => "Transaction Token Issued",
        A::CrossRealmTokenIssued => "Cross-Realm Token Issued",
        A::SpiffeIdMapped => "SPIFFE ID Mapped",
        A::SpiffeAuthSuccess => "SPIFFE Auth Success",
        A::AuditLogPruned => "Audit Log Pruned",
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn action_category(action: &crate::audit::AuditAction) -> &'static str {
    use crate::audit::AuditAction as A;
    match action {
        A::UserCreated
        | A::UserUpdated
        | A::UserDeleted
        | A::CredentialSet
        | A::CredentialChanged
        | A::PasswordEmailRequested
        | A::CredentialVerified
        | A::BulkUsersCreated
        | A::BulkUsersDisabled
        | A::RequiredActionAssigned
        | A::RequiredActionRemoved
        | A::RequiredActionCompleted
        | A::RequiredActionAutoCleared => "Identity",
        A::SessionCreated
        | A::SessionRevoked
        | A::SessionsRevoked
        | A::SessionEvicted
        | A::AbuseDetected
        | A::EmailChangeInitiated
        | A::EmailChangeConfirmed
        | A::OidcSilentAuthProbed
        | A::TokenIssued
        | A::TokenRefreshed
        | A::LoginFailed
        | A::LoginLocked
        | A::IpLoginLimitExceeded => "Session",
        A::ClientRegistered
        | A::ClientUpdated
        | A::ClientDeleted
        | A::AuthorizationCodeIssued
        | A::AuthorizationCodeExchanged
        | A::ConsentGranted
        | A::ConsentDenied
        | A::ConsentRevoked
        | A::ClientConsentGranted
        | A::ClientConsentRevoked
        | A::ConsentRequiredOnRefresh => "OAuth",
        A::OrgCreated
        | A::OrgUpdated
        | A::OrgDeleted
        | A::InvitationCreated
        | A::InvitationAccepted
        | A::InvitationRevoked
        | A::GroupCreated
        | A::GroupUpdated
        | A::GroupDeleted
        | A::GroupMemberAdded
        | A::GroupMemberRemoved
        | A::GroupMemberRoleChanged => "Organization",
        A::RoleAssigned
        | A::RoleRevoked
        | A::RoleCreated
        | A::RoleUpdated
        | A::RoleDeleted
        | A::UserPermissionGranted
        | A::UserPermissionRevoked
        | A::TupleWritten
        | A::TupleDeleted
        | A::OrphanedReferenceSkipped
        | A::PasswordCompromisedRejected
        | A::BreachCheckUnavailable
        | A::SignInNoticeFailed
        | A::MfaEnabled
        | A::MfaDisabled
        | A::MfaRequirementChanged => "Security",
        A::RealmCreated
        | A::RealmUpdated
        | A::RealmDeleted
        | A::ClusterMemberAdded
        | A::ClusterMemberPromoted
        | A::ClusterMemberRemoved
        | A::ClusterMemberReplaced
        | A::WebhookCreated
        | A::WebhookUpdated
        | A::WebhookDeleted
        | A::ConfigUpdated
        | A::FederationLoginStarted
        | A::FederationLoginCompleted
        | A::FederationAccountLinked
        | A::FederationAccountUnlinked
        | A::FederationJitProvisioned
        | A::SamlLoginInitiated
        | A::SamlLoginCompleted
        | A::SamlLoginFailed
        | A::SamlIdpAuthnRequestReceived
        | A::SamlIdpResponseIssued
        | A::SamlIdpInitiatedSso
        | A::SamlSloRequested
        | A::SamlSloCompleted
        | A::ScimUserCreated
        | A::ScimUserUpdated
        | A::ScimUserDeleted
        | A::ScimGroupCreated
        | A::ScimGroupUpdated
        | A::ScimGroupDeleted
        | A::BackupCreated
        | A::BackupRestored
        | A::RealmExportWatermarked
        | A::Cleanup
        | A::SessionLimitEnforced
        | A::AgentCreated
        | A::AgentUpdated
        | A::AgentSuspended
        | A::AgentReactivated
        | A::AgentRevoked
        | A::AgentDeleted
        | A::AgentCredentialCreated
        | A::AgentCredentialRevoked
        | A::AgentDelegation
        | A::AgentToolInvocation
        | A::ApprovalRequested
        | A::ApprovalGranted
        | A::ApprovalDenied
        | A::AgentTokenRevoked
        | A::CrossRealmTrustCreated
        | A::CrossRealmTrustRevoked
        | A::ProtectedResourceRegistered
        | A::ProtectedResourceUpdated
        | A::ProtectedResourceDeleted
        | A::AatIssued
        | A::AatRevoked
        | A::TransactionTokenIssued
        | A::CrossRealmTokenIssued
        | A::SpiffeIdMapped
        | A::SpiffeAuthSuccess
        | A::AuditLogPruned => "System",
    }
}
