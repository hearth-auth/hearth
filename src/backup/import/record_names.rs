use crate::identity::federation::IdpConfig;
use crate::identity::{
    AgentExport, ConsentExport, FederationLinkExport, MfaFactorExport, Organization,
    OrganizationInvitation, OrganizationMembership, RetiringSigningKeyExport, RevocationExport,
    ScimMappingExport,
};
use crate::rbac::{
    Group, GroupMember, GroupMembershipEdge, OrganizationRoleGrant, PermissionRecord, Role,
    RoleAssignment, ScopeExport, Subject, UserPermissionGrant,
};
use crate::webhook::WebhookSubscription;

pub(super) trait RecordName {
    const KIND: &'static str;

    fn record_name(&self) -> String;
}

macro_rules! record_names {
    ($($record:ty, $kind:literal, |$this:ident| $name:expr;)+) => {$(
        impl RecordName for $record {
            const KIND: &'static str = $kind;

            fn record_name(&self) -> String {
                let $this = self;
                $name
            }
        }
    )+};
}

record_names! {
    MfaFactorExport, "mfa_factor", |r| format!("a second factor of user {}", r.user_id().as_uuid());
    PermissionRecord, "permission", |r| r.name.as_str().to_string();
    Role, "role", |r| r.name.clone();
    ScopeExport, "scope", |r| r.name.clone();
    Group, "group", |r| r.name.clone();
    RoleAssignment, "assignment", |r| match &r.subject {
        Subject::User(id) => format!("role {} of user {}", r.role_id.as_uuid(), id.as_uuid()),
        Subject::Group(id) => format!("role {} of group {}", r.role_id.as_uuid(), id.as_uuid()),
    };
    GroupMembershipEdge, "group_membership", |r| match &r.member {
        GroupMember::User(id) => format!("user {} in group {}", id.as_uuid(), r.group_id.as_uuid()),
        GroupMember::Group(id) => {
            format!("group {} in group {}", id.as_uuid(), r.group_id.as_uuid())
        }
    };
    UserPermissionGrant, "user_permission", |r| {
        format!("{} of user {}", r.permission.as_str(), r.user_id.as_uuid())
    };
    OrganizationRoleGrant, "organization_role", |r| format!(
        "{} of user {} in organization {}",
        r.role_name,
        r.user_id.as_uuid(),
        r.org_id.as_uuid()
    );
    Organization, "organization", |r| r.slug().to_string();
    OrganizationMembership, "organization_membership", |r| format!(
        "user {} in organization {}",
        r.user_id().as_uuid(),
        r.org_id().as_uuid()
    );
    ConsentExport, "consent", |r| format!(
        "client {} for user {}",
        r.record.client_id.as_uuid(),
        r.record.user_id.as_uuid()
    );
    AgentExport, "agent", |r| r.agent.id().as_uuid().to_string();
    OrganizationInvitation, "invitation", |r| r.id().as_uuid().to_string();
    IdpConfig, "identity_provider", |r| r.name.clone();
    FederationLinkExport, "federation_link", |r| format!(
        "user {} at identity provider {}",
        r.user_id.as_uuid(),
        r.idp_id.as_uuid()
    );
    ScimMappingExport, "scim_mapping", |r| r.external_id.clone();
    WebhookSubscription, "webhook", |r| r.id.to_string();
    RetiringSigningKeyExport, "retiring_signing_key", |r| r.key_id.clone();
    RevocationExport, "revocation", |r| match r {
        RevocationExport::Jti { jti, .. } | RevocationExport::AatJti { jti } => {
            format!("token {jti}")
        }
        RevocationExport::DpopJkt { jkt } => format!("DPoP key {jkt}"),
        RevocationExport::RaGeneration { user_id, .. } => {
            format!("refresh tokens of user {user_id}")
        }
        RevocationExport::RaConsumed { marker, .. } => format!("used refresh token {marker}"),
        RevocationExport::TrustPolicy { policy } => format!("trust policy {}", policy.policy_id),
    };
}
