use super::*;

#[derive(Debug, Default, Deserialize)]
pub struct RealmListParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
}

impl RealmListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn as_page_request(&self) -> crate::core::PageRequest {
        crate::core::PageRequest::from_page_number(
            self.page.unwrap_or(1),
            self.per_page_validated(),
        )
    }

    fn sort_field(&self) -> Option<crate::identity::search::RealmSortField> {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::identity::search::RealmSortField::from_param)
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or_default()
    }
}

#[derive(Template)]
#[template(path = "ui/admin/realms/list.html")]
struct RealmListTemplate {
    realms: Vec<Realm>,
    pagination: PaginationView,
    search_query: String,
    sort_field: String,
    sort_dir: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_realms_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    DedupQuery(params): DedupQuery<RealmListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let sort_field = params.sort_field();
    let sort_dir = params.sort_dir();
    let has_search = search_query.len() >= 2;
    let has_sort = sort_field.is_some();

    let result = if has_search || has_sort {
        state
            .identity
            .search_realms(
                &search_query,
                &params.as_page_request(),
                sort_field,
                sort_dir,
            )
            .await
    } else {
        state.identity.list_realms(&params.as_page_request()).await
    };

    match result {
        Ok(page) => {
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let preserved = super::pagination::join_params(&[
                super::pagination::encode_param("q", &search_query),
                super::pagination::encode_param("sort", &sort_field_str),
                super::pagination::encode_param("dir", &sort_dir_str),
            ]);
            let pagination = PaginationView::new(&page, "/ui/admin/realms", preserved);
            render(&RealmListTemplate {
                realms: page.items,
                pagination,
                search_query,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                chrome: true,
                active: "realms",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "list_realms failed");
            super::handlers_common::server_error()
        }
    }
}

struct RealmAdminView {
    user_id: String,
    display_name: String,
    email: String,
    is_system_admin: bool,
}

#[derive(Template)]
#[template(path = "ui/admin/realms/detail.html")]
struct RealmDetailTemplate {
    realm: Realm,
    mfa_off: bool,
    access_token_ttl_display: Option<String>,
    refresh_token_ttl_display: Option<String>,
    lockout_duration_display: Option<String>,
    session_ttl_display: Option<String>,
    password_memory_cost_display: Option<String>,
    admins: Vec<RealmAdminView>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_realm_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_id = target.id().clone();

    match state.identity.get_realm(&realm_id).await {
        Ok(Some(realm)) => {
            let cfg = realm.config();
            let access_token_ttl_display = cfg.access_token_ttl_micros.map(format_micros_human);
            let refresh_token_ttl_display = cfg.refresh_token_ttl_micros.map(format_micros_human);
            let lockout_duration_display = cfg.lockout_duration_micros.map(format_micros_human);
            let session_ttl_display = cfg.session_ttl_micros.map(format_micros_human);
            let password_memory_cost_display = cfg.password_memory_cost.map(format_kib_human);
            let admins = resolve_realm_admins(&state, realm.id());
            let product_name = state.product_name_for(realm.id());
            let mfa_off = !crate::identity::realm_requires_mfa(realm.config());
            render(&RealmDetailTemplate {
                realm,
                mfa_off,
                access_token_ttl_display,
                refresh_token_ttl_display,
                lockout_duration_display,
                session_ttl_display,
                password_memory_cost_display,
                admins,
                chrome: true,
                active: "overview",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name,
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Ok(None) => super::handlers_common::not_found_authed(&state, &session, "Realm not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_realm failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DeleteForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_realm_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_id = target.id().clone();

    match state.identity.get_realm(&realm_id).await {
        Ok(Some(_)) => match state.identity.delete_realm(&realm_id).await {
            Ok(()) => {
                audit_realm_event(&state, &session, &realm_id, "delete");
                Redirect::to("/ui/admin/realms").into_response()
            }
            Err(IdentityError::RealmNotFound) => {
                super::handlers_common::not_found("Realm not found")
            }
            Err(e @ IdentityError::RealmNotArchived) => {
                super::handlers_common::bad_request(&e.to_string())
            }
            Err(e) => {
                tracing::warn!(error = %e, "delete_realm failed");
                super::handlers_common::server_error()
            }
        },
        Ok(None) => super::handlers_common::not_found("Realm not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_realm failed");
            super::handlers_common::server_error()
        }
    }
}

fn audit_realm_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    op: &'static str,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::RealmCreated,
        "update" => AuditAction::RealmUpdated,
        "delete" => AuditAction::RealmDeleted,
        _ => return,
    };
    let scope_realm = if op == "delete" {
        crate::identity::keys::system_realm_id()
    } else {
        realm_id.clone()
    };
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: scope_realm,
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "realm".to_string(),
        resource_id: realm_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "via": "ui" }),
        )),
    }) {
        tracing::warn!(error = %e, "realm admin audit append failed");
    }
}

pub struct AuditRow {
    pub event: crate::audit::AuditEvent,
    pub timestamp_display: String,
    pub timestamp_iso: String,
    pub timestamp_relative: String,
    pub action_label: &'static str,
    pub action_category: &'static str,
    pub action_high_severity: bool,
    pub actor_display: String,
    pub actor_url: Option<String>,
    pub resource_display: String,
    pub resource_url: Option<String>,
    pub metadata_json: String,
    pub metadata_pills: Vec<(String, String)>,
    pub metadata_extra: usize,
    pub previous_hash: String,
    pub hash: String,
    pub chain_valid: Option<bool>,
}

#[allow(clippy::too_many_lines)]
fn action_label(action: &crate::audit::AuditAction) -> &'static str {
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
fn action_category(action: &crate::audit::AuditAction) -> &'static str {
    use crate::audit::AuditAction as A;
    match action {
        A::UserCreated
        | A::UserUpdated
        | A::UserDeleted
        | A::CredentialSet
        | A::CredentialChanged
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
        | A::UserPermissionGranted
        | A::UserPermissionRevoked
        | A::TupleWritten
        | A::TupleDeleted
        | A::OrphanedReferenceSkipped
        | A::PasswordCompromisedRejected
        | A::BreachCheckUnavailable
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

fn build_metadata_pills(
    action: &crate::audit::AuditAction,
    metadata: Option<&serde_json::Value>,
) -> (Vec<(String, String)>, usize) {
    use crate::audit::AuditAction as A;
    const LIMIT: usize = 3;

    let obj = match metadata.and_then(|v| v.as_object()) {
        Some(o) => o,
        None => return (Vec::new(), 0),
    };

    let priority: &[&str] = match action {
        A::SessionCreated => &["ip", "user_agent"],
        A::ClientConsentGranted | A::ClientConsentRevoked => &["client_id", "scopes"],
        A::CredentialChanged => &["method"],
        A::FederationLoginCompleted => &["provider", "external_id"],
        _ => &[],
    };

    let mut pills: Vec<(String, String)> = Vec::with_capacity(LIMIT);
    let mut used: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for &key in priority {
        if pills.len() == LIMIT {
            break;
        }
        if let Some(v) = obj.get(key) {
            pills.push((humanize_pill_key(key), pill_display_value(key, v)));
            used.insert(key);
        }
    }
    for (k, v) in obj.iter() {
        if pills.len() == LIMIT {
            break;
        }
        if used.contains(k.as_str()) {
            continue;
        }
        pills.push((humanize_pill_key(k), pill_display_value(k, v)));
    }

    let extra = obj.len().saturating_sub(pills.len());
    (pills, extra)
}

fn humanize_pill_key(key: &str) -> String {
    match key {
        "ip" => "IP".to_string(),
        "user_agent" => "Agent".to_string(),
        "client_id" => "Client".to_string(),
        "scopes" => "Scopes".to_string(),
        "method" => "Method".to_string(),
        "provider" => "Provider".to_string(),
        "external_id" => "Ext ID".to_string(),
        "via" => "Via".to_string(),
        "email" => "Email".to_string(),
        "realm_id" => "Realm".to_string(),
        "org_id" => "Org".to_string(),
        "role" => "Role".to_string(),
        other => other
            .split('_')
            .map(|w| {
                let mut c = w.chars();
                match c.next() {
                    None => String::new(),
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn pill_display_value(key: &str, v: &serde_json::Value) -> String {
    if key == "via" {
        if let serde_json::Value::String(s) = v {
            return match s.as_str() {
                "admin_api" | "admin" => "Admin API",
                "ui" => "UI",
                "scim" => "SCIM",
                "self" => "Self-service",
                "dynamic_registration" => "Dynamic Reg.",
                other => return truncate_pill_value(&serde_json::Value::String(other.to_string())),
            }
            .to_string();
        }
    }
    truncate_pill_value(v)
}

fn truncate_pill_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => truncate_chars(s, 24),
        other => truncate_chars(&other.to_string(), 20),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars * 4 + 3));
    for (i, c) in s.chars().enumerate() {
        if i == max_chars {
            out.push('…');
            return out;
        }
        out.push(c);
    }
    out
}

fn resolve_audit_actor(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    realm_name: &str,
    actor: &str,
    cache: &mut std::collections::HashMap<String, (String, Option<String>)>,
) -> (String, Option<String>) {
    if actor == "system" {
        return ("system".to_string(), None);
    }
    if let Some(hit) = cache.get(actor) {
        return hit.clone();
    }
    let resolved: (String, Option<String>) = match uuid::Uuid::parse_str(actor) {
        Ok(uuid) => {
            let user_id = crate::core::UserId::new(uuid);
            let from_event_realm = state
                .identity
                .get_user(realm_id, &user_id)
                .ok()
                .flatten()
                .map(|u| {
                    let url = format!("/ui/admin/realms/{realm_name}/users/{}", u.id().as_uuid());
                    (u.email().to_string(), Some(url))
                });
            from_event_realm
                .or_else(|| {
                    let system = crate::identity::keys::system_realm_id();
                    if &system == realm_id {
                        return None;
                    }
                    state
                        .identity
                        .get_user(&system, &user_id)
                        .ok()
                        .flatten()
                        .map(|u| (u.email().to_string(), None))
                })
                .unwrap_or_else(|| (actor.to_string(), None))
        }
        Err(_) => (actor.to_string(), None),
    };
    cache.insert(actor.to_string(), resolved.clone());
    resolved
}

async fn resolve_audit_resource(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    realm_name: &str,
    resource_type: &str,
    resource_id: &str,
    cache: &mut std::collections::HashMap<(String, String), (String, Option<String>)>,
) -> (String, Option<String>) {
    let key = (resource_type.to_string(), resource_id.to_string());
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    let resolved: Option<(String, Option<String>)> = match resource_type {
        "user" => uuid::Uuid::parse_str(resource_id).ok().and_then(|u| {
            state
                .identity
                .get_user(realm_id, &crate::core::UserId::new(u))
                .ok()
                .flatten()
                .map(|user| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/users/{}",
                        user.id().as_uuid()
                    );
                    (user.email().to_string(), Some(url))
                })
        }),
        "realm" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_realm(&RealmId::new(u))
                .await
                .ok()
                .flatten()
                .map(|r| {
                    let name = r.name().to_string();
                    let url = format!("/ui/admin/realms/{name}");
                    (name, Some(url))
                }),
            None => None,
        },
        "org" | "organization" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_organization(realm_id, &crate::core::OrganizationId::new(u))
                .await
                .ok()
                .flatten()
                .map(|o| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/organizations/{}",
                        o.id().as_uuid()
                    );
                    (o.name().to_string(), Some(url))
                }),
            None => None,
        },
        "client" | "application" => match uuid::Uuid::parse_str(resource_id).ok() {
            Some(u) => state
                .identity
                .get_client(realm_id, &crate::core::ClientId::new(u))
                .await
                .ok()
                .flatten()
                .map(|c| {
                    let url = format!(
                        "/ui/admin/realms/{realm_name}/applications/{}",
                        c.client_id().as_uuid()
                    );
                    (c.client_name().to_string(), Some(url))
                }),
            None => None,
        },
        "group" => uuid::Uuid::parse_str(resource_id).ok().and_then(|u| {
            state
                .rbac
                .get_group(realm_id, &crate::rbac::GroupId::new(u))
                .ok()
                .flatten()
                .map(|g| {
                    let url = format!("/ui/admin/realms/{realm_name}/groups/{}", g.id.as_uuid());
                    (g.name, Some(url))
                })
        }),
        "session" => {
            let short = resource_id.get(..8).unwrap_or(resource_id);
            let url = format!("/ui/admin/realms/{realm_name}/sessions");
            Some((format!("{short}…"), Some(url)))
        }
        _ => None,
    };
    let entry = resolved.unwrap_or_else(|| {
        let short = resource_id.get(..8).unwrap_or(resource_id);
        let label = match resource_type {
            "user" => format!("Deleted user ({short}…)"),
            "org" | "organization" => format!("Deleted org ({short}…)"),
            "client" | "application" => format!("Deleted app ({short}…)"),
            "group" => format!("Deleted group ({short}…)"),
            "realm" => format!("Deleted realm ({short}…)"),
            _ => format!("{short}…"),
        };
        (label, None)
    });
    cache.insert(key, entry.clone());
    entry
}

#[derive(Debug, Deserialize)]
pub struct AuditFilterParams {
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::handlers_common::empty_string_as_none"
    )]
    pub limit: Option<usize>,
    #[serde(default)]
    pub format: Option<String>,
}

fn parse_date_to_timestamp(date_str: &str) -> Option<crate::core::Timestamp> {
    let parts: Vec<&str> = date_str.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let year: i64 = parts[0].parse().ok()?;
    let month: i64 = parts[1].parse().ok()?;
    let day: i64 = parts[2].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut m = month;
    let mut y = year;
    if m <= 2 {
        m += 12;
        y -= 1;
    }
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * (m - 3) + 2) / 5 + day - 719_469;
    Some(crate::core::Timestamp::from_micros(
        days * 86_400 * 1_000_000,
    ))
}

#[derive(Template)]
#[template(path = "ui/admin/audit/list.html")]
struct AuditListTemplate {
    events: Vec<AuditRow>,
    realm_name: String,
    form_actor: String,
    form_action: String,
    form_start_date: String,
    form_end_date: String,
    form_limit: String,
    available_actions: Vec<(&'static str, &'static str)>,
    flash_message: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/audit/_rows.html")]
struct AuditRowsTemplate {
    events: Vec<AuditRow>,
}

#[allow(clippy::too_many_lines)]
pub async fn admin_audit_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    htmx: super::templates::IsHtmx,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());

    let start_time = params
        .start_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(parse_date_to_timestamp);
    let end_time = params
        .end_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|d| parse_date_to_timestamp(d).map(|t| t.add_micros(86_400 * 1_000_000)));

    let limit = params.limit.unwrap_or(50).min(200);
    let query = crate::audit::AuditQuery {
        realm_id: target.id().clone(),
        start_time,
        end_time,
        actor: params.actor.clone().filter(|s| !s.is_empty()),
        action,
        limit: Some(limit),
        agent_id: None,
        tool: None,
    };

    match state.audit.recent(&query) {
        Ok(events) => {
            let mut actor_cache: std::collections::HashMap<String, (String, Option<String>)> =
                std::collections::HashMap::new();
            let mut resource_cache: std::collections::HashMap<
                (String, String),
                (String, Option<String>),
            > = std::collections::HashMap::new();
            let mut prev_hash = String::new();
            let realm_name = target.0.name().to_string();
            let now = state.clock.now();
            let mut rows: Vec<AuditRow> = Vec::with_capacity(events.len());
            for e in events.into_iter().rev() {
                rows.push({
                    let (actor_display, actor_url) = resolve_audit_actor(
                        &state,
                        target.id(),
                        &realm_name,
                        &e.actor,
                        &mut actor_cache,
                    );
                    let (resource_display, resource_url) = resolve_audit_resource(
                        &state,
                        target.id(),
                        &realm_name,
                        &e.resource_type,
                        &e.resource_id,
                        &mut resource_cache,
                    )
                    .await;
                    let metadata_json = e
                        .metadata
                        .as_ref()
                        .and_then(|m| serde_json::to_string_pretty(m).ok())
                        .unwrap_or_default();
                    let (metadata_pills, metadata_extra) =
                        build_metadata_pills(&e.action, e.metadata.as_ref());
                    let hash = e.integrity_hash.clone();
                    let previous_hash = std::mem::replace(&mut prev_hash, hash.clone());
                    let action_label = action_label(&e.action);
                    let action_category = action_category(&e.action);
                    let action_high_severity = e.action.failure_policy()
                        == crate::audit::AuditFailurePolicy::FailOperation;
                    AuditRow {
                        timestamp_display: format_ts(e.timestamp),
                        timestamp_iso: super::super::format_ts_iso(e.timestamp),
                        timestamp_relative: format_ts_relative(e.timestamp, now),
                        action_label,
                        action_category,
                        action_high_severity,
                        actor_display,
                        actor_url,
                        resource_display,
                        resource_url,
                        metadata_json,
                        metadata_pills,
                        metadata_extra,
                        previous_hash,
                        hash,
                        chain_valid: None,
                        event: e,
                    }
                });
            }
            rows.reverse();
            if htmx.0 {
                render(&AuditRowsTemplate { events: rows })
            } else {
                render(&AuditListTemplate {
                    events: rows,
                    realm_name: target.0.name().to_string(),
                    form_actor: params.actor.unwrap_or_default(),
                    form_action: params.action.unwrap_or_default(),
                    form_start_date: params.start_date.unwrap_or_default(),
                    form_end_date: params.end_date.unwrap_or_default(),
                    form_limit: limit.to_string(),
                    available_actions: crate::audit::AuditAction::all()
                        .into_iter()
                        .map(|a| (a.as_str(), action_label(&a)))
                        .collect(),
                    flash_message: None,
                    chrome: true,
                    active: "audit",
                    user_email: Some(session.user_email.clone()),
                    is_admin: true,
                    flash: None,
                    csrf: session.csrf.clone(),
                    narrow: false,
                    product_name: state.product_name.clone(),
                    logo_url: state.logo_url.clone(),
                    realm_theme_url: state.realm_theme_url(),
                    inline_theme_css: state.inline_theme_css(),
                })
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit query failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_audit_verify_integrity(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<super::users::CsrfOnlyForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    match state.audit.verify_integrity(target.id(), None, None) {
        Ok(true) => render(&AuditListTemplate {
            events: Vec::new(),
            realm_name: target.0.name().to_string(),
            form_actor: String::new(),
            form_action: String::new(),
            form_start_date: String::new(),
            form_end_date: String::new(),
            form_limit: "50".to_string(),
            available_actions: crate::audit::AuditAction::all()
                .into_iter()
                .map(|a| (a.as_str(), action_label(&a)))
                .collect(),
            flash_message: Some("Audit chain integrity verified successfully.".to_string()),
            chrome: true,
            active: "audit",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }),
        Ok(false) => render(&AuditListTemplate {
            events: Vec::new(),
            realm_name: target.0.name().to_string(),
            form_actor: String::new(),
            form_action: String::new(),
            form_start_date: String::new(),
            form_end_date: String::new(),
            form_limit: "50".to_string(),
            available_actions: crate::audit::AuditAction::all()
                .into_iter()
                .map(|a| (a.as_str(), action_label(&a)))
                .collect(),
            flash_message: Some(
                "Integrity violation detected! The audit chain may have been tampered with."
                    .to_string(),
            ),
            chrome: true,
            active: "audit",
            user_email: Some(session.user_email.clone()),
            is_admin: true,
            flash: None,
            csrf: session.csrf.clone(),
            narrow: false,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        }),
        Err(e) => {
            tracing::warn!(error = %e, "audit verify_integrity failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_api_audit_events(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());
    let start_time = params
        .start_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(parse_date_to_timestamp);
    let end_time = params
        .end_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|d| parse_date_to_timestamp(d).map(|t| t.add_micros(86_400 * 1_000_000)));

    let limit = params.limit.unwrap_or(200).min(1000);
    let query = crate::audit::AuditQuery {
        realm_id: target.id().clone(),
        start_time,
        end_time,
        actor: params.actor.filter(|s| !s.is_empty()),
        action,
        limit: Some(limit),
        agent_id: None,
        tool: None,
    };

    let result = if query.start_time.is_none() {
        state.audit.recent(&query)
    } else {
        state.audit.query(&query)
    };
    match result {
        Ok(events) => {
            let count = events.len();
            axum::response::Json(serde_json::json!({
                "realm_id": target.id().as_uuid().to_string(),
                "count": count,
                "events": events,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit api query failed");
            super::handlers_common::server_error()
        }
    }
}

#[allow(clippy::too_many_lines)]
pub async fn admin_audit_export(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<AuditFilterParams>,
) -> Response {
    let export_id = uuid::Uuid::new_v4().to_string();
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &crate::audit::CreateAuditEvent {
            realm_id: target.id().clone(),
            actor: session.user_id.as_uuid().to_string(),
            action: crate::audit::AuditAction::RealmExportWatermarked,
            resource_type: "export".to_string(),
            resource_id: export_id.clone(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "export_id": export_id,
                "export_type": "audit",
            }))),
        },
    );

    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());
    let start_time = params
        .start_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(parse_date_to_timestamp);
    let end_time = params
        .end_date
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|d| parse_date_to_timestamp(d).map(|t| t.add_micros(86_400 * 1_000_000)));

    let limit = params.limit.unwrap_or(10_000).min(10_000);
    let query = crate::audit::AuditQuery {
        realm_id: target.id().clone(),
        start_time,
        end_time,
        actor: params.actor.filter(|s| !s.is_empty()),
        action,
        limit: Some(limit),
        agent_id: None,
        tool: None,
    };

    let use_csv = params.format.as_deref() == Some("csv");
    match state.audit.query(&query) {
        Ok(events) => {
            let realm_slug = target.0.name().to_string();
            let today = format_today_date(state.clock.now());
            if use_csv {
                let mut csv = String::with_capacity(events.len() * 128);
                csv.push_str("id,timestamp,action,actor,resource_type,resource_id,metadata\n");
                for e in &events {
                    csv_append_field(&mut csv, e.id.as_uuid().to_string().as_str());
                    csv.push(',');
                    csv_append_field(&mut csv, &format!("{}", e.timestamp.as_micros()));
                    csv.push(',');
                    csv_append_field(&mut csv, e.action.as_str());
                    csv.push(',');
                    csv_append_field(&mut csv, &e.actor);
                    csv.push(',');
                    csv_append_field(&mut csv, &e.resource_type);
                    csv.push(',');
                    csv_append_field(&mut csv, &e.resource_id);
                    csv.push(',');
                    let meta = e
                        .metadata
                        .as_ref()
                        .map_or_else(String::new, |m| m.to_string());
                    csv_append_field(&mut csv, &meta);
                    csv.push('\n');
                }
                let filename = format!("audit-{realm_slug}-{today}.csv");
                let disposition = format!("attachment; filename=\"{filename}\"");
                axum::response::Response::builder()
                    .status(200)
                    .header("Content-Type", "text/csv; charset=utf-8")
                    .header("Content-Disposition", disposition)
                    .body(axum::body::Body::from(csv))
                    .unwrap_or_else(|_| super::handlers_common::server_error())
            } else {
                let mut ndjson = String::with_capacity(events.len() * 256);
                for e in &events {
                    match serde_json::to_string(e) {
                        Ok(line) => {
                            ndjson.push_str(&line);
                            ndjson.push('\n');
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "audit export serialize failed");
                            return super::handlers_common::server_error();
                        }
                    }
                }
                let filename = format!("audit-{realm_slug}-{today}.ndjson");
                let disposition = format!("attachment; filename=\"{filename}\"");
                axum::response::Response::builder()
                    .status(200)
                    .header("Content-Type", "application/x-ndjson")
                    .header("Content-Disposition", disposition)
                    .body(axum::body::Body::from(ndjson))
                    .unwrap_or_else(|_| super::handlers_common::server_error())
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit export query failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_api_audit_config_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    match state.audit.get_retention_config(target.id()) {
        Ok(config) => axum::response::Json(config).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit config get failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAuditRetentionBody {
    pub retention_days: u32,
    #[serde(default)]
    pub max_rows: Option<u64>,
}

pub async fn admin_api_audit_config_put(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    axum::Json(body): axum::Json<UpdateAuditRetentionBody>,
) -> Response {
    let config = crate::audit::AuditRetentionConfig {
        retention_days: body.retention_days,
        max_rows: body.max_rows,
    };
    match state.audit.set_retention_config(target.id(), &config) {
        Ok(()) => axum::response::Json(config).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit config update failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_api_audit_prune(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let config = match state.audit.get_retention_config(target.id()) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "audit prune: config fetch failed");
            return super::handlers_common::server_error();
        }
    };
    if config.retention_days == 0 {
        return axum::response::Json(serde_json::json!({"deleted": 0})).into_response();
    }
    let cutoff = prune_cutoff_timestamp(config.retention_days, state.clock.now());

    let prune_event = crate::audit::CreateAuditEvent {
        realm_id: target.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action: crate::audit::AuditAction::AuditLogPruned,
        resource_type: "audit_log".to_string(),
        resource_id: target.id().as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "cutoff_micros": cutoff.as_micros(),
            "retention_days": config.retention_days,
        }))),
    };
    if let Err(e) = state.audit.append(&prune_event) {
        tracing::warn!(error = %e, "audit prune: failed to record prune event");
    }

    match state.audit.prune_before(target.id(), cutoff) {
        Ok(deleted) => {
            tracing::info!(
                realm = %target.0.name(),
                deleted,
                "audit: manual prune completed"
            );
            axum::response::Json(serde_json::json!({"deleted": deleted})).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "audit prune failed");
            super::handlers_common::server_error()
        }
    }
}

pub fn prune_cutoff_timestamp(
    retention_days: u32,
    now: crate::core::Timestamp,
) -> crate::core::Timestamp {
    let now_micros = now.as_micros();
    let window_micros = (retention_days as i64) * 86_400 * 1_000_000;
    let cutoff_micros = now_micros.saturating_sub(window_micros);
    crate::core::Timestamp::from_micros(cutoff_micros)
}

fn csv_append_field(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn format_today_date(now: crate::core::Timestamp) -> String {
    let secs = now.as_secs();
    let days = secs / 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let yoe = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let y = yoe + era * 400;
    let day_of_year = day_of_era - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let d = day_of_year - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[derive(Debug, Deserialize)]
pub struct TestEmailForm {
    pub csrf: String,
    pub email: String,
}

pub async fn admin_test_email(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    FriendlyForm(form): FriendlyForm<TestEmailForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let email = form.email.trim();
    if email.is_empty() {
        return Redirect::to("/ui/admin/settings?flash=test_email_empty").into_response();
    }

    match &state.email {
        Some(email_service) => {
            let realm_branding = state
                .identity
                .get_realm(target.id())
                .await
                .ok()
                .flatten()
                .and_then(|t| t.config().email_branding.clone());
            match email_service.send_test_email(email, realm_branding.as_ref()) {
                Ok(()) => {
                    tracing::info!(to = %crate::identity::email::mask_email_address(email), "admin test email sent");
                    Redirect::to("/ui/admin/settings?flash=test_email_sent").into_response()
                }
                Err(e) => {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        to = %crate::identity::email::mask_email_address(email),
                        "admin test email failed"
                    );
                    Redirect::to("/ui/admin/settings?flash=test_email_failed").into_response()
                }
            }
        }
        None => Redirect::to("/ui/admin/settings?flash=test_email_no_transport").into_response(),
    }
}

#[derive(Template)]
#[template(path = "ui/admin/settings/system.html")]
struct SystemInfoTemplate {
    config: Option<Arc<Config>>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_system_info(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    render(&SystemInfoTemplate {
        config: state.config.clone(),
        chrome: true,
        active: "settings",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

#[derive(Template)]
#[template(path = "ui/admin/settings/editor.html")]
#[allow(dead_code, clippy::struct_excessive_bools)]
struct ConfigEditorTemplate {
    yaml_content: String,
    config_json: String,
    read_only: bool,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/settings/_diff_preview.html")]
#[allow(dead_code)]
struct DiffPreviewTemplate {
    diff: String,
    diff_lines: Vec<String>,
    error: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConfigEditorForm {
    #[serde(default)]
    pub yaml: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct ConfigEditorParams {
    #[serde(default)]
    pub flash: Option<String>,
    #[serde(default)]
    pub flash_kind: Option<String>,
}

pub async fn admin_config_editor(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    Query(params): Query<ConfigEditorParams>,
) -> Response {
    let (yaml_content, read_only) = read_config_yaml(&state).await;
    let config_json = escape_json_for_script(
        &yaml_to_editor_json(&yaml_content).unwrap_or_else(|_| "{}".to_string()),
    );

    let flash = params.flash.map(|msg| {
        let kind = params.flash_kind.as_deref().unwrap_or("success");
        if kind == "error" {
            Flash::error(msg)
        } else {
            Flash::success(msg)
        }
    });

    render(&ConfigEditorTemplate {
        yaml_content,
        config_json,
        read_only,
        chrome: true,
        active: "settings",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub async fn admin_config_editor_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<ConfigEditorForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let new_yaml = form.yaml;

    let validation_error = Config::from_yaml_str(&new_yaml)
        .err()
        .map(|e| e.to_string());

    let diff = if validation_error.is_some() {
        String::new()
    } else {
        let (old_yaml, _) = read_config_yaml(&state).await;
        compute_unified_diff(&old_yaml, &new_yaml)
    };

    let diff_lines: Vec<String> = diff.lines().map(String::from).collect();

    render(&DiffPreviewTemplate {
        diff,
        diff_lines,
        error: validation_error,
        product_name: String::new(),
        logo_url: String::new(),
        realm_theme_url: None,
        inline_theme_css: None,
    })
}

pub async fn admin_config_editor_apply(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<ConfigEditorForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let new_yaml = form.yaml;

    if let Err(e) = Config::from_yaml_str(&new_yaml) {
        return render_config_editor_with_flash(
            &state,
            &session,
            &new_yaml,
            Flash::error(format!("Validation failed: {e}")),
        );
    }

    let Some(config_path) = &state.config_path else {
        return render_config_editor_with_flash(
            &state,
            &session,
            &new_yaml,
            Flash::error("No config file path configured — cannot write".to_string()),
        );
    };

    if let Err(e) = tokio::fs::write(config_path, &new_yaml).await {
        tracing::error!(error = %e, "failed to write config file");
        return render_config_editor_with_flash(
            &state,
            &session,
            &new_yaml,
            Flash::error(format!("Failed to write file: {e}")),
        );
    }

    if let Some(notify) = &state.reload_notify {
        notify.notify_one();
    }

    tracing::info!("config file updated via editor, reload triggered");

    Redirect::to(
        "/ui/admin/settings/editor?flash=Configuration+applied+successfully&flash_kind=success",
    )
    .into_response()
}

pub async fn admin_config_editor_export(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    let (yaml_content, _) = read_config_yaml(&state).await;

    (
        [
            (axum::http::header::CONTENT_TYPE, "application/x-yaml"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"hearth.yaml\"",
            ),
        ],
        yaml_content,
    )
        .into_response()
}

pub async fn admin_config_editor_visual_export(
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    match editor_json_to_yaml(&json) {
        Ok(yaml) => (StatusCode::OK, yaml).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn read_config_yaml(state: &Arc<WebState>) -> (String, bool) {
    match &state.config_path {
        Some(path) => match tokio::fs::read_to_string(path).await {
            Ok(content) => (content, false),
            Err(e) => {
                tracing::warn!(error = %e, "failed to read config file for editor");
                (format!("# Error reading config file: {e}"), true)
            }
        },
        None => (
            "# No config file path available.\n# Running in embedded/dev mode.\n".to_string(),
            true,
        ),
    }
}

fn render_config_editor_with_flash(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    yaml_content: &str,
    flash: Flash,
) -> Response {
    let read_only = state.config_path.is_none();
    let config_json = escape_json_for_script(
        &yaml_to_editor_json(yaml_content).unwrap_or_else(|_| "{}".to_string()),
    );
    render(&ConfigEditorTemplate {
        yaml_content: yaml_content.to_string(),
        config_json,
        read_only,
        chrome: true,
        active: "settings",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: Some(flash),
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

fn yaml_to_editor_json(yaml_str: &str) -> Result<String, String> {
    let value: serde_norway::Value =
        serde_norway::from_str(yaml_str).map_err(|e| format!("YAML parse error: {e}"))?;
    serde_json::to_string(&value).map_err(|e| format!("JSON serialization error: {e}"))
}

fn escape_json_for_script(json: &str) -> String {
    json.replace("</", r"<\/")
}

fn field_from_parse_error(msg: &str) -> &str {
    if let Some(pos) = msg.find(": ") {
        let candidate = &msg[..pos];
        if !candidate.is_empty()
            && candidate.contains('.')
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        {
            return candidate;
        }
    }
    "_yaml"
}

fn editor_json_to_yaml(json: &serde_json::Value) -> Result<String, String> {
    let value: serde_norway::Value =
        serde_json::from_value(json.clone()).map_err(|e| format!("JSON→YAML conversion: {e}"))?;
    serde_norway::to_string(&value).map_err(|e| format!("YAML serialization error: {e}"))
}

pub async fn admin_config_editor_visual_preview(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let new_yaml = match editor_json_to_yaml(&json) {
        Ok(y) => y,
        Err(e) => {
            return render(&DiffPreviewTemplate {
                diff: String::new(),
                diff_lines: Vec::new(),
                error: Some(e),
                product_name: String::new(),
                logo_url: String::new(),
                realm_theme_url: None,
                inline_theme_css: None,
            });
        }
    };

    let validation_error = Config::from_yaml_str(&new_yaml)
        .err()
        .map(|e| e.to_string());

    let diff = if validation_error.is_some() {
        String::new()
    } else {
        let (old_yaml, _) = read_config_yaml(&state).await;
        compute_unified_diff(&old_yaml, &new_yaml)
    };

    let diff_lines: Vec<String> = diff.lines().map(String::from).collect();

    render(&DiffPreviewTemplate {
        diff,
        diff_lines,
        error: validation_error,
        product_name: String::new(),
        logo_url: String::new(),
        realm_theme_url: None,
        inline_theme_css: None,
    })
}

pub async fn admin_config_editor_visual_validate(
    State(_state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let new_yaml = match editor_json_to_yaml(&json) {
        Ok(y) => y,
        Err(e) => {
            return axum::response::Json(serde_json::json!({
                "valid": false,
                "errors": [{ "field": "_yaml", "reason": e }],
            }))
            .into_response();
        }
    };

    if crate::config::validate::yaml_declares_dev_mode(&new_yaml) {
        return axum::response::Json(serde_json::json!({
            "valid": false,
            "errors": [{
                "field": "dev_mode",
                "reason": "cannot be set from the config editor; use `hearth serve --dev` instead",
            }],
        }))
        .into_response();
    }

    let config = match Config::from_yaml_str_unchecked(&new_yaml) {
        Ok(c) => c,
        Err(e) => {
            let msg = e.to_string();
            let field = field_from_parse_error(&msg);
            return axum::response::Json(serde_json::json!({
                "valid": false,
                "errors": [{ "field": field, "reason": msg }],
            }))
            .into_response();
        }
    };

    let issues = config.validate_all();
    let valid = issues.is_empty();

    axum::response::Json(serde_json::json!({
        "valid": valid,
        "errors": issues,
    }))
    .into_response()
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct VisualApplyQuery {
    #[serde(default)]
    pub confirm_archive: bool,
}

#[allow(clippy::result_large_err)]
fn editor_document_to_config(json: &serde_json::Value) -> Result<(String, Config), Response> {
    let new_yaml = editor_json_to_yaml(json).map_err(|e| {
        axum::response::Json(serde_json::json!({
            "ok": false,
            "error": e,
        }))
        .into_response()
    })?;

    if crate::config::validate::yaml_declares_dev_mode(&new_yaml) {
        return Err(axum::response::Json(serde_json::json!({
            "ok": false,
            "error": "dev_mode cannot be set from the config editor",
            "errors": [{
                "field": "dev_mode",
                "reason": "cannot be set from the config editor; use `hearth serve --dev` instead",
            }],
        }))
        .into_response());
    }

    let config = Config::from_yaml_str_unchecked(&new_yaml).map_err(|e| {
        let msg = e.to_string();
        let field = field_from_parse_error(&msg);
        axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("Parse error: {msg}"),
            "errors": [{ "field": field, "reason": msg }],
        }))
        .into_response()
    })?;

    let issues: Vec<ValidationIssue> = config.validate_all();
    if !issues.is_empty() {
        let count = issues.len();
        return Err(axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("{count} validation error(s)"),
            "errors": issues,
        }))
        .into_response());
    }

    Ok((new_yaml, config))
}

async fn realms_archived_by(state: &Arc<WebState>, config: &Config) -> Vec<String> {
    let Some(declared) = config.realms.as_ref() else {
        return Vec::new();
    };
    let mut doomed = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let Ok(page) = state
            .identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
        else {
            return doomed;
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.status() != crate::identity::RealmStatus::Archived
                && !declared.contains_key(realm.name())
            {
                doomed.push(realm.name().to_string());
            }
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    doomed.sort();
    doomed
}

pub async fn admin_config_editor_visual_apply(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    Query(q): Query<VisualApplyQuery>,
    axum::Json(json): axum::Json<serde_json::Value>,
) -> Response {
    let (new_yaml, config) = match editor_document_to_config(&json) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let would_archive = realms_archived_by(&state, &config).await;
    if !would_archive.is_empty() && !q.confirm_archive {
        let count = would_archive.len();
        tracing::warn!(
            realms = ?would_archive,
            "config editor apply refused: would archive live realms"
        );
        return (
            StatusCode::CONFLICT,
            axum::response::Json(serde_json::json!({
                "ok": false,
                "requires_confirmation": true,
                "error": format!(
                    "This configuration does not list {count} realm(s) that exist now. \
                     Applying it archives them. Re-submit with ?confirm_archive=true to proceed."
                ),
                "would_archive": would_archive,
            })),
        )
            .into_response();
    }

    let Some(config_path) = &state.config_path else {
        return axum::response::Json(serde_json::json!({
            "ok": false,
            "error": "No config file path configured — cannot write",
        }))
        .into_response();
    };

    if let Err(e) = tokio::fs::write(config_path, &new_yaml).await {
        tracing::error!(error = %e, "failed to write config file (visual editor)");
        return axum::response::Json(serde_json::json!({
            "ok": false,
            "error": format!("Failed to write file: {e}"),
        }))
        .into_response();
    }

    if let Some(notify) = &state.reload_notify {
        notify.notify_one();
    }

    tracing::info!("config file updated via visual editor, reload triggered");

    let message = if would_archive.is_empty() {
        "Configuration applied successfully".to_string()
    } else {
        format!(
            "Configuration applied. {} realm(s) will be archived by the reload.",
            would_archive.len()
        )
    };
    axum::response::Json(serde_json::json!({
        "ok": true,
        "message": message,
        "archived_realms": would_archive,
    }))
    .into_response()
}

#[allow(clippy::too_many_lines)]
fn compute_unified_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    if old_lines == new_lines {
        return String::new();
    }

    let mut output = String::new();
    output.push_str("--- hearth.yaml (current)\n");
    output.push_str("+++ hearth.yaml (proposed)\n");

    let mut old_idx = 0;
    let mut new_idx = 0;
    let mut hunk_lines: Vec<String> = Vec::new();
    let mut hunk_old_start = 0usize;
    let mut hunk_new_start = 0usize;
    let mut hunk_old_count = 0u32;
    let mut hunk_new_count = 0u32;
    let mut trailing_context = 0u32;

    while old_idx < old_lines.len() || new_idx < new_lines.len() {
        if old_idx < old_lines.len()
            && new_idx < new_lines.len()
            && old_lines[old_idx] == new_lines[new_idx]
        {
            if !hunk_lines.is_empty() {
                trailing_context += 1;
                hunk_lines.push(format!(" {}", old_lines[old_idx]));
                hunk_old_count += 1;
                hunk_new_count += 1;
                if trailing_context >= 3 {
                    let _ = writeln!(
                        output,
                        "@@ -{},{} +{},{} @@",
                        hunk_old_start + 1,
                        hunk_old_count,
                        hunk_new_start + 1,
                        hunk_new_count,
                    );
                    for l in &hunk_lines {
                        output.push_str(l);
                        output.push('\n');
                    }
                    hunk_lines.clear();
                    hunk_old_count = 0;
                    hunk_new_count = 0;
                    trailing_context = 0;
                }
            }
            old_idx += 1;
            new_idx += 1;
        } else if new_idx < new_lines.len()
            && (old_idx >= old_lines.len()
                || !old_lines[old_idx..]
                    .iter()
                    .take(10)
                    .any(|l| *l == new_lines[new_idx]))
        {
            trailing_context = 0;
            if hunk_lines.is_empty() {
                hunk_old_start = old_idx.saturating_sub(3);
                hunk_new_start = new_idx.saturating_sub(3);
                let ctx_start = old_idx.saturating_sub(3);
                for line in &old_lines[ctx_start..old_idx] {
                    hunk_lines.push(format!(" {line}"));
                    hunk_old_count += 1;
                    hunk_new_count += 1;
                }
            }
            hunk_lines.push(format!("+{}", new_lines[new_idx]));
            hunk_new_count += 1;
            new_idx += 1;
        } else if old_idx < old_lines.len() {
            trailing_context = 0;
            if hunk_lines.is_empty() {
                hunk_old_start = old_idx.saturating_sub(3);
                hunk_new_start = new_idx.saturating_sub(3);
                let ctx_start = old_idx.saturating_sub(3);
                for line in &old_lines[ctx_start..old_idx] {
                    hunk_lines.push(format!(" {line}"));
                    hunk_old_count += 1;
                    hunk_new_count += 1;
                }
            }
            hunk_lines.push(format!("-{}", old_lines[old_idx]));
            hunk_old_count += 1;
            old_idx += 1;
        } else {
            new_idx += 1;
        }
    }

    if !hunk_lines.is_empty() {
        let _ = writeln!(
            output,
            "@@ -{},{} +{},{} @@",
            hunk_old_start + 1,
            hunk_old_count,
            hunk_new_start + 1,
            hunk_new_count,
        );
        for l in &hunk_lines {
            output.push_str(l);
            output.push('\n');
        }
    }

    output
}

fn resolve_realm_admins(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<RealmAdminView> {
    let mut out = Vec::new();

    if let Ok(Some(role)) = state.rbac.get_role_by_name(realm_id, "realm.admin") {
        collect_role_members(state, realm_id, &role.id, false, &mut out);
    }

    let system_id = crate::identity::keys::system_realm_id();
    if realm_id.as_uuid() != system_id.as_uuid() {
        if let Ok(Some(role)) = state.rbac.get_role_by_name(&system_id, "realm.admin") {
            collect_role_members(state, &system_id, &role.id, true, &mut out);
        }
    }

    out.sort_by(|a, b| {
        a.email
            .cmp(&b.email)
            .then(a.is_system_admin.cmp(&b.is_system_admin))
    });
    out.dedup_by(|a, b| a.email == b.email);
    out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    out
}

fn collect_role_members(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    role_id: &crate::rbac::RoleId,
    is_system_admin: bool,
    out: &mut Vec<RealmAdminView>,
) {
    let mut cursor: Option<String> = None;
    loop {
        let page = match state
            .rbac
            .list_role_members(realm_id, role_id, cursor.as_deref(), 100)
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list realm admins: list_role_members failed");
                return;
            }
        };
        for member in page.items {
            let crate::rbac::RoleSubject::User(uid) = member else {
                continue;
            };
            let Ok(Some(user)) = state.identity.get_user(realm_id, &uid) else {
                continue;
            };
            let display_name = if user.display_name().is_empty() {
                user.email().to_string()
            } else {
                user.display_name().to_string()
            };
            out.push(RealmAdminView {
                user_id: uid.as_uuid().to_string(),
                display_name,
                email: user.email().to_string(),
                is_system_admin,
            });
        }
        match page.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RealmAdminGrantForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    pub user_id: String,
}

pub async fn admin_realm_admin_grant(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<RealmAdminGrantForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_id = target.id().clone();
    let Ok(user_uuid) = form.user_id.trim().parse::<uuid::Uuid>() else {
        return super::handlers_common::bad_request("Invalid user ID");
    };
    let target_user = crate::core::UserId::new(user_uuid);

    match state.identity.get_user(&realm_id, &target_user) {
        Ok(Some(_)) => {}
        Ok(None) => return super::handlers_common::not_found("User not found in this realm"),
        Err(e) => {
            tracing::warn!(error = %e, "grant realm admin: get_user failed");
            return super::handlers_common::server_error();
        }
    }

    if check_user_admin(&state, &realm_id, &target_user) {
        return Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response();
    }

    if let Err(e) = set_user_admin(&state, &realm_id, &target_user, true) {
        tracing::warn!(error = %e, "grant realm admin failed");
        return super::handlers_common::server_error();
    }
    audit_role_event(
        &state,
        &session,
        &realm_id,
        &target_user,
        true,
        "hearth",
        "admin",
        "admin",
    );
    Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response()
}

pub async fn admin_realm_admin_revoke(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, uid)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }
    let realm_id = target.id().clone();
    let Ok(user_uuid) = uid.parse::<uuid::Uuid>() else {
        return super::handlers_common::not_found("User not found");
    };
    let target_user = crate::core::UserId::new(user_uuid);

    if session.user_id == target_user {
        return super::handlers_common::bad_request(
            "Refusing to revoke your own admin role — have another admin do it.",
        );
    }

    if !check_user_admin(&state, &realm_id, &target_user) {
        return Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response();
    }

    if let Err(e) = set_user_admin(&state, &realm_id, &target_user, false) {
        tracing::warn!(error = %e, "revoke realm admin failed");
        return super::handlers_common::server_error();
    }
    audit_role_event(
        &state,
        &session,
        &realm_id,
        &target_user,
        false,
        "hearth",
        "admin",
        "admin",
    );
    Redirect::to(&format!("/ui/admin/realms/{}", target.0.name())).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchRealmConfigBody {
    #[serde(default)]
    pub default_required_actions: Option<Vec<String>>,
    pub mfa_methods: Option<Vec<String>>,
    pub email_otp_expiry_seconds: Option<u64>,
    pub email_otp_max_attempts: Option<u32>,
}

pub async fn admin_api_realm_config_patch(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    axum::Json(raw): axum::Json<serde_json::Value>,
) -> Response {
    use crate::identity::{RequiredAction, UpdateRealmRequest};

    let body: PatchRealmConfigBody = match serde_json::from_value(raw) {
        Ok(b) => b,
        Err(e) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let actions: Option<Vec<RequiredAction>> = match &body.default_required_actions {
        None => None,
        Some(strs) => {
            let mut parsed = Vec::with_capacity(strs.len());
            for s in strs {
                match serde_json::from_value::<RequiredAction>(serde_json::Value::String(s.clone()))
                {
                    Ok(a) => parsed.push(a),
                    Err(_) => {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(
                                serde_json::json!({ "error": format!("unknown action type: {s}") }),
                            ),
                        )
                            .into_response();
                    }
                }
            }
            Some(parsed)
        }
    };

    let mut config = target.0.config().clone();
    if let Some(actions) = actions {
        config.default_required_actions = actions;
    }
    if let Some(methods) = body.mfa_methods {
        if let Err(reason) = crate::config::check_mfa_methods(&methods) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": reason })),
            )
                .into_response();
        }
        config.mfa_methods = if methods.is_empty() {
            None
        } else {
            Some(methods)
        };
    }
    if let Some(v) = body.email_otp_expiry_seconds {
        config.email_otp_expiry_seconds = Some(v);
    }
    if let Some(v) = body.email_otp_max_attempts {
        config.email_otp_max_attempts = Some(v);
    }

    match state
        .identity
        .update_realm(
            target.id(),
            &UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .await
    {
        Ok(realm) => axum::Json(realm).into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "update_realm failed in realm_config_patch");
            super::handlers_common::server_error()
        }
    }
}

#[cfg(test)]
mod metadata_pill_tests {
    use super::{build_metadata_pills, truncate_pill_value};
    use crate::audit::AuditAction;
    use serde_json::json;

    #[test]
    fn pill_truncation_survives_a_multibyte_char_on_the_offset() {
        let value = format!("{}é{}", "a".repeat(23), "b".repeat(40));
        let out = truncate_pill_value(&json!(value));
        assert!(out.ends_with('…'), "long value must be marked truncated");
        assert!(
            out.chars().count() <= 25,
            "expected 24 characters plus the ellipsis, got {}",
            out.chars().count()
        );
    }

    #[test]
    fn non_string_pill_truncation_survives_a_multibyte_char() {
        let value = json!({ "k": format!("{}é{}", "a".repeat(16), "b".repeat(40)) });
        let out = truncate_pill_value(&value);
        assert!(out.ends_with('…'), "long value must be marked truncated");
    }

    #[test]
    fn pill_truncation_never_panics_on_any_offset() {
        for filler in 0..40 {
            for ch in ['é', '☃', '🔥'] {
                let s = format!("{}{ch}{}", "a".repeat(filler), "b".repeat(40));
                let _ = truncate_pill_value(&json!(s.clone()));
                let _ = truncate_pill_value(&json!({ "k": s }));
            }
        }
    }

    #[test]
    fn short_values_are_returned_verbatim() {
        assert_eq!(truncate_pill_value(&json!("héllo")), "héllo");
    }

    fn keys(pills: &[(String, String)]) -> Vec<&str> {
        pills.iter().map(|(k, _)| k.as_str()).collect()
    }

    #[test]
    fn session_created_surfaces_ip_inline() {
        let meta = json!({
            "auth_method": "password",
            "ip": "203.0.113.4",
            "user_agent": "Mozilla/5.0",
            "session_id": "sess_abc",
        });
        let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
        let k = keys(&pills);
        assert_eq!(k[0], "IP");
        assert_eq!(k[1], "Agent");
        assert_eq!(pills.len(), 3);
        assert_eq!(extra, 1);
        assert!(k[2] == "Auth Method" || k[2] == "Session Id");
    }

    #[test]
    fn consent_granted_surfaces_client_and_scopes() {
        let meta = json!({
            "actor": "self",
            "client_id": "web-app",
            "scopes": "openid email profile",
            "tenant": "acme",
        });
        let (pills, extra) = build_metadata_pills(&AuditAction::ClientConsentGranted, Some(&meta));
        let k = keys(&pills);
        assert_eq!(k[0], "Client");
        assert_eq!(k[1], "Scopes");
        assert_eq!(pills.len(), 3);
        assert_eq!(extra, 1);
    }

    #[test]
    fn consent_revoked_uses_same_priority_as_granted() {
        let meta = json!({"client_id": "cli", "scopes": "openid", "by": "admin"});
        let (pills, _) = build_metadata_pills(&AuditAction::ClientConsentRevoked, Some(&meta));
        let k = keys(&pills);
        assert_eq!(&k[..2], &["Client", "Scopes"]);
    }

    #[test]
    fn credential_changed_lifts_method_first() {
        let meta = json!({"actor": "admin", "method": "password_reset"});
        let (pills, extra) = build_metadata_pills(&AuditAction::CredentialChanged, Some(&meta));
        assert_eq!(keys(&pills)[0], "Method");
        assert_eq!(extra, 0);
    }

    #[test]
    fn federation_login_completed_lifts_provider_and_external_id() {
        let meta = json!({
            "mode": "jit",
            "provider": "google",
            "external_id": "1109283749",
            "email": "ada@example.com",
        });
        let (pills, _) = build_metadata_pills(&AuditAction::FederationLoginCompleted, Some(&meta));
        let k = keys(&pills);
        assert_eq!(k[0], "Provider");
        assert_eq!(k[1], "Ext ID");
    }

    #[test]
    fn default_falls_back_to_alphabetic_first_three() {
        let meta = json!({"zebra": 1, "apple": 2, "mango": 3, "kiwi": 4});
        let (pills, extra) = build_metadata_pills(&AuditAction::UserCreated, Some(&meta));
        assert_eq!(keys(&pills), vec!["Apple", "Kiwi", "Mango"]);
        assert_eq!(extra, 1);
    }

    #[test]
    fn missing_priority_keys_fall_through_to_defaults() {
        let meta = json!({"trust": "high", "channel": "browser"});
        let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
        assert_eq!(pills.len(), 2);
        assert_eq!(extra, 0);
        let k = keys(&pills);
        assert!(k.contains(&"Trust") && k.contains(&"Channel"));
    }

    #[test]
    fn non_object_metadata_returns_empty() {
        let meta = json!("scalar string");
        let (pills, extra) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
        assert_eq!(pills, [] as [(std::string::String, std::string::String); 0]);
        assert_eq!(extra, 0);
    }

    #[test]
    fn none_metadata_returns_empty() {
        let (pills, extra) = build_metadata_pills(&AuditAction::UserCreated, None);
        assert_eq!(pills, [] as [(std::string::String, std::string::String); 0]);
        assert_eq!(extra, 0);
    }

    #[test]
    fn priority_key_value_is_truncated() {
        let long_ua = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
        let meta = json!({"ip": "10.0.0.1", "user_agent": long_ua});
        let (pills, _) = build_metadata_pills(&AuditAction::SessionCreated, Some(&meta));
        let ua = pills
            .iter()
            .find(|(k, _)| k == "Agent")
            .map(|(_, v)| v.as_str())
            .expect("user_agent pill present");
        assert!(ua.ends_with('…'), "long values must be truncated: {ua}");
    }
}

#[cfg(test)]
mod action_label_tests {
    use super::action_label;
    use crate::audit::AuditAction;

    #[test]
    fn action_label_renders_title_case_phrases() {
        assert_eq!(action_label(&AuditAction::UserCreated), "User Created");
        assert_eq!(
            action_label(&AuditAction::ClientConsentRevoked),
            "Client Consent Revoked",
        );
        assert_eq!(
            action_label(&AuditAction::OrgDeleted),
            "Organization Deleted",
        );
        assert_eq!(
            action_label(&AuditAction::IpLoginLimitExceeded),
            "IP Login Limit Exceeded",
        );
    }

    #[test]
    fn action_label_covers_every_variant_with_nonempty_label() {
        for action in AuditAction::all() {
            let label = action_label(&action);
            assert!(!label.is_empty(), "action {action:?} mapped to empty label");
            assert_ne!(
                label,
                action.as_str(),
                "action {action:?} fell through to raw snake_case",
            );
        }
    }
}

#[cfg(test)]
mod action_category_tests {
    use super::action_category;
    use crate::audit::{AuditAction, AuditFailurePolicy};

    const CATEGORIES: &[&str] = &[
        "Identity",
        "Session",
        "OAuth",
        "Security",
        "Organization",
        "System",
    ];

    #[test]
    fn category_returns_one_of_six_known_strings() {
        for action in AuditAction::all() {
            let cat = action_category(&action);
            assert!(
                CATEGORIES.contains(&cat),
                "action {action:?} mapped to unknown category {cat:?}",
            );
        }
    }

    #[test]
    fn identity_actions_map_to_identity() {
        use AuditAction as A;
        for a in [
            A::UserCreated,
            A::UserUpdated,
            A::UserDeleted,
            A::CredentialSet,
            A::CredentialChanged,
            A::CredentialVerified,
            A::BulkUsersCreated,
            A::BulkUsersDisabled,
        ] {
            assert_eq!(action_category(&a), "Identity", "{a:?}");
        }
    }

    #[test]
    fn session_actions_map_to_session() {
        use AuditAction as A;
        for a in [
            A::SessionCreated,
            A::SessionRevoked,
            A::SessionsRevoked,
            A::TokenIssued,
            A::TokenRefreshed,
            A::LoginFailed,
            A::LoginLocked,
            A::IpLoginLimitExceeded,
        ] {
            assert_eq!(action_category(&a), "Session", "{a:?}");
        }
    }

    #[test]
    fn oauth_actions_map_to_oauth() {
        use AuditAction as A;
        for a in [
            A::ClientRegistered,
            A::ClientUpdated,
            A::ClientDeleted,
            A::AuthorizationCodeIssued,
            A::AuthorizationCodeExchanged,
            A::ConsentGranted,
            A::ConsentDenied,
            A::ConsentRevoked,
            A::ClientConsentGranted,
            A::ClientConsentRevoked,
            A::ConsentRequiredOnRefresh,
        ] {
            assert_eq!(action_category(&a), "OAuth", "{a:?}");
        }
    }

    #[test]
    fn organization_actions_map_to_organization() {
        use AuditAction as A;
        for a in [
            A::OrgCreated,
            A::OrgUpdated,
            A::OrgDeleted,
            A::GroupCreated,
            A::GroupUpdated,
            A::GroupDeleted,
            A::GroupMemberAdded,
            A::GroupMemberRemoved,
            A::GroupMemberRoleChanged,
        ] {
            assert_eq!(action_category(&a), "Organization", "{a:?}");
        }
    }

    #[test]
    fn security_actions_map_to_security() {
        use AuditAction as A;
        for a in [
            A::RoleAssigned,
            A::RoleRevoked,
            A::UserPermissionGranted,
            A::UserPermissionRevoked,
            A::TupleWritten,
            A::TupleDeleted,
            A::OrphanedReferenceSkipped,
            A::PasswordCompromisedRejected,
            A::BreachCheckUnavailable,
        ] {
            assert_eq!(action_category(&a), "Security", "{a:?}");
        }
    }

    #[test]
    fn system_actions_map_to_system() {
        use AuditAction as A;
        for a in [
            A::RealmCreated,
            A::RealmUpdated,
            A::RealmDeleted,
            A::FederationLoginStarted,
            A::SamlLoginInitiated,
            A::ScimUserCreated,
            A::BackupCreated,
            A::BackupRestored,
            A::Cleanup,
        ] {
            assert_eq!(action_category(&a), "System", "{a:?}");
        }
    }

    #[test]
    fn high_severity_mirrors_failure_policy_fail_operation() {
        use AuditAction as A;
        assert_eq!(
            A::UserDeleted.failure_policy(),
            AuditFailurePolicy::FailOperation,
        );
        assert_eq!(
            A::CredentialChanged.failure_policy(),
            AuditFailurePolicy::FailOperation,
        );
        assert_eq!(A::UserUpdated.failure_policy(), AuditFailurePolicy::LogOnly,);
        assert_eq!(
            A::SessionCreated.failure_policy(),
            AuditFailurePolicy::LogOnly,
        );
    }

    #[test]
    fn escape_json_for_script_closes_script_tag_pattern() {
        let input = r#"{"key":"</script><script>alert(1)</script>"}"#;
        let output = super::escape_json_for_script(input);
        assert!(
            !output.contains("</script>"),
            "escaped output must not contain raw </script>"
        );
        assert!(
            output.contains(r"<\/script>"),
            "escaped output must contain <\\/script>"
        );
    }

    #[test]
    fn escape_json_for_script_passthrough_for_safe_json() {
        let input = r#"{"realm":"test","enabled":true}"#;
        assert_eq!(super::escape_json_for_script(input), input);
    }
}
