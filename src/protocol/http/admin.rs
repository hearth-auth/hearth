//! Admin API endpoints: users, realms, clients, audit, RBAC, webhooks, backup.

#![allow(clippy::too_many_lines)]

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::audit::{Actor, AuditContext, CreateAuditEvent};
use crate::core::{ClientId, FormSecret, RealmId, UserId, WebhookId};
use crate::identity::email::{validate_email_template, EmailBranding, LocalizedEmailTemplate};
use crate::identity::UpdateRealmRequest;
use crate::protocol::convert::identity::{
    proto_user_status_to_domain, realm_page_to_proto, user_bulk_result_to_proto,
    void_bulk_result_to_proto,
};
use crate::protocol::convert::oauth::client_page_to_proto;
use crate::protocol::proto::identity::v1 as pb;
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember, Permission,
    RbacError, RoleId, Scope, Subject, UpdateGroupRequest, UpdateRoleRequest,
};
use crate::webhook::{
    CreateWebhookRequest, DeliveryQuery, UpdateWebhookRequest, WebhookEngine, WebhookQuery,
};
use tracing::error;

#[cfg(feature = "dev-endpoints")]
use super::extract_realm_id;
use super::{
    ceiling_refusal, check_export_capability, check_export_rate_limit, emit_export_watermark,
    extract_admin_auth, identity_error_to_response, proto_to_rest_json, rbac_error_to_response,
    require_admin_permission, require_any_admin_permission, require_superuser,
    require_user_admin_ceiling, AdminAuth, AppState, BACKUP_RESTORE_BODY_LIMIT,
    BODY_LIMIT_USER_IMPORT,
};

/// Registers all admin API routes (mounted under `/admin` by the parent router).
mod orgs;
mod rbac_extras;

pub(super) fn admin_api_routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, patch, post};
    axum::Router::new()
        .route("/users", get(admin_list_users).post(admin_create_user))
        .route("/users/bulk", post(admin_bulk_users))
        .route("/users/import", post(admin_import_users))
        .route("/users/export", get(admin_export_users))
        .route(
            "/users/{id}",
            get(admin_get_user)
                .patch(admin_update_user)
                .delete(admin_delete_user),
        )
        .route(
            "/users/{id}/password-email",
            post(admin_send_password_email),
        )
        .route("/realms", get(admin_list_realms).post(admin_create_realm))
        .route(
            "/realms/{id}",
            get(admin_get_realm)
                .patch(admin_update_realm)
                .delete(admin_delete_realm),
        )
        .route(
            "/realms/{id}/rotate-signing-key",
            post(admin_rotate_realm_signing_key),
        )
        .route("/realms/{id}/suspend", post(admin_suspend_realm))
        .route("/realms/{id}/unsuspend", post(admin_unsuspend_realm))
        .route(
            "/realms/{id}/branding",
            get(admin_get_realm_branding).patch(admin_patch_realm_branding),
        )
        .route(
            "/realms/{id}/email-templates",
            get(admin_list_realm_email_templates),
        )
        .route(
            "/realms/{id}/email-templates/{kind}",
            get(admin_get_realm_email_template)
                .put(admin_put_realm_email_template)
                .delete(admin_delete_realm_email_template),
        )
        .route(
            "/applications",
            get(admin_list_clients).post(admin_register_client),
        )
        .route(
            "/applications/{id}",
            get(admin_get_client)
                .patch(admin_update_client)
                .delete(admin_delete_client),
        )
        .route(
            "/applications/{id}/regenerate-secret",
            post(admin_regenerate_client_secret),
        )
        .route("/users/{id}/consents", get(admin_list_user_consents))
        .route(
            "/users/{id}/consents/{client_id}",
            delete(admin_revoke_user_consent),
        )
        .route(
            "/users/{id}/effective-permissions",
            get(admin_get_user_effective_permissions),
        )
        .route("/audit", get(admin_list_audit))
        .route("/roles", get(admin_list_roles).post(admin_create_role))
        .route(
            "/roles/{id}/members",
            get(rbac_extras::admin_list_role_members),
        )
        .route("/permissions", get(rbac_extras::admin_list_permissions))
        .route("/audit/verify", post(rbac_extras::admin_verify_audit))
        .route(
            "/groups/{id}/roles",
            post(rbac_extras::admin_assign_group_role),
        )
        .route(
            "/users/{id}/permissions",
            get(rbac_extras::admin_list_user_permissions)
                .post(rbac_extras::admin_grant_user_permission),
        )
        .route(
            "/users/{id}/permissions/{permission}",
            delete(rbac_extras::admin_revoke_user_permission),
        )
        .route(
            "/organizations",
            get(orgs::admin_list_organizations).post(orgs::admin_create_organization),
        )
        .route(
            "/organizations/{id}",
            get(orgs::admin_get_organization)
                .patch(orgs::admin_update_organization)
                .delete(orgs::admin_delete_organization),
        )
        .route(
            "/organizations/{id}/members/{user_id}/roles",
            get(orgs::admin_list_additional_roles).post(orgs::admin_add_additional_role),
        )
        .route(
            "/organizations/{id}/members/{user_id}/roles/{role_name}",
            delete(orgs::admin_remove_additional_role),
        )
        .route(
            "/roles/{id}",
            get(admin_get_role)
                .patch(admin_update_role)
                .delete(admin_delete_role),
        )
        .route("/groups", get(admin_list_groups).post(admin_create_group))
        .route(
            "/groups/{id}",
            get(admin_get_group)
                .patch(admin_update_group)
                .delete(admin_delete_group),
        )
        .route(
            "/groups/{id}/members",
            get(admin_list_group_members).post(admin_add_group_member),
        )
        .route(
            "/groups/{id}/members/{member_id}",
            delete(admin_remove_group_member),
        )
        .route(
            "/users/{id}/roles",
            get(admin_list_user_assignments).post(admin_assign_role),
        )
        .route("/assignments/{id}", delete(admin_unassign_role))
        .route(
            "/webhooks",
            get(admin_list_webhooks).post(admin_create_webhook),
        )
        .route(
            "/webhooks/{id}",
            get(admin_get_webhook)
                .put(admin_update_webhook)
                .delete(admin_delete_webhook),
        )
        .route(
            "/webhooks/{id}/deliveries",
            get(admin_list_webhook_deliveries),
        )
        .route("/backup", post(admin_backup_create))
        .route(
            "/backup/restore",
            post(admin_backup_restore)
                .route_layer(DefaultBodyLimit::max(BACKUP_RESTORE_BODY_LIMIT)),
        )
        .route(
            "/realms/{realm_id}/users/{user_id}/required-actions",
            patch(admin_patch_user_required_actions),
        )
        .route("/realms/{realm_id}/config", patch(admin_patch_realm_config))
        .route(
            "/realms/{realm_id}/cross-realm-policies",
            get(admin_list_cross_realm_policies).post(admin_create_cross_realm_policy),
        )
        .route(
            "/realms/{realm_id}/cross-realm-policies/{policy_id}",
            delete(admin_delete_cross_realm_policy),
        )
        .route(
            "/sessions/{session_id}/sv-bump",
            post(admin_sv_bump_session),
        )
        .route("/sessions/{id}", delete(admin_revoke_session))
        .route("/users/{id}/sessions", get(admin_list_user_sessions))
        .route("/realms/{realm_id}/sv-bump-all", post(admin_sv_bump_all))
        .route(
            "/cluster/bootstrap",
            post(crate::protocol::cluster_admin::admin_cluster_bootstrap),
        )
        .route(
            "/cluster/status",
            get(crate::protocol::cluster_admin::admin_cluster_status),
        )
        .route(
            "/cluster/transfer-leadership",
            post(crate::protocol::cluster_admin::admin_cluster_transfer_leadership),
        )
        .route(
            "/cluster/members",
            get(crate::protocol::cluster_admin::admin_cluster_members)
                .post(crate::protocol::cluster_admin::admin_cluster_add_member),
        )
        .route(
            "/cluster/members/{node_id}",
            delete(crate::protocol::cluster_admin::admin_cluster_remove_member),
        )
        .route(
            "/cluster/members/{node_id}/promote",
            post(crate::protocol::cluster_admin::admin_cluster_promote_member),
        )
        .route(
            "/cluster/members/{node_id}/replace",
            post(crate::protocol::cluster_admin::admin_cluster_replace_member),
        )
}

/// Pagination query parameters (also carries optional search query and field filters).
#[derive(Debug, Deserialize)]
pub(super) struct PaginationParams {
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<usize>,
    pub(super) search: Option<String>,
    /// Exact email filter (case-insensitive, applied after normalisation).
    pub(super) email: Option<String>,
    /// Substring filter on `display_name` (case-insensitive).
    pub(super) username: Option<String>,
    /// Status filter: accepts `"active"`, `"disabled"`, or `"pending_verification"`.
    pub(super) status: Option<String>,
    /// Attribute filter in `key:value` form. Matches users whose custom attributes
    /// contain an entry where `attributes[key] == value` (exact, case-sensitive).
    pub(super) attr: Option<String>,
}

impl PaginationParams {
    /// Returns the limit clamped to [1, 100] with a default of 20.
    pub(super) fn effective_limit(&self) -> usize {
        self.limit.unwrap_or(20).clamp(1, 100)
    }

    /// Returns a `PageRequest` treating `cursor` as a decimal offset.
    pub(super) fn as_page_request(&self) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        crate::core::PageRequest::new(offset, self.effective_limit() as u32)
    }
}

fn parse_realm_id(id: &str) -> Result<RealmId, Response> {
    id.parse::<uuid::Uuid>().map(RealmId::new).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid realm ID"})),
        )
            .into_response()
    })
}

fn require_realm(state: &AppState, realm_id: &RealmId) -> Result<crate::identity::Realm, Response> {
    match state.identity.get_realm(realm_id) {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "realm not found"})),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

/// Confirms that `user_id` names a user in `realm_id`.
///
/// A sub-resource listing (`/consents`, `/roles`, `/sessions`) scopes its own
/// query to the caller's realm, so it never serves another realm's rows — but
/// without this precheck it answers `200 {"items": []}` for a user that does
/// not exist there, which is indistinguishable from a user that exists and has
/// no rows. Handlers that read a sub-resource of a user **must** call this
/// first so the absent parent is reported as `404` (audit 2026-08-28 §4.1#10).
fn require_user_in_realm(
    state: &AppState,
    realm_id: &RealmId,
    user_id: &UserId,
) -> Result<(), Response> {
    match state.identity.get_user(realm_id, user_id) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "user not found"})),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

/// Confirms that `group_id` names a group in `realm_id`.
///
/// The group twin of [`require_user_in_realm`]; same `§4.1#10` rationale.
fn require_group_in_realm(
    state: &AppState,
    realm_id: &RealmId,
    group_id: &GroupId,
) -> Result<(), Response> {
    match state.rbac.get_group(realm_id, group_id) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "group not found"})),
        )
            .into_response()),
        Err(e) => Err(rbac_error_to_response(&e).into_response()),
    }
}

/// Refuses a write aimed at the reserved system realm.
///
/// The README states the system realm is read-only through public APIs, and
/// `create_realm`, `register_user`, `register_client` and `create_organization`
/// enforce that in the identity engine. RBAC role and group writes carried no
/// such gate, so a `system_access_token` mutated the operators' own realm
/// through `/admin/*` (audit 2026-08-28 §4.1#7).
///
/// The gate sits here rather than in the RBAC engine on purpose: the operator
/// console at `/ui/admin/admin-users` legitimately creates system-realm role
/// assignments, and it calls the engine directly rather than through this API.
fn reject_system_realm_write(auth: &AdminAuth) -> Result<(), Response> {
    if crate::identity::keys::is_system_realm(&auth.realm_id) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "system_realm_protected",
                "message": "the reserved system realm is read-only through this API"
            })),
        )
            .into_response());
    }
    Ok(())
}

/// Enforces realm-level object authorization (BOLA guard).
///
/// Returns `path_realm_id` when access is permitted, per the shared rule in
/// [`crate::protocol::admin_auth::admin_realm_scope`]:
/// - `auth.realm_id == path_realm_id` — no boundary is crossed, always allowed.
/// - The **system realm** (nil UUID) is a superuser that may operate on any
///   realm, *subject to the target realm's cross-realm trust policies*.
/// - Otherwise `403 Forbidden`.
///
/// Every handler that exposes a `{realm_id}` path parameter **must** obtain the
/// realm through this function rather than using `path_realm_id` directly.
///
/// A tenant realm can no longer author a policy that names the system realm as
/// source — `create_cross_realm_policy` in `advanced.rs` refuses that for a
/// non-system actor, so a tenant cannot deny service to the platform operator.
/// The deny branch therefore fires only on a policy stored before that rule
/// existed, or one authored by a system-realm actor. Recovery from such a
/// policy is `DELETE /v1/cross-realm-policies/{id}` **by that realm's own
/// admin**: those routes are keyed on the caller's realm, so there is no
/// operator-side path to them.
fn scoped_realm(
    state: &AppState,
    auth: &AdminAuth,
    path_realm_id: RealmId,
) -> Result<RealmId, Response> {
    use crate::protocol::admin_auth::{admin_realm_scope, AdminRealmScope};

    match admin_realm_scope(
        state.identity.as_ref(),
        &auth.realm_id,
        &path_realm_id,
        super::now_micros(),
    ) {
        Ok(AdminRealmScope::Permitted) => Ok(path_realm_id),
        Ok(AdminRealmScope::OtherRealm) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "forbidden"})),
        )
            .into_response()),
        Ok(AdminRealmScope::PolicyDenied) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "cross_realm_capability_not_allowed",
                "message": "the target realm's cross-realm trust policy does not \
                            grant this capability"
            })),
        )
            .into_response()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

/// Scans every realm page for the realm whose name equals `slug`.
///
/// Blocking: call from inside `spawn_blocking`.
fn find_realm_id_by_slug(
    identity: &Arc<dyn crate::identity::IdentityEngine>,
    slug: &str,
) -> Result<RealmId, (StatusCode, String)> {
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("list_realms: {e}"),
                )
            })?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.name() == slug {
                return Ok(realm.id().clone());
            }
        }
        if n == 0 || offset + n >= page.total {
            return Err((StatusCode::NOT_FOUND, format!("realm '{slug}' not found")));
        }
        offset += n;
    }
}

/// Lists every realm ID in the deployment.
///
/// Blocking: call from inside `spawn_blocking`.
fn list_all_realm_ids(
    identity: &Arc<dyn crate::identity::IdentityEngine>,
) -> Result<Vec<RealmId>, (StatusCode, String)> {
    let mut ids = Vec::new();
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let page = identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("list_realms: {e}"),
                )
            })?;
        let n = page.items.len() as u64;
        for realm in &page.items {
            ids.push(realm.id().clone());
        }
        if n == 0 || offset + n >= page.total {
            return Ok(ids);
        }
        offset += n;
    }
}

/// A backup export by a system-realm caller needs `hearth.admin`.
///
/// Such a caller's export is not scoped to one realm: it covers every realm,
/// the system realm's operator accounts and signing key included.
/// `extract_admin_auth` admits every `hearth.*.admin` sub-admin, so without
/// this a system-realm operator delegated only `hearth.users.admin` (plus
/// `hearth.export`) could export what none of its own permission reaches
/// anywhere else. A tenant-scoped caller is untouched: its export is confined
/// to its own realm (B1), and `hearth.export` granted to a tenant sub-admin is
/// the documented way to run a DR pipeline without full `hearth.admin`
/// (openspec/specs/abuse-prevention/spec.md A-30.1).
fn require_system_backup_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if auth.realm_id.as_uuid().is_nil() {
        require_superuser(auth, "a system-realm backup export")?;
    }
    Ok(())
}

/// A backup restore needs the realm's full admin permission, `hearth.admin`,
/// whatever realm the caller is scoped to.
///
/// A restore writes across every sub-admin domain at once: users, credentials
/// and factors (`hearth.users.admin`), clients (`hearth.clients.admin`),
/// roles, role assignments and webhooks (`hearth.realm.admin`), agents
/// (`hearth.agents.admin`) and retiring signing keys (a rotation needs
/// `hearth.realm.admin`). No sub-admin permission is a superset of the others;
/// `hearth.admin` is, and the seeded `realm.admin` role carries it. A tenant
/// sub-admin holding `hearth.export` could otherwise bring back, from a signed
/// archive of its own realm, a role assignment an administrator revoked — which
/// live role management reserves to `hearth.realm.admin` — or clients and keys
/// its own permission never reaches. A system-realm caller's restore reaches
/// every realm and needed `hearth.admin` already.
///
/// Checked before the export rate limit, so a refused caller never spends
/// quota and always sees `403`, never `429`.
fn require_restore_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    require_superuser(auth, "a backup restore")
}

/// Resolves the realms a backup export may cover, from the caller's identity
/// rather than the request's query string.
///
/// `POST /admin/backup` previously resolved `?realm=<slug>` against every realm
/// in the deployment with no ownership check, and covered every realm when the
/// parameter was absent. A tenant admin could export a peer tenant in full
/// (audit 2026-08-28 §3 B1, §4.1#1).
///
/// * The **system realm** (nil UUID) may name any realm — `system` names the
///   system realm itself — and covers every realm, the system realm included,
///   when no slug is given.
/// * Every other caller covers its own realm only. A slug is compared against
///   the caller's own realm name, so a peer slug is `403` and this function
///   never becomes a realm-existence oracle.
///
/// Blocking: call from inside `spawn_blocking`.
fn authorize_export_realms(
    identity: &Arc<dyn crate::identity::IdentityEngine>,
    auth_realm: &RealmId,
    requested_slug: Option<&str>,
) -> Result<Vec<RealmId>, (StatusCode, String)> {
    if !auth_realm.as_uuid().is_nil() {
        if let Some(slug) = requested_slug {
            let own = identity
                .get_realm(auth_realm)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("get_realm: {e}")))?
                .ok_or_else(|| (StatusCode::FORBIDDEN, "forbidden".to_string()))?;
            if own.name() != slug {
                return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
            }
        }
        return Ok(vec![auth_realm.clone()]);
    }

    // A system-realm caller may also export the system realm itself — the
    // home of every operator-console account. `list_realms` hides it and it
    // has no name-index entry, so it is added explicitly: named as `system`,
    // or appended (last) to a full export. Without it no HTTP export could
    // restore operator access after a rebuild. The early return above means a
    // tenant-scoped caller never reaches this, whatever it names.
    let system_id = crate::identity::keys::system_realm_id();
    match requested_slug {
        Some(slug) if slug == crate::identity::keys::SYSTEM_REALM_NAME => Ok(vec![system_id]),
        Some(slug) => Ok(vec![find_realm_id_by_slug(identity, slug)?]),
        None => {
            let mut ids = list_all_realm_ids(identity)?;
            let seeded = identity
                .get_realm(&system_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("get_realm: {e}")))?
                .is_some();
            if seeded && !ids.contains(&system_id) {
                ids.push(system_id);
            }
            Ok(ids)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler implementations extracted verbatim from src/protocol/http.rs
// (lines 3330-3302 skipped: rbac_error_to_response stays in parent module;
//  PaginationParams defined above)
// ─────────────────────────────────────────────────────────────────────────────
async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    if let Some(q) = &params.search {
        // An empty query returns no users. A query of 1 or 2 characters
        // matches the start of the email (#644).
        if q.trim().is_empty() {
            return (
                StatusCode::OK,
                Json(serde_json::json!({"items": [], "next_cursor": null})),
            )
                .into_response();
        }
        return match state.identity.search_users(
            &auth.realm_id,
            q,
            &params.as_page_request(),
            None,
            crate::identity::search::SortDir::default(),
        ) {
            Ok(result) => {
                let items: Vec<serde_json::Value> = result
                    .items
                    .iter()
                    .map(|u| proto_to_rest_json(&pb::User::from(u)))
                    .collect();
                let next = result.offset + result.items.len() as u64;
                let next_cursor: Option<String> = if next < result.total {
                    Some(next.to_string())
                } else {
                    None
                };
                (
                    StatusCode::OK,
                    Json(serde_json::json!({"items": items, "next_cursor": next_cursor, "total": result.total})),
                )
                    .into_response()
            }
            Err(e) => identity_error_to_response(&e).into_response(),
        };
    }

    // The cursor names the last user of the previous step (#644): a user
    // deleted before it does not move another user past the client.
    let after = match parse_user_cursor(params.cursor.as_deref()) {
        Ok(after) => after,
        Err(resp) => return resp,
    };

    let has_field_filters = params.email.is_some()
        || params.username.is_some()
        || params.status.is_some()
        || params.attr.is_some();

    if !has_field_filters {
        return list_users_page(
            &state,
            &auth.realm_id,
            after.as_ref(),
            params.effective_limit(),
        );
    }

    // Parse the status filter value if provided.
    let status_filter = if let Some(s) = &params.status {
        match s.as_str() {
            "active" => Some(crate::identity::UserStatus::Active),
            "disabled" => Some(crate::identity::UserStatus::Disabled),
            "pending_verification" => Some(crate::identity::UserStatus::PendingVerification),
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid status filter; expected active, disabled, or pending_verification"})),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    // Parse `?attr=key:value` — split on the first colon only so values may
    // contain colons (e.g. ISO timestamps or URLs).
    let attr_filter: Option<(String, String)> = params.attr.as_deref().and_then(|s| {
        let (k, v) = s.split_once(':')?;
        Some((k.to_owned(), v.to_owned()))
    });
    if params.attr.is_some() && attr_filter.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid attr filter; expected key:value format"
            })),
        )
            .into_response();
    }

    let email_norm = params.email.as_deref().map(str::to_lowercase);
    let username_lower = params.username.as_deref().map(str::to_lowercase);
    let matches = |u: &crate::identity::User| -> bool {
        if let Some(ref ef) = email_norm {
            if u.email() != ef.as_str() {
                return false;
            }
        }
        if let Some(ref uf) = username_lower {
            if !u.display_name().to_lowercase().contains(uf.as_str()) {
                return false;
            }
        }
        if let Some(sf) = status_filter {
            if u.status() != sf {
                return false;
            }
        }
        if let Some((ref ak, ref av)) = attr_filter {
            if u.attributes().get(ak.as_str()).map(String::as_str) != Some(av.as_str()) {
                return false;
            }
        }
        true
    };

    // An email filter is one email-index lookup (O(1)): at most one user
    // matches. This exercises the hot-tier storage path without a corpus
    // scan, so it suits tier-miss latency profiling (HEA-1876).
    if let Some(email) = params.email.as_deref() {
        let user = match state.identity.get_user_by_email(&auth.realm_id, email) {
            Ok(user) => user.filter(|u| matches(u)),
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
        // A cursor means the client already has the one match.
        let items: Vec<serde_json::Value> = user
            .filter(|_| after.is_none())
            .iter()
            .map(|u| proto_to_rest_json(&pb::User::from(u)))
            .collect();
        let total = items.len();
        return (
            StatusCode::OK,
            Json(serde_json::json!({"items": items, "next_cursor": null, "total": total})),
        )
            .into_response();
    }

    // Any other filter walks the users (a status filter: only the users with
    // that status) from the cursor until the page is full or the walk has
    // read ADMIN_USER_FILTER_WALK_LIMIT records. Then it answers what it
    // found, with a cursor to go on from.
    let walk = status_filter.map_or(
        crate::identity::search::UserWalk::All,
        crate::identity::search::UserWalk::Status,
    );
    let limit = params.effective_limit();
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut cursor = after;
    let mut walked = 0usize;
    let next_cursor: Option<UserId> = loop {
        let step = match state.identity.walk_users(
            &auth.realm_id,
            walk,
            cursor.as_ref(),
            crate::core::MAX_PAGE_LIMIT,
        ) {
            Ok(step) => step,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
        walked += crate::core::MAX_PAGE_LIMIT as usize;
        let mut full: Option<UserId> = None;
        for user in step.users.iter().filter(|u| matches(u)) {
            items.push(proto_to_rest_json(&pb::User::from(user)));
            if items.len() >= limit {
                full = Some(user.id().clone());
                break;
            }
        }
        if full.is_some() {
            // The page is full: the next page starts after its last user.
            break full;
        }
        if !step.more {
            break None;
        }
        cursor = step.last;
        if walked >= crate::abuse::ADMIN_USER_FILTER_WALK_LIMIT {
            break cursor;
        }
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "items": items,
            "next_cursor": next_cursor.map(|id| id.as_uuid().to_string()),
        })),
    )
        .into_response()
}

/// Parses the `cursor` of `GET /admin/users` without search text: the id of
/// the last user of the previous step. `400` for any other value.
fn parse_user_cursor(cursor: Option<&str>) -> Result<Option<UserId>, Response> {
    let Some(cursor) = cursor.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    cursor
        .parse::<uuid::Uuid>()
        .map(|uuid| Some(UserId::new(uuid)))
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid cursor"})),
            )
                .into_response()
        })
}

/// One page of `GET /admin/users` without a filter. The walk reads one user
/// more than the page, so the last page has no `next_cursor`.
fn list_users_page(
    state: &AppState,
    realm_id: &RealmId,
    after: Option<&UserId>,
    limit: usize,
) -> Response {
    #[allow(clippy::cast_possible_truncation)] // INVARIANT: effective_limit() is at most 100.
    let step = match state.identity.walk_users(
        realm_id,
        crate::identity::search::UserWalk::All,
        after,
        limit as u32 + 1,
    ) {
        Ok(step) => step,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let mut users = step.users;
    let next_cursor = if users.len() > limit {
        users.truncate(limit);
        users.last().map(|u| u.id().as_uuid().to_string())
    } else {
        None
    };
    let page = pb::UserPage {
        items: users.iter().map(pb::User::from).collect(),
        next_cursor,
    };
    (StatusCode::OK, Json(proto_to_rest_json(&page))).into_response()
}

/// Import request body — one entry per user to import.
// A-47: admin request bodies use deny_unknown_fields to prevent silent
// extension-field bypass.  OAuth/OIDC protocol bodies (HttpTokenRequest,
// HttpRevocationBody, HttpParRequest) are exempt — RFC 6749 §3.2 allows
// extension parameters.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUsersBody {
    users: Vec<ImportUserEntry>,
}

/// Single user entry in a bulk import request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUserEntry {
    email: String,
    display_name: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    last_name: String,
    /// Accepts `"active"`, `"disabled"`, `"suspended"`, or `"pending_verification"`.
    status: Option<String>,
    #[serde(default)]
    attributes: std::collections::BTreeMap<String, String>,
    /// A PHC password hash from another system (#701). Sign-in verifies it,
    /// and the first successful sign-in replaces it with an Argon2id hash.
    #[serde(default)]
    password_hash: Option<FormSecret>,
}

/// Reads an import body after the admin token check (#714): at most
/// [`BODY_LIMIT_USER_IMPORT`] bytes, then the JSON depth check that
/// `json_depth_guard` skips for this route, then the parse, with the status
/// codes of the `Json` extractor.
async fn read_import_body(
    headers: &HeaderMap,
    body: axum::body::Body,
) -> Result<ImportUsersBody, Response> {
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));
    if !is_json {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(serde_json::json!({"error": "expected Content-Type: application/json"})),
        )
            .into_response());
    }
    let bytes = axum::body::to_bytes(body, BODY_LIMIT_USER_IMPORT)
        .await
        .map_err(|_| {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({"error": "request body too large"})),
            )
                .into_response()
        })?;
    crate::abuse::guards::check_json_depth(&bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response()
    })?;
    Json::<ImportUsersBody>::from_bytes(&bytes)
        .map(|Json(body)| body)
        .map_err(IntoResponse::into_response)
}

/// Admin: bulk import users (`POST /admin/users/import`).
///
/// Takes the body as a stream and reads it only after the admin token check,
/// so a client without a token cannot make the server read up to
/// [`BODY_LIMIT_USER_IMPORT`] (#714).
async fn admin_import_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let body = match read_import_body(&headers, body).await {
        Ok(body) => body,
        Err(response) => return response,
    };

    if body.users.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "users array must not be empty"})),
        )
            .into_response();
    }

    const MAX_BULK_IMPORT: usize = 10_000;
    if body.users.len() > MAX_BULK_IMPORT {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("batch size {n} exceeds maximum of {MAX_BULK_IMPORT}", n = body.users.len())})),
        )
            .into_response();
    }

    // An import creates users: it takes one user-create permit and runs on the
    // blocking pool (#446), not inline on an async worker.
    let identity = Arc::clone(&state.identity);
    let realm_id = auth.realm_id.clone();
    let users = body.users;
    match super::run_user_create_admitted(
        move || import_users_blocking(identity.as_ref(), &realm_id, &users),
        |e| {
            tracing::error!(error = %e, "admin_import_users task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        },
    )
    .await
    {
        Ok(resp) | Err(resp) => resp,
    }
}

/// The blocking body of `POST /admin/users/import`: imports each entry and
/// reports per-entry results. Runs under a user-create permit.
///
/// The entries go to the engine in one call, so they share fsyncs: one by one,
/// each user waited for two, and a 10,000-user request ran past the request
/// timeout (#536).
fn import_users_blocking(
    identity: &dyn crate::identity::IdentityEngine,
    realm_id: &RealmId,
    users: &[ImportUserEntry],
) -> Response {
    // An entry with an unknown status, or with a password hash that sign-in
    // cannot verify, is not imported: `Some(reason)`.
    let mut entry_errors: Vec<Option<String>> = Vec::with_capacity(users.len());
    let mut requests = Vec::with_capacity(users.len());
    for entry in users {
        let status = match entry.status.as_deref().unwrap_or("active") {
            "active" => crate::identity::UserStatus::Active,
            "disabled" => crate::identity::UserStatus::Disabled,
            "pending_verification" => crate::identity::UserStatus::PendingVerification,
            other => {
                entry_errors.push(Some(format!("unknown status: {other}")));
                continue;
            }
        };
        let credential = match entry.password_hash.as_deref() {
            None => None,
            Some(hash) => match crate::identity::credentials::check_importable_hash(hash) {
                Ok(()) => Some(crate::identity::RawCredential {
                    phc_string: hash.to_string(),
                    created_at_micros: None,
                }),
                Err(e) => {
                    entry_errors.push(Some(format!("password_hash: {e}")));
                    continue;
                }
            },
        };
        entry_errors.push(None);
        requests.push(crate::identity::ImportUserRequest {
            id: None,
            email: entry.email.clone(),
            display_name: entry.display_name.clone(),
            first_name: entry.first_name.clone(),
            last_name: entry.last_name.clone(),
            status,
            credential,
            attributes: entry.attributes.clone(),
            restored: None,
        });
    }

    let mut outcomes = identity.import_users(realm_id, &requests).into_iter();
    let mut imported = 0u32;
    let mut failed = 0u32;
    let mut results = Vec::with_capacity(users.len());
    for (entry, entry_error) in users.iter().zip(entry_errors) {
        let outcome = match entry_error {
            Some(reason) => Err(reason),
            None => match outcomes.next() {
                Some(Ok(user)) => Ok(user),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("no import result".to_string()),
            },
        };
        match outcome {
            Ok(user) => {
                imported += 1;
                results.push(serde_json::json!({
                    "email": entry.email,
                    "id": user.id().as_uuid().to_string(),
                    "error": null
                }));
            }
            Err(reason) => {
                failed += 1;
                results.push(serde_json::json!({
                    "email": entry.email,
                    "error": reason
                }));
            }
        }
    }

    let total = imported + failed;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "imported": imported,
            "failed": failed,
            "total": total,
            "results": results
        })),
    )
        .into_response()
}

/// Export format query parameter.
#[derive(Debug, Deserialize)]
struct ExportParams {
    format: Option<String>,
}

/// Admin: bulk export users (`GET /admin/users/export`).
///
/// Default format is JSON (`{"count": N, "users": [...]}`).
/// Pass `?format=ndjson` for newline-delimited JSON (one object per line).
async fn admin_export_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<ExportParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    // A-30: require hearth.export capability.
    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    // A-30: per-export rate limit.
    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }
    // A-30: watermark this export.
    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        &state,
        &auth.realm_id,
        &auth.user_id,
        "users",
        None,
        &export_id,
    );

    // Collect all users with one key-cursor walk (#644): each step reads only
    // its own users, not every key before an offset.
    let mut all_users: Vec<crate::identity::User> = Vec::new();
    let mut after: Option<UserId> = None;
    loop {
        let step = match state.identity.walk_users(
            &auth.realm_id,
            crate::identity::search::UserWalk::All,
            after.as_ref(),
            crate::core::MAX_PAGE_LIMIT,
        ) {
            Ok(step) => step,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
        all_users.extend(step.users);
        if !step.more {
            break;
        }
        after = step.last;
    }

    let user_to_json = |u: &crate::identity::User| -> serde_json::Value {
        let mut v = proto_to_rest_json(&pb::User::from(u));
        if !u.attributes().is_empty() {
            v["attributes"] = serde_json::json!(u.attributes());
        }
        v
    };

    let ndjson = params.format.as_deref() == Some("ndjson");
    if ndjson {
        let mut body = String::new();
        for u in &all_users {
            body.push_str(&serde_json::to_string(&user_to_json(u)).unwrap_or_default());
            body.push('\n');
        }
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
            body,
        )
            .into_response();
    }

    let users: Vec<serde_json::Value> = all_users.iter().map(user_to_json).collect();
    let count = users.len();
    (
        StatusCode::OK,
        Json(serde_json::json!({"count": count, "users": users})),
    )
        .into_response()
}

/// Admin: create user.
async fn admin_create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<pb::CreateUserRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let request = crate::identity::CreateUserRequest::from(body);

    let identity = Arc::clone(&state.identity);
    let realm_id = auth.realm_id.clone();
    let admin_actor = auth.user_id.clone();
    // Creating a user hashes nothing (the request carries no password), so it
    // takes no KDF permit (#439). It takes a user-create permit instead (#446):
    // a provisioning burst waits for one asynchronously and is shed with `503`
    // past the queue wait, rather than filling the blocking pool logins share.
    let result = match super::run_user_create_admitted(
        move || {
            let audit_ctx = AuditContext {
                actor: Actor::User(admin_actor),
                metadata: Some(serde_json::json!({"via": "admin_api"})),
            };
            identity.create_user_attributed(&realm_id, &request, &audit_ctx)
        },
        |e| {
            tracing::error!(error = %e, "admin_create_user task failed");
            Err(crate::identity::IdentityError::Storage(Box::new(e)))
        },
    )
    .await
    {
        Ok(r) => r,
        Err(shed) => return shed,
    };

    match result {
        Ok(user) => (
            StatusCode::CREATED,
            Json(proto_to_rest_json(&pb::User::from(&user))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: get user by ID.
async fn admin_get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let user_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user ID"})),
            )
                .into_response()
        }
    };

    match state
        .identity
        .get_user(&auth.realm_id, &UserId::new(user_uuid))
    {
        Ok(Some(user)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::User::from(&user))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: update user by ID.
async fn admin_update_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<pb::UpdateUserRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let user_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user ID"})),
            )
                .into_response()
        }
    };

    // Validate status if provided
    if let Some(status_val) = body.status {
        if proto_user_status_to_domain(status_val).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid status"})),
            )
                .into_response();
        }
    }

    let request = crate::identity::UpdateUserRequest::from(body);
    let uid = UserId::new(user_uuid);
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid) {
        return e.into_response();
    }
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(serde_json::json!({"via": "admin_api"})),
    };

    match state
        .identity
        .update_user_attributed(&auth.realm_id, &uid, &request, &audit_ctx)
    {
        Ok(user) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::User::from(&user))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: delete user by ID.
/// `POST /admin/users/{id}/password-email` — `SendPasswordEmail` (OpenSpec
/// `password-email`): the welcome email with a set-password link for a user
/// with no password, the reset email for a user with one.
async fn admin_send_password_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    use crate::protocol::password_email::{send_password_email, PasswordEmailError};

    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(user_uuid) = id.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user ID"})),
        )
            .into_response();
    };
    let uid = UserId::new(user_uuid);
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid) {
        return e.into_response();
    }

    let refused = |status: StatusCode, error: &str| {
        (status, Json(serde_json::json!({ "error": error }))).into_response()
    };
    match send_password_email(
        state.identity.as_ref(),
        state.email.as_deref(),
        &state.abuse_guards,
        state.audit.as_ref(),
        &state.public_base_url,
        &auth.realm_id,
        &uid,
    ) {
        Ok(kind) => {
            let kind = match kind {
                crate::identity::PasswordEmailKind::Setup => pb::PasswordEmailKind::Setup,
                crate::identity::PasswordEmailKind::Reset => pb::PasswordEmailKind::Reset,
            };
            Json(pb::SendPasswordEmailResponse { kind: kind.into() }).into_response()
        }
        Err(PasswordEmailError::NoTransport) => refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "no email transport is configured",
        ),
        Err(PasswordEmailError::OutboundCap) => refused(
            StatusCode::TOO_MANY_REQUESTS,
            "outbound email limit reached",
        ),
        Err(PasswordEmailError::Identity(
            crate::identity::IdentityError::AuthMethodNotAllowed { .. },
        )) => refused(
            StatusCode::CONFLICT,
            "password sign-in is disabled in this realm",
        ),
        Err(PasswordEmailError::Identity(e)) => identity_error_to_response(&e).into_response(),
        Err(e) => {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "admin password email not delivered"
            );
            refused(StatusCode::BAD_GATEWAY, "the email could not be delivered")
        }
    }
}

async fn admin_delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let user_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user ID"})),
            )
                .into_response()
        }
    };

    let uid = UserId::new(user_uuid);
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid) {
        return e.into_response();
    }
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(serde_json::json!({"via": "admin_api"})),
    };

    match state
        .identity
        .delete_user_attributed(&auth.realm_id, &uid, &audit_ctx)
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// HTTP request body for bulk user operations.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpBulkUsersRequest {
    operation: String,
    #[serde(default)]
    users: Vec<pb::CreateUserRequest>,
    #[serde(default)]
    user_ids: Vec<String>,
}

/// Admin: bulk user operations (create or disable).
#[allow(clippy::too_many_lines)]
async fn admin_bulk_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<HttpBulkUsersRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    match body.operation.as_str() {
        "create" => {
            let requests: Vec<crate::identity::CreateUserRequest> = body
                .users
                .into_iter()
                .map(crate::identity::CreateUserRequest::from)
                .collect();

            // A bulk create takes one user-create permit and runs on the
            // blocking pool (#446), not inline on an async worker.
            let identity = Arc::clone(&state.identity);
            let realm_id = auth.realm_id.clone();
            let outcome = match super::run_user_create_admitted(
                move || identity.bulk_create_users(&realm_id, &requests),
                |e| {
                    tracing::error!(error = %e, "admin_bulk_users create task failed");
                    Err(crate::identity::IdentityError::Storage(Box::new(e)))
                },
            )
            .await
            {
                Ok(outcome) => outcome,
                Err(shed) => return shed,
            };
            match outcome {
                Ok(results) => {
                    crate::protocol::audit_log::record(
                        state.audit.as_ref(),
                        &CreateAuditEvent {
                            realm_id: auth.realm_id.clone(),
                            actor: auth.user_id.as_uuid().to_string(),
                            action: crate::audit::AuditAction::BulkUsersCreated,
                            resource_type: "user".to_string(),
                            resource_id: format!("batch:{}", results.len()),
                            metadata: Some(serde_json::json!({"via": "admin_api"})),
                        },
                    );

                    let proto_results: Vec<_> =
                        results.iter().map(user_bulk_result_to_proto).collect();

                    (
                        StatusCode::OK,
                        Json(proto_to_rest_json(&pb::BulkResult {
                            results: proto_results,
                        })),
                    )
                        .into_response()
                }
                Err(e) => identity_error_to_response(&e).into_response(),
            }
        }
        "disable" => {
            let mut user_ids = Vec::new();
            for id_str in &body.user_ids {
                match id_str.parse::<uuid::Uuid>() {
                    Ok(uuid) => user_ids.push(UserId::new(uuid)),
                    Err(_) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": "invalid user ID in list"})),
                        )
                            .into_response()
                    }
                }
            }

            // All-or-nothing: a batch naming any user who outranks the caller
            // is refused before the first write.
            for uid in &user_ids {
                if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, uid) {
                    return e.into_response();
                }
            }

            match state.identity.bulk_disable_users(&auth.realm_id, &user_ids) {
                Ok(results) => {
                    crate::protocol::audit_log::record(
                        state.audit.as_ref(),
                        &CreateAuditEvent {
                            realm_id: auth.realm_id.clone(),
                            actor: auth.user_id.as_uuid().to_string(),
                            action: crate::audit::AuditAction::BulkUsersDisabled,
                            resource_type: "user".to_string(),
                            resource_id: format!("batch:{}", results.len()),
                            metadata: Some(serde_json::json!({"via": "admin_api"})),
                        },
                    );

                    let proto_results: Vec<_> =
                        results.iter().map(void_bulk_result_to_proto).collect();

                    (
                        StatusCode::OK,
                        Json(proto_to_rest_json(&pb::BulkResult {
                            results: proto_results,
                        })),
                    )
                        .into_response()
                }
                Err(e) => identity_error_to_response(&e).into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid operation, expected 'create' or 'disable'"})),
        )
            .into_response(),
    }
}

/// Admin: list realms (paginated).
async fn admin_list_realms(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    // System-realm admins may list all realms; a tenant realm admin sees only
    // their own realm — the removed gRPC ListRealms twin filtered this way
    // (audit 2026-08-28 §4.1#2).
    if crate::identity::keys::is_system_realm(&auth.realm_id) {
        match state.identity.list_realms(&params.as_page_request()) {
            Ok(page) => (
                StatusCode::OK,
                Json(proto_to_rest_json(&realm_page_to_proto(&page))),
            )
                .into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    } else {
        match state.identity.get_realm(&auth.realm_id) {
            Ok(realm) => {
                let items = realm.as_ref().map(pb::Realm::from).into_iter().collect();
                (
                    StatusCode::OK,
                    Json(proto_to_rest_json(&pb::RealmPage {
                        items,
                        next_cursor: None,
                    })),
                )
                    .into_response()
            }
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    }
}

/// The `405` of a disabled realm route, after the admin token and
/// `hearth.realm.admin` checks (#623): a caller without a token gets `401`,
/// and one without the permission gets `403`, never the method answer.
fn realm_route_disabled(state: &AppState, headers: &HeaderMap) -> Response {
    let auth = match extract_admin_auth(headers, state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(serde_json::json!({
            "error": "method_not_allowed",
            "message": crate::protocol::admin_auth::REALMS_ARE_YAML_MANAGED
        })),
    )
        .into_response()
}

/// Admin: create realm — disabled; realms are managed via `hearth.yaml`.
async fn admin_create_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers)
}

/// Admin: get realm by ID.
async fn admin_get_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };

    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)) {
        Ok(r) => r,
        Err(e) => return e,
    };

    match state.identity.get_realm(&realm_id) {
        Ok(Some(realm)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&realm))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: update realm — disabled; realms are managed via `hearth.yaml`.
async fn admin_update_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(_id): Path<String>,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers)
}

/// Admin: delete realm by ID.
///
/// Only allows permanent deletion of realms with `Archived` status.
/// Active or Suspended realms must first be removed from `hearth.yaml`
/// and the server restarted (which archives them via reconciliation).
async fn admin_delete_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };

    let tid = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)) {
        Ok(r) => r,
        Err(e) => return e,
    };

    // The archival gate lives in `delete_realm`, so every adapter gets it
    // (audit 2026-08-28 §4.20#10). This handler only distinguishes "no such
    // realm" from a realm it may not delete, and lets the engine decide the
    // latter.
    match state.identity.get_realm(&tid) {
        Ok(Some(_)) => {
            match state.identity.delete_realm(&tid) {
                Ok(()) => {
                    // Scoped to the SYSTEM realm: appending under the realm
                    // that was just deleted would re-create `audit:*` keys in
                    // a key space the cascade must leave empty (§4.9#1).
                    crate::protocol::audit_log::record(
                        state.audit.as_ref(),
                        &CreateAuditEvent {
                            realm_id: crate::identity::keys::system_realm_id(),
                            actor: auth.user_id.as_uuid().to_string(),
                            action: crate::audit::AuditAction::RealmDeleted,
                            resource_type: "realm".to_string(),
                            resource_id: realm_uuid.to_string(),
                            metadata: Some(serde_json::json!({"via": "admin_api"})),
                        },
                    );
                    StatusCode::NO_CONTENT.into_response()
                }
                Err(e) => identity_error_to_response(&e).into_response(),
            }
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: suspend a realm — the incident-response freeze control.
///
/// `POST /admin/realms/{id}/suspend`. Every token of the realm stops
/// validating, its sessions are revoked, and no new session starts until
/// `POST /admin/realms/{id}/unsuspend`. See [`admin_set_realm_suspended`].
async fn admin_suspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, true)
}

/// Admin: reinstate a suspended realm.
///
/// `POST /admin/realms/{id}/unsuspend`. See [`admin_set_realm_suspended`].
async fn admin_unsuspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, false)
}

/// Shared body of the suspend / unsuspend routes.
///
/// Gate: a **system-realm** admin holding `hearth.realm.admin` (or
/// `hearth.admin`), subject to the target realm's cross-realm trust policy
/// like every other `/admin/realms/{id}/*` crossing. A tenant admin may not
/// freeze or thaw even its own realm. The engine refuses the system realm
/// (`403`) and an archived or deleting realm (`409`), and audits the
/// transition in the target realm with the actor and old/new status.
fn admin_set_realm_suspended(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    suspended: bool,
) -> Response {
    let auth = match extract_admin_auth(headers, state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if !crate::identity::keys::is_system_realm(&auth.realm_id) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "forbidden",
                "error_description": "only a system-realm admin may suspend or unsuspend a realm"
            })),
        )
            .into_response();
    }
    let target = match parse_realm_id(id) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let target = match scoped_realm(state, &auth, target) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(serde_json::json!({
            "via": "admin_api",
            "operation": if suspended { "suspend" } else { "unsuspend" },
        })),
    };
    match state
        .identity
        .set_realm_suspended(&target, suspended, &audit_ctx)
    {
        Ok((_, realm)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&realm))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Body of `PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`.
///
/// Each entry is an action-type string; an unrecognised one is refused with
/// `400` by the handler, so the entries stay untyped here.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchUserRequiredActionsBody {
    /// Actions to add.
    #[serde(default)]
    add: Vec<serde_json::Value>,
    /// Actions to remove.
    #[serde(default)]
    remove: Vec<serde_json::Value>,
}

/// Admin: PATCH required-actions for a specific user in a realm (HEA-807).
///
/// `PATCH /admin/realms/{realm_id}/users/{user_id}/required-actions`
///
/// Body: `{ "add": ["VERIFY_EMAIL"], "remove": [] }`
///
/// Validates action strings against the v1 allowlist, adds/removes from the
/// user's list atomically, emits one audit event per modified action, and
/// returns the updated user JSON.
#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
async fn admin_patch_user_required_actions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((realm_id_str, user_id_str)): Path<(String, String)>,
    Json(body): Json<PatchUserRequiredActionsBody>,
) -> impl IntoResponse {
    use crate::audit::AuditAction;
    use crate::identity::{RequiredAction, UpdateUserRequest};

    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match realm_id_str.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };
    // Route through the shared BOLA guard rather than a hand-rolled equality
    // check. The hand-rolled copy that stood here omitted `scoped_realm`'s
    // nil-UUID branch, so the system operator was refused an operation every
    // other `/admin/realms/{id}/*` handler grants them (audit 2026-08-28 §4.1#6).
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let user_uuid: uuid::Uuid = match user_id_str.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user ID"})),
            )
                .into_response()
        }
    };
    let uid = UserId::new(user_uuid);
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &realm_id, &uid) {
        return e.into_response();
    }

    // Parse and validate action string arrays from the request body.
    let parse_actions =
        |arr: &[serde_json::Value]| -> Result<Vec<RequiredAction>, axum::response::Response> {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                match serde_json::from_value::<RequiredAction>(v.clone()) {
                    Ok(a) => out.push(a),
                    Err(_) => {
                        let s = v.as_str().unwrap_or("(non-string)");
                        return Err((
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({"error": format!("unknown action type: {s}")})),
                        )
                            .into_response());
                    }
                }
            }
            Ok(out)
        };

    let add_actions = match parse_actions(&body.add) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let remove_actions = match parse_actions(&body.remove) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let user = match state.identity.get_user(&realm_id, &uid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "user not found"})),
            )
                .into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let mut actions: Vec<RequiredAction> = user.required_actions().to_vec();
    for a in &add_actions {
        if !actions.contains(a) {
            actions.push(*a);
        }
    }
    actions.retain(|a| !remove_actions.contains(a));

    let updated = match state.identity.update_user(
        &realm_id,
        &uid,
        &UpdateUserRequest {
            required_actions: Some(actions),
            ..Default::default()
        },
    ) {
        Ok(u) => u,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let admin_id = auth.user_id.as_uuid().to_string();
    for a in &add_actions {
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: admin_id.clone(),
                action: AuditAction::RequiredActionAssigned,
                resource_type: "user".to_string(),
                resource_id: uid.as_uuid().to_string(),
                metadata: Some(serde_json::json!({
                    "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                    "admin_id": admin_id,
                    "via": "admin_api",
                })),
            },
        );
    }
    for a in &remove_actions {
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: admin_id.clone(),
                action: AuditAction::RequiredActionRemoved,
                resource_type: "user".to_string(),
                resource_id: uid.as_uuid().to_string(),
                metadata: Some(serde_json::json!({
                    "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                    "admin_id": admin_id,
                    "via": "admin_api",
                })),
            },
        );
    }

    (
        StatusCode::OK,
        Json(proto_to_rest_json(&pb::User::from(&updated))),
    )
        .into_response()
}

/// Admin: PATCH realm config — sets `default_required_actions` (HEA-807).
///
/// `PATCH /admin/realms/{realm_id}/config`
///
/// Body: `{ "default_required_actions": ["VERIFY_EMAIL"] }`
///
/// Replaces the realm's default required-actions list. Only affects users
/// created after this call. Unknown action strings return 400.
///
/// Optional fields applied only when present: `mfa_methods`, `email_otp_expiry_seconds`,
/// `email_otp_max_attempts`,
/// and `dcr_policy` (`"disabled"`/`"open"`/`"authenticated"`/`null`) — the
/// Dynamic Client Registration policy for `POST /register`.
#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
async fn admin_patch_realm_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    use crate::identity::{RequiredAction, UpdateRealmRequest};

    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_uuid: uuid::Uuid = match realm_id_str.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm ID"})),
            )
                .into_response()
        }
    };
    // Same shared BOLA guard as every other `/admin/realms/{id}/*` handler; see
    // the note on `admin_patch_user_required_actions` (audit 2026-08-28 §4.1#6).
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // Audit §4.13#6: an unrecognised key used to be dropped on the floor and
    // the request answered `200`, so a misspelled `defualt_required_actions`
    // looked applied and was not. Refuse it instead.
    const KNOWN_KEYS: &[&str] = &[
        "default_required_actions",
        "mfa_methods",
        "email_otp_expiry_seconds",
        "email_otp_max_attempts",
        "dcr_policy",
    ];
    if let Some(obj) = body.as_object() {
        if let Some(unknown) = obj.keys().find(|k| !KNOWN_KEYS.contains(&k.as_str())) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!(
                        "unknown field `{unknown}`; expected one of: {}",
                        KNOWN_KEYS.join(", ")
                    )
                })),
            )
                .into_response();
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "body must be a JSON object"})),
        )
            .into_response();
    }

    // Audit §4.13#6: absent means "leave unchanged". `body["…"].as_array()`
    // yielded `None` for both an absent key and an explicit `[]`, and the
    // `unwrap_or_default()` collapsed them — so a PATCH that only set
    // `mfa_methods` cleared the realm's default required actions.
    let action_strs: Option<Vec<serde_json::Value>> = match body.get("default_required_actions") {
        None => None,
        Some(serde_json::Value::Array(a)) => Some(a.clone()),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "default_required_actions must be an array of action-type strings"
                })),
            )
                .into_response();
        }
    };

    let mut actions: Option<Vec<RequiredAction>> = None;
    if let Some(strs) = action_strs {
        let mut parsed = Vec::with_capacity(strs.len());
        for v in strs {
            match serde_json::from_value::<RequiredAction>(v.clone()) {
                Ok(a) => parsed.push(a),
                Err(_) => {
                    let s = v.as_str().unwrap_or("(non-string)");
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": format!("unknown action type: {s}")})),
                    )
                        .into_response();
                }
            }
        }
        actions = Some(parsed);
    }

    let realm = match state.identity.get_realm(&realm_id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm not found"})),
            )
                .into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let mut config = realm.config().clone();
    if let Some(actions) = actions {
        config.default_required_actions = actions;
    }

    // Optional fields: apply only when present in the JSON body.
    match body.get("mfa_methods") {
        // Absent or `null` leaves the list unchanged, as it always has.
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(methods)) => {
            // A non-string entry used to be silently dropped; refuse it so the
            // stored list is exactly what the operator sent.
            let mut strs: Vec<String> = Vec::with_capacity(methods.len());
            for v in methods {
                let Some(s) = v.as_str() else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "mfa_methods must be an array of strings"
                        })),
                    )
                        .into_response();
                };
                strs.push(s.to_string());
            }
            // The same rule the YAML validator applies: known names only.
            if let Err(reason) = crate::config::check_mfa_methods(&strs) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": reason })),
                )
                    .into_response();
            }
            config.mfa_methods = if strs.is_empty() { None } else { Some(strs) };
        }
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "mfa_methods must be an array of strings"})),
            )
                .into_response();
        }
    }
    if let Some(v) = body["email_otp_expiry_seconds"].as_u64() {
        config.email_otp_expiry_seconds = Some(v);
    }
    if let Some(v) = body["email_otp_max_attempts"].as_u64() {
        #[allow(clippy::cast_possible_truncation)]
        {
            config.email_otp_max_attempts = Some(v as u32);
        }
    }
    if let Some(v) = body.get("dcr_policy") {
        use crate::identity::DcrPolicy;
        if v.is_null() {
            config.dcr_policy = None;
        } else if let Some(s) = v.as_str() {
            match s {
                "disabled" => config.dcr_policy = Some(DcrPolicy::Disabled),
                "open" => config.dcr_policy = Some(DcrPolicy::Open),
                "authenticated" => config.dcr_policy = Some(DcrPolicy::Authenticated),
                other => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": format!("unknown dcr_policy value {other:?}; expected \"disabled\", \"open\", \"authenticated\", or null")
                        })),
                    )
                        .into_response();
                }
            }
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "dcr_policy must be a string or null"
                })),
            )
                .into_response();
        }
    }

    match state.identity.update_realm(
        &realm_id,
        &UpdateRealmRequest {
            config: Some(config),
            ..Default::default()
        },
    ) {
        Ok(updated) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::Realm::from(&updated))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Reads the optional `grace_period_secs` query parameter for a signing-key
/// rotation. Absent means 0 — revoke.
///
/// # Errors
///
/// Returns a `400` response when the parameter is present but is not a
/// non-negative integer. Failing here rather than falling back to a default
/// keeps the operator's intent explicit: a typo must not silently grant a
/// window during an incident.
fn parse_grace_period_secs(query: Option<&str>) -> Result<u64, Response> {
    let Some(query) = query else {
        return Ok(0);
    };
    let Some(raw) = query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == "grace_period_secs").then_some(value)
    }) else {
        return Ok(0);
    };
    raw.parse::<u64>().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "grace_period_secs must be a non-negative integer number of seconds"
            })),
        )
            .into_response()
    })
}

/// Admin: rotate the Ed25519 signing key for a realm.
///
/// Generates a new key, promotes it to the active key, and **revokes every
/// retired key for the realm**. Credentials signed with the old key stop
/// validating immediately, which is what makes this endpoint a usable remedy
/// for a leaked key (audit 2026-08-28 B9).
///
/// A planned rotation — routine key hygiene rather than an incident — can keep
/// existing sessions alive by opting into a grace window:
/// `?grace_period_secs=86400`. During that window a token signed with the
/// retired key still validates. **Do not use it after a compromise:** the
/// window protects whoever holds the leaked key just as faithfully.
///
/// Omitting the parameter revokes. `grace_period_secs=0` is the same thing
/// said explicitly.
async fn admin_rotate_realm_signing_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    let _ = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    // Default 0 — revoke. An operator opts into a grace window explicitly,
    // after authentication, so a malformed value cannot probe the endpoint.
    let grace_period_secs = match parse_grace_period_secs(query.as_deref()) {
        Ok(secs) => secs,
        Err(response) => return response,
    };

    match state
        .identity
        .rotate_realm_signing_key(&realm_id, grace_period_secs)
    {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &crate::audit::CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(
                        serde_json::json!({"action": "rotate_signing_key", "grace_period_secs": grace_period_secs}),
                    ),
                },
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "message": "signing key rotated",
                    "grace_period_secs": grace_period_secs
                })),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Realm branding & email-template admin API
// ---------------------------------------------------------------------------

/// Request body for `PATCH /realms/{id}/branding`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRealmBrandingRequest {
    #[serde(default)]
    logo_url: Option<String>,
    #[serde(default)]
    primary_color: Option<String>,
    /// Email-level branding (accent_color, support_email, custom_footer_text).
    #[serde(default)]
    email_branding: Option<EmailBranding>,
}

/// Response body for `GET /realms/{id}/branding`.
#[derive(Debug, Serialize)]
struct RealmBrandingResponse {
    logo_url: Option<String>,
    primary_color: Option<String>,
    email_branding: Option<EmailBranding>,
}

/// `GET /realms/{id}/branding` — return current per-realm branding settings.
async fn admin_get_realm_branding(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let cfg = realm.config();
    (
        StatusCode::OK,
        Json(RealmBrandingResponse {
            logo_url: cfg.logo_url.clone(),
            primary_color: cfg.primary_color.clone(),
            email_branding: cfg.email_branding.clone(),
        }),
    )
        .into_response()
}

/// `PATCH /realms/{id}/branding` — update per-realm branding settings.
///
/// Only fields present in the request body are updated; omitted fields are
/// left unchanged. Use `null` to clear a previously-set value.
async fn admin_patch_realm_branding(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PatchRealmBrandingRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    // Validate hex color format if provided.
    if let Some(color) = body.primary_color.as_deref() {
        if !color.starts_with('#') || (color.len() != 4 && color.len() != 7) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_color",
                    "message": "primary_color must be a CSS hex color (#RGB or #RRGGBB)"
                })),
            )
                .into_response();
        }
    }

    let mut new_config = realm.config().clone();
    // Merge: explicit `Some` overwrites; `None` in request body clears.
    // The PATCH semantics here treat the request as a partial update where
    // serde's `#[serde(default)]` delivers `None` for absent fields — so
    // we only overwrite when the caller explicitly sent the field.
    // Use JSON `null` to explicitly clear a field.
    if body.logo_url.is_some() {
        new_config.logo_url = body.logo_url;
    }
    if body.primary_color.is_some() {
        new_config.primary_color = body.primary_color;
    }
    if body.email_branding.is_some() {
        new_config.email_branding = body.email_branding;
    }

    match state.identity.update_realm(
        &realm_id,
        &UpdateRealmRequest {
            config: Some(new_config),
            ..UpdateRealmRequest::default()
        },
    ) {
        Ok(updated) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(serde_json::json!({"via": "admin_api", "op": "patch_branding"})),
                },
            );
            let cfg = updated.config();
            (
                StatusCode::OK,
                Json(RealmBrandingResponse {
                    logo_url: cfg.logo_url.clone(),
                    primary_color: cfg.primary_color.clone(),
                    email_branding: cfg.email_branding.clone(),
                }),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// `GET /realms/{id}/email-templates` — list all stored template overrides.
async fn admin_list_realm_email_templates(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    (StatusCode::OK, Json(realm.config().email_templates.clone())).into_response()
}

/// `GET /realms/{id}/email-templates/{kind}` — get a single stored template.
async fn admin_get_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match realm.config().email_templates.get(&kind) {
        Some(tmpl) => (StatusCode::OK, Json(tmpl.clone())).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "template not found"})),
        )
            .into_response(),
    }
}

/// `PUT /realms/{id}/email-templates/{kind}` — upsert a stored template.
///
/// Validates that all `{{placeholder}}` tokens in the body are in the
/// allowlist for the given template kind before persisting.
async fn admin_put_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
    Json(body): Json<LocalizedEmailTemplate>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };

    // Validate template kind and placeholders in all body fields.
    let fields_to_validate: Vec<(&str, &str)> = {
        let mut v = Vec::new();
        if let Some(ref s) = body.default.subject {
            v.push(("default.subject", s.as_str()));
        }
        if let Some(ref s) = body.default.html_body {
            v.push(("default.html_body", s.as_str()));
        }
        if let Some(ref s) = body.default.text_body {
            v.push(("default.text_body", s.as_str()));
        }
        for (locale, lb) in &body.locales {
            if let Some(ref s) = lb.subject {
                v.push((locale.as_str(), s.as_str()));
            }
            if let Some(ref s) = lb.html_body {
                v.push((locale.as_str(), s.as_str()));
            }
            if let Some(ref s) = lb.text_body {
                v.push((locale.as_str(), s.as_str()));
            }
        }
        v
    };

    for (_field, text) in &fields_to_validate {
        if let Err(e) = validate_email_template(&kind, text) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_template",
                    "message": format!("{e}")
                })),
            )
                .into_response();
        }
    }

    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut new_config = realm.config().clone();
    new_config.email_templates.insert(kind.clone(), body);

    match state.identity.update_realm(
        &realm_id,
        &UpdateRealmRequest {
            config: Some(new_config),
            ..UpdateRealmRequest::default()
        },
    ) {
        Ok(updated) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(
                        serde_json::json!({"via": "admin_api", "op": "put_email_template", "kind": kind}),
                    ),
                },
            );
            match updated.config().email_templates.get(&kind) {
                Some(tmpl) => (StatusCode::OK, Json(tmpl.clone())).into_response(),
                None => StatusCode::NO_CONTENT.into_response(),
            }
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// `DELETE /realms/{id}/email-templates/{kind}` — remove a stored template override.
async fn admin_delete_realm_email_template(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, kind)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match parse_realm_id(&id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm_id = match scoped_realm(&state, &auth, realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let realm = match require_realm(&state, &realm_id) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if !realm.config().email_templates.contains_key(&kind) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "template not found"})),
        )
            .into_response();
    }
    let mut new_config = realm.config().clone();
    new_config.email_templates.remove(&kind);

    match state.identity.update_realm(
        &realm_id,
        &UpdateRealmRequest {
            config: Some(new_config),
            ..UpdateRealmRequest::default()
        },
    ) {
        Ok(_) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::RealmUpdated,
                    resource_type: "realm".to_string(),
                    resource_id: realm_id.as_uuid().to_string(),
                    metadata: Some(
                        serde_json::json!({"via": "admin_api", "op": "delete_email_template", "kind": kind}),
                    ),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: list clients (paginated).
async fn admin_list_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    match state
        .identity
        .list_clients(&auth.realm_id, &params.as_page_request())
    {
        Ok(page) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&client_page_to_proto(&page))),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: register a new client.
async fn admin_register_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    // `jwks`, `jwks_uri` and `dpop_bound_access_tokens` ride beside the proto
    // fields, so an operator can register a `private_key_jwt` or DPoP-bound
    // client over REST.
    let request = match super::oauth::admin_registration_request(body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    match state.identity.register_client(&auth.realm_id, &request) {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientRegistered,
                    resource_type: "client".to_string(),
                    resource_id: client.client_id().as_uuid().to_string(),
                    metadata: Some(serde_json::json!({"via": "admin_api"})),
                },
            );
            (
                StatusCode::CREATED,
                Json(super::oauth::admin_created_client_json(&client, &request)),
            )
                .into_response()
        }
        Err(e) => super::oauth::admin_client_error(&e),
    }
}

/// Admin: regenerate a confidential client's secret
/// (`POST /admin/applications/{id}/regenerate-secret`).
///
/// Answers `200` with the client record and the new `client_secret`, the
/// only time it is returned; the old secret stops authenticating at once.
/// Audited with the acting admin. `400` for a public client, `404` for an
/// unknown client.
async fn admin_regenerate_client_secret(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }
    let Ok(client_uuid) = id.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid client ID"})),
        )
            .into_response();
    };
    match crate::protocol::client_admin::regenerate_client_secret(
        state.identity.as_ref(),
        state.audit.as_ref(),
        &auth.realm_id,
        &auth.user_id,
        &ClientId::new(client_uuid),
        "admin_api",
    ) {
        Ok(record) => (StatusCode::OK, Json(proto_to_rest_json(&record))).into_response(),
        Err(e) => super::oauth::admin_client_error(&e),
    }
}

/// Admin: get client by ID.
async fn admin_get_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    match state
        .identity
        .get_client(&auth.realm_id, &ClientId::new(client_uuid))
    {
        Ok(Some(client)) => (
            StatusCode::OK,
            Json(proto_to_rest_json(&pb::OAuthClient::from(&client))),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// JSON body for `PATCH /admin/applications/{id}`.
///
/// Extends the proto `UpdateClientRequest` with logout URI fields that are
/// not (yet) in the proto schema.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AdminUpdateClientBody {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    /// Back-channel logout URI. `null` clears it; omit to leave unchanged.
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    backchannel_logout_uri: Option<Option<String>>,
    /// Front-channel logout URI. `null` clears it; omit to leave unchanged.
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    frontchannel_logout_uri: Option<Option<String>>,
    /// Replaces the allowed post-logout redirect URI list.
    post_logout_redirect_uris: Option<Vec<String>>,
    /// Whether user consent is required for this client. `true` for
    /// third-party apps; `false` for trusted first-party clients.
    require_consent: Option<bool>,
    /// Access-token authorization mode. `null`/omitted leaves unchanged.
    access_token_authorization: Option<String>,
    /// Per-client MFA requirement. `true` forces MFA enrollment for all users
    /// of this client. `null`/omitted leaves unchanged.
    #[serde(default)]
    mfa_required: Option<bool>,
    /// Replaces the CORS allowed origins list. `null`/omitted leaves unchanged;
    /// `[]` clears all CORS origins.
    cors_origins: Option<Vec<String>>,
    /// Trust level for this client: `"first_party"` or `"third_party"`.
    /// Omit to leave unchanged.
    trust_level: Option<String>,
    /// Base64url-encoded Ed25519 public key (32 bytes) used to verify this
    /// client's signed assertions — RFC 7523 `private_key_jwt` client
    /// authentication and the `urn:ietf:params:oauth:grant-type:jwt-bearer`
    /// grant. `null` clears it; omit to leave unchanged.
    ///
    /// 22.15 (audit 2026-08-28 §4.22#7): the engine has read this key since
    /// those features shipped, and `UpdateClientRequest` has carried the field
    /// all along, but no protocol surface ever set it — every caller passed
    /// `None`. Discovery advertised `private_key_jwt` against a key an operator
    /// had no way to install.
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    assertion_public_key: Option<Option<String>>,
    /// ID-token signing algorithm: `"RS256"` or `"EdDSA"` (task 26.55).
    /// Omit to leave unchanged; the engine refuses any other value. Without
    /// this field the body silently dropped the key and answered `200`.
    id_token_signed_response_alg: Option<String>,
    /// The client's public JWK Set (RFC 7517): an object, or a JSON string
    /// holding one. `null` clears it; omit to leave unchanged. Validated by
    /// the engine (public signing keys only).
    #[serde(default, deserialize_with = "deserialize_nullable_jwks")]
    jwks: Option<Option<String>>,
    /// RFC 9449 §5.2 `dpop_bound_access_tokens`: `true` makes every token
    /// request from this client need a DPoP proof. Omit to leave unchanged.
    dpop_bound_access_tokens: Option<bool>,
    /// #780: `false` lets this confidential client send an authorization
    /// request without PKCE. Omit to leave unchanged; the engine refuses
    /// `false` for a public client.
    require_pkce: Option<bool>,
}

/// Deserializes `jwks` for [`AdminUpdateClientBody`]: absent → `None`,
/// `null` → `Some(None)`, an object or a string → `Some(Some(json))`.
fn deserialize_nullable_jwks<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    use serde::Deserialize;
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(Some(None)),
        serde_json::Value::String(s) => Ok(Some(Some(s))),
        object @ serde_json::Value::Object(_) => Ok(Some(Some(object.to_string()))),
        _ => Err(D::Error::custom("jwks must be a JSON Web Key Set object")),
    }
}

/// Deserializes an optional nullable string field.
///
/// - Field absent → `None` (leave unchanged)
/// - `null` → `Some(None)` (clear the field)
/// - `"uri"` → `Some(Some("uri"))` (set to value)
fn deserialize_nullable_string<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    // `Option::<Option<String>>::deserialize` does NOT distinguish the two:
    // serde collapses an explicit `null` to the outer `None`, which is the
    // same value an ABSENT field produces, so `null` silently meant "leave
    // unchanged" instead of "clear". `#[serde(default)]` supplies `None` when
    // the field is absent, and this function runs only when it is present, so
    // wrapping one level here is what makes `null` reach the engine as
    // `Some(None)`.
    Ok(Some(Option::<String>::deserialize(d)?))
}

/// Admin: update client by ID.
async fn admin_update_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AdminUpdateClientBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    use crate::identity::oidc::{AccessTokenAuthorization, ClientTrustLevel};
    let access_token_authorization = body.access_token_authorization.as_deref().map(|s| match s {
        "introspection" => AccessTokenAuthorization::Introspection,
        "decision" => AccessTokenAuthorization::Decision,
        _ => AccessTokenAuthorization::Embedded,
    });
    let trust_level = body.trust_level.as_deref().map(|s| match s {
        "first_party" => ClientTrustLevel::FirstParty,
        _ => ClientTrustLevel::ThirdParty,
    });
    let request = crate::identity::UpdateClientRequest {
        client_name: body.client_name,
        redirect_uris: if body.redirect_uris.is_empty() {
            None
        } else {
            Some(body.redirect_uris)
        },
        grant_types: if body.grant_types.is_empty() {
            None
        } else {
            Some(body.grant_types)
        },
        backchannel_logout_uri: body.backchannel_logout_uri,
        frontchannel_logout_uri: body.frontchannel_logout_uri,
        post_logout_redirect_uris: body.post_logout_redirect_uris,
        require_consent: body.require_consent,
        access_token_authorization,
        trust_level,
        mfa_required: body.mfa_required.map(Some), // mfa-resolver-ok: a write
        cors_origins: body.cors_origins,
        // 22.15: the operator surface for `private_key_jwt` / `jwt-bearer`.
        // `update_client_inner` validates the base64url decode and the 32-byte
        // Ed25519 length before it writes.
        assertion_public_key: body.assertion_public_key,
        // Validated (RS256 | EdDSA) by `update_client_inner`, which also
        // provisions the realm's RSA ID-token key on a switch to RS256.
        id_token_signed_response_alg: body.id_token_signed_response_alg,
        // Validated by `update_client_inner` (public signing keys only).
        jwks: body.jwks,
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
        // Validated by `update_client_inner` (`false` only for a confidential
        // client).
        require_pkce: body.require_pkce,
        ..Default::default()
    };

    match state
        .identity
        .update_client(&auth.realm_id, &ClientId::new(client_uuid), &request)
    {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientUpdated,
                    resource_type: "client".to_string(),
                    resource_id: client_uuid.to_string(),
                    metadata: Some(serde_json::json!({"via": "admin_api"})),
                },
            );
            (
                StatusCode::OK,
                Json(proto_to_rest_json(&pb::OAuthClient::from(&client))),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// Admin: delete client by ID.
async fn admin_delete_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let client_uuid: uuid::Uuid = match id.parse() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid client ID"})),
            )
                .into_response()
        }
    };

    match state
        .identity
        .delete_client(&auth.realm_id, &ClientId::new(client_uuid))
    {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientDeleted,
                    resource_type: "client".to_string(),
                    resource_id: client_uuid.to_string(),
                    metadata: Some(serde_json::json!({"via": "admin_api"})),
                },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

// === Audit Endpoint ===

/// Query params for `GET /admin/audit`.
#[derive(Debug, Deserialize)]
struct AuditQueryParams {
    /// Filter by actor UUID (as string).
    actor: Option<String>,
    /// Filter by action name (e.g. `user_created`).
    action: Option<String>,
    /// Start of time window (inclusive, Unix micros).
    start_time: Option<i64>,
    /// End of time window (exclusive, Unix micros).
    end_time: Option<i64>,
    /// Maximum number of events to return (default 50).
    limit: Option<usize>,
}

/// `GET /admin/audit` — queries the audit log.
async fn admin_list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<AuditQueryParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    // A reversed window (`start_time > end_time`) builds a reversed storage
    // scan window, which used to abort the whole process (audit §4.9#7).
    // Refuse it here so the caller learns why. Equal bounds are legal and
    // select nothing.
    if let (Some(start), Some(end)) = (params.start_time, params.end_time) {
        if start > end {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "start_time must not be greater than end_time"
                })),
            )
                .into_response();
        }
    }

    let action = params
        .action
        .as_deref()
        .and_then(|s| s.parse::<crate::audit::AuditAction>().ok());

    let query = crate::audit::AuditQuery {
        realm_id: auth.realm_id.clone(),
        start_time: params.start_time.map(crate::core::Timestamp::from_micros),
        end_time: params.end_time.map(crate::core::Timestamp::from_micros),
        actor: params.actor,
        action,
        limit: Some(params.limit.unwrap_or(50).min(200)),
        agent_id: None,
        tool: None,
    };

    // With no start time, the page holds the newest events, newest first,
    // and reads only recent time windows (#644). A start time keeps the
    // forward order, so a client can read the log page by page.
    let result = if query.start_time.is_none() {
        state.audit.recent(&query)
    } else {
        state.audit.query(&query)
    };
    match result {
        Ok(events) => (
            StatusCode::OK,
            Json(serde_json::json!({ "events": events })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "audit query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "audit query failed"})),
            )
                .into_response()
        }
    }
}

// === OAuth Consent (self-service + admin) ===

/// `GET /oauth/consents` — lists the current user's consents.
async fn admin_list_user_consents(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(user_id_str): axum::extract::Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid);
    // Absent parent ⇒ 404, not an empty 200 (audit 2026-08-28 §4.1#10).
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    match state
        .identity
        .list_consents_by_user(&auth.realm_id, &user_id)
    {
        Ok(entries) => {
            let body = serde_json::json!({
                "items": entries.iter().map(|e| serde_json::json!({
                    "client_id": e.record.client_id.as_uuid().to_string(),
                    "client_name": e.client_name,
                    "client_logo_url": e.client_logo_url,
                    "scopes": e.record.granted_scopes,
                    "granted_at": e.record.granted_at.as_micros(),
                    "updated_at": e.record.updated_at.as_micros(),
                })).collect::<Vec<_>>(),
            });
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// `DELETE /admin/users/{id}/consents/{client_id}` — admin revoke on
/// behalf of a user.
async fn admin_revoke_user_consent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path((user_id_str, client_id_str)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid_u) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let Ok(uuid_c) = client_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid client_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid_u);
    let client_id = crate::core::ClientId::new(uuid_c);
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &user_id) {
        return e.into_response();
    }
    // The engine writes one `ClientConsentRevoked` per deleted row, naming
    // the admin as the actor.
    match state.identity.revoke_consent(
        &auth.realm_id,
        &user_id,
        &client_id,
        &crate::audit::Actor::User(auth.user_id.clone()),
    ) {
        Ok(_) => (StatusCode::NO_CONTENT, ()).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
/// Response body for effective-permissions endpoints.
#[derive(Debug, serde::Serialize)]
struct MePermissionsResponse {
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    scope: Option<String>,
}

/// `GET /admin/users/{id}/effective-permissions` — resolves the effective
/// roles, groups, and permissions for a given user in the admin's realm.
///
/// Accepts optional `org_id` and `scope` query parameters. Returns the
/// same response shape as `GET /v1/me/permissions` but scoped to an
/// arbitrary user (admin-only).
async fn admin_get_user_effective_permissions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Path(user_id_str): axum::extract::Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = UserId::new(uuid);

    // Precheck: the target user must exist in the admin's realm.
    match state.identity.get_user(&auth.realm_id, &user_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "not found"})),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    }

    let org_id = match params.get("org_id") {
        Some(s) => {
            let stripped = s.strip_prefix("org_").unwrap_or(s);
            match uuid::Uuid::parse_str(stripped) {
                Ok(u) => Some(crate::core::OrganizationId::new(u)),
                Err(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid org_id"})),
                    )
                        .into_response();
                }
            }
        }
        None => None,
    };
    // A suspended or archived organisation grants nothing, here as in tokens
    // and `/v1/me/permissions` (the removed gRPC twin applied this; REST did
    // not).
    let org_id = state.identity.active_org_context(&auth.realm_id, org_id);
    let scope = params.get("scope").cloned();

    let resolved = match state.rbac.resolve_permissions(
        &user_id,
        &auth.realm_id,
        org_id.as_ref(),
        scope.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => return rbac_error_to_response(&e).into_response(),
    };

    (
        StatusCode::OK,
        Json(MePermissionsResponse {
            roles: resolved.roles,
            groups: resolved.groups,
            permissions: resolved
                .permissions
                .into_iter()
                .map(|p| p.into_string())
                .collect(),
            scope,
        }),
    )
        .into_response()
}

// === Dev Bootstrap Endpoint ===

/// Generates a random 32-character alphanumeric password using the OS CSPRNG.
/// `GET /dev/probe-user?realm_id={uuid}&email={email}` — dev-mode-only storage
/// latency probe for the tier-miss load sweep (C8, HEA-1876).
///
/// Performs a hot-tier-aware indexed user lookup (`get_user_by_email`) and
/// returns 200 OK whether or not the user exists. No bearer token is required;
/// the route is unregistered in production so it cannot be fingerprinted or
/// reached in a non-dev deployment. The loopback-only bind constraint (enforced
/// at config validation) ensures only local processes can reach this endpoint.
#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_probe_user(
    State(state): State<Arc<AppState>>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let realm_str = match params.get("realm_id") {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing realm_id"})),
            )
                .into_response()
        }
    };
    let email = match params.get("email") {
        Some(s) => s,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing email"})),
            )
                .into_response()
        }
    };
    let realm_uuid = match realm_str.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm_id"})),
            )
                .into_response()
        }
    };
    let realm_id = crate::core::RealmId::new(realm_uuid);
    // Drive the same two-step indexed storage lookup that ROPC used, so the
    // hot-vs-cold tier split is visible in the latency distribution.
    let result = state.identity.get_user_by_email(&realm_id, email);
    // `user_id` lets the migration example scripts resolve a migrated user
    // without admin credentials for the migrated realm — admin bearer tokens
    // only validate under the realm in `X-Realm-ID`, so there is otherwise no
    // lookup path into an imported realm (HEA-2143). Purely additive: the C8
    // sweep reads only the status code.
    let user_id = result.ok().flatten().map(|u| u.id().as_uuid().to_string());
    // Return 200 regardless of found/not-found — the measurement is latency,
    // not correctness. A missing user (e.g. index > corpus_size) contributes
    // a fast cached-miss path, which is fine noise for the sweep.
    (
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "user_id": user_id})),
    )
        .into_response()
}

/// POST /dev/seed-session — creates a raw session record for the given user.
///
/// Dev-only: the route is registered only when the server runs with `--dev`.
/// Used by the load-test seed harness so `--sessions-frac > 0` can create real
/// session records without re-introducing ROPC (removed by HEA-1862, HEA-1907).
///
/// Required headers: `X-Realm-ID: <realm-uuid>`
/// Request body:  `{"user_id": "<user-uuid>"}`
/// Response body: `{"session_id": "<session-uuid>"}`
#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_seed_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedSessionRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    // A seeded user ran no ceremony. This dev-only endpoint already mints a
    // session with no authentication, so it states a proved second factor, as
    // bootstrap does; otherwise every realm that requires MFA refuses it.
    match state.identity.create_session(
        &realm_id,
        &user_id,
        &dev_session_context(crate::identity::MfaProof::Proved),
    ) {
        Ok(session) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"session_id": session.id().as_uuid().to_string()})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(super) struct DevSeedSessionRequest {
    user_id: String,
}

/// POST /dev/seed-token — creates a session and issues an access token for the given user.
///
/// Dev-only: the route is registered only when the server runs with `--dev`.
/// Used by the load-test harness to populate a live token corpus (seed step)
/// and to mint tokens dynamically during issuance + revoke journeys, without
/// re-introducing ROPC (removed by HEA-1862, fixed by HEA-1991).
///
/// Required headers: `X-Realm-ID: <realm-uuid>`
/// Request body:  `{"user_id": "<user-uuid>"}`
/// Response body: `{"access_token": "<jwt>"}`
#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_seed_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedTokenRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    // Same proof as `dev_seed_session`, for the same reason.
    let session = match state.identity.create_session(
        &realm_id,
        &user_id,
        &dev_session_context(crate::identity::MfaProof::Proved),
    ) {
        Ok(s) => s,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    match state
        .identity
        .issue_tokens(&realm_id, &user_id, session.id())
    {
        Ok(tokens) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"access_token": tokens.access_token()})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(super) struct DevSeedTokenRequest {
    user_id: String,
}

/// POST /dev/seed-password — sets a password credential on the given user.
///
/// Dev-only: the route is registered only when the server runs with `--dev`.
/// Used by the load-test seed harness to provision the login / KDF saturation
/// plane, which drives `POST /ui/realms/{realm}/login` (Argon2id `verify_password`)
/// against the seeded corpus. The plain admin `POST /admin/users` path has no way
/// to set a credential, so users would otherwise have no password to log in with
/// (HEA-1998). The password is applied via the same `set_password` primitive the
/// admin UI uses, so a subsequent login succeeds.
///
/// Because `set_password` revokes all of the user's existing sessions (A-42
/// credential-change revocation), the seeder MUST call this **before** minting
/// tokens/sessions for the user, or the read-plane corpus would be wiped.
///
/// Required headers: `X-Realm-ID: <realm-uuid>`
/// Request body:  `{"user_id": "<user-uuid>", "password": "<cleartext>"}`
/// Response: `204 No Content` on success.
#[cfg(feature = "dev-endpoints")]
pub(super) async fn dev_seed_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<DevSeedPasswordRequest>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let user_uuid = match body.user_id.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
    };
    let user_id = UserId::new(user_uuid);
    let password = crate::identity::CleartextPassword::new(body.password.as_bytes().to_vec());
    match state.identity.set_password(&realm_id, &user_id, &password) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "dev-endpoints")]
#[serde(deny_unknown_fields)]
pub(super) struct DevSeedPasswordRequest {
    user_id: String,
    password: FormSecret,
}

/// Seeds the system-realm admin (`admin@hearth.test`) the first time a dev
/// server is bootstrapped; see [`crate::protocol::dev_accounts::seed_system_admin`].
#[cfg(feature = "dev-endpoints")]
fn dev_seed_system_admin(state: &AppState) -> Option<(String, String)> {
    crate::protocol::dev_accounts::seed_system_admin(state.identity.as_ref(), state.rbac.as_ref())
}

/// The session context for a dev-endpoint session (bootstrap and the seed
/// endpoints): it records `proof`, the second factor the caller states.
#[cfg(feature = "dev-endpoints")]
fn dev_session_context(proof: crate::identity::MfaProof) -> crate::identity::SessionContext {
    crate::identity::SessionContext {
        mfa_proof: proof,
        ..Default::default()
    }
}

/// Issues a fresh access token for the reserved system-realm admin
/// (`admin@hearth.test`, nil-UUID realm) seeded by [`dev_seed_system_admin`].
///
/// The returned token carries the `realm.admin` permission set and is scoped to
/// the nil-UUID system realm, so it can manage **any** realm cross-realm — the
/// `scoped_realm` BOLA guard only permits cross-realm operations for a nil-realm
/// token. Bootstrap hands this back so SDK / integration consumers have a
/// credential that can actually perform cross-realm admin (e.g. rotate another
/// realm's signing key), which the dev-realm `access_token` cannot (HEA-2087).
///
/// Best-effort: logs on error and returns `None` rather than failing bootstrap.
/// Call [`dev_seed_system_admin`] first to guarantee the admin user exists.
///
/// The session records `proof`: what the authentication behind this bootstrap
/// call proved (the TOTP just activated, or the Bearer session's proof).
#[cfg(feature = "dev-endpoints")]
fn dev_system_admin_token(state: &AppState, proof: crate::identity::MfaProof) -> Option<String> {
    let sys = crate::identity::keys::system_realm_id();
    let admin = match state.identity.get_user_by_email(&sys, "admin@hearth.test") {
        Ok(Some(u)) => u,
        Ok(None) => {
            tracing::warn!("dev bootstrap: system admin missing; cannot mint system token");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin lookup failed");
            return None;
        }
    };
    let session = match state
        .identity
        .create_session(&sys, admin.id(), &dev_session_context(proof))
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin session creation failed");
            return None;
        }
    };
    match state.identity.issue_tokens(&sys, admin.id(), session.id()) {
        Ok(tokens) => Some(tokens.access_token().to_string()),
        Err(e) => {
            tracing::warn!(error = %e, "dev bootstrap: system admin token issuance failed");
            None
        }
    }
}

/// Builds the `quickstart` snippet returned by `POST /admin/bootstrap`.
///
/// Production-readiness task 26.27 (`https://github.com/hearth-auth/hearth/blob/4d9dda1f5b514891e90dadeffb03d1a026af4e51/reports/cold-first-run-2026-09-21.md`
/// C-7): the snippet used to hard-code `http://127.0.0.1:8420`, so an instance
/// bound to any other port handed the operator commands that could not run,
/// and it cited `docs/guides/getting-started.md` — the file is `.mdx`. The host
/// now comes from the request's `Host` header (the address the caller actually
/// reached); the literal is only a fallback for a request with no `Host`.
#[cfg(feature = "dev-endpoints")]
fn bootstrap_quickstart(headers: &HeaderMap, access_token: &str, realm_id: &str) -> String {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| !h.is_empty())
        .unwrap_or("127.0.0.1:8420");
    format!(
        r#"# 1. Register an OAuth application
curl -fsS -X POST http://{host}/clients \
  -H "Authorization: Bearer {access_token}" \
  -H "X-Realm-ID: {realm_id}" \
  -H "Content-Type: application/json" \
  -d '{{"client_name":"my-app","redirect_uris":["https://myapp.example.com/callback"]}}'

# 2. Full PKCE flow — see docs/guides/getting-started.mdx"#
    )
}

/// POST /admin/bootstrap — creates a realm, admin user, session, assigns
/// the admin role, and issues tokens. Returns everything needed for SDK tests.
///
/// Only available when `AppState.dev_mode` is `true` (i.e., `--dev` flag).
/// Returns 404 in production mode.
///
/// First call: creates the dev-realm and system admin; `admin_password` is
/// returned once in the response body. Subsequent calls (re-bootstrap) require
/// a valid Bearer token and do NOT change the existing admin password (HEA-1670).
#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
#[cfg(feature = "dev-endpoints")]
pub(super) async fn admin_bootstrap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !state.dev_mode {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response();
    }

    // Create realm — or refresh tokens if it already exists.
    // The dev-realm is persistent across server restarts; access tokens expire
    // in 15 minutes, so callers must be able to get fresh tokens without
    // wiping state. On DuplicateRealmName we look up the existing realm and
    // admin user, create a new session, and return fresh tokens as 200 OK.
    // Re-bootstrap requires an existing valid Bearer token (HEA-1670).
    let realm = match crate::protocol::dev_accounts::create_dev_realm(state.identity.as_ref()) {
        Ok(t) => t,
        Err(crate::identity::IdentityError::DuplicateRealmName) => {
            // Dev-realm already exists — this is a re-bootstrap. Require a
            // valid Bearer token issued during the first bootstrap (HEA-1670).
            let bearer = match super::auth::extract_bearer_token(&headers) {
                Ok(t) => t,
                Err(e) => return e.into_response(),
            };
            let existing = match state
                .identity
                .get_realm_by_name(crate::protocol::dev_accounts::DEV_REALM_NAME)
            {
                Ok(Some(r)) => r,
                Ok(None) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "dev-realm missing after duplicate signal"})),
                    )
                        .into_response();
                }
                Err(e) => return identity_error_to_response(&e).into_response(),
            };
            let rid = existing.id().clone();

            // Validate the Bearer token against the dev-realm to confirm the
            // caller completed the first bootstrap.
            let Ok(claims) = state.identity.validate_token(&rid, &bearer) else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid or expired token"})),
                )
                    .into_response();
            };
            // The new sessions carry what the Bearer token's session proved.
            let proof = claims
                .sid
                .parse::<crate::core::SessionId>()
                .ok()
                .and_then(|sid| state.identity.get_session(&rid, &sid).ok().flatten())
                .map_or(crate::identity::MfaProof::None, |s| s.mfa_proof());
            let mut totp_secret = String::new();

            // Reconciliation archives realms not in hearth.yaml. Re-activate
            // the dev-realm so create_session doesn't reject it as non-Active.
            if existing.status() != crate::identity::RealmStatus::Active {
                if let Err(e) = state.identity.update_realm(
                    &rid,
                    &crate::identity::UpdateRealmRequest {
                        status: Some(crate::identity::RealmStatus::Active),
                        ..Default::default()
                    },
                ) {
                    return identity_error_to_response(&e).into_response();
                }
            }

            let admin = match state
                .identity
                .get_user_by_email(&rid, crate::protocol::dev_accounts::DEV_REALM_ADMIN_EMAIL)
            {
                Ok(Some(u)) => u,
                Ok(None) => {
                    // User was deleted while dev-realm survived — re-create idempotently
                    // so callers never need to wipe data just to re-bootstrap.
                    let (new_uid, secret) =
                        match crate::protocol::dev_accounts::provision_dev_realm_admin(
                            state.identity.as_ref(),
                            state.rbac.as_ref(),
                            &rid,
                        ) {
                            Ok(created) => created,
                            Err(e) => return identity_error_to_response(&e).into_response(),
                        };
                    totp_secret = secret;
                    match state.identity.get_user(&rid, &new_uid) {
                        Ok(Some(u)) => u,
                        Ok(None) => {
                            return identity_error_to_response(
                                &crate::identity::IdentityError::UserNotFound,
                            )
                            .into_response()
                        }
                        Err(e) => return identity_error_to_response(&e).into_response(),
                    }
                }
                Err(e) => return identity_error_to_response(&e).into_response(),
            };
            let uid = admin.id().clone();
            let session =
                match state
                    .identity
                    .create_session(&rid, &uid, &dev_session_context(proof))
                {
                    Ok(s) => s,
                    Err(e) => return identity_error_to_response(&e).into_response(),
                };
            let tokens = match state.identity.issue_tokens(&rid, &uid, session.id()) {
                Ok(t) => t,
                Err(e) => return identity_error_to_response(&e).into_response(),
            };
            let rid_str = rid.as_uuid().to_string();
            let at_str = tokens.access_token().to_string();
            let qs = bootstrap_quickstart(&headers, &at_str, &rid_str);
            // Re-bootstrap: do not modify existing password (HEA-1670). Still
            // mint a fresh cross-realm system token (HEA-2087).
            let admin_totp_secret = dev_seed_system_admin(&state)
                .map(|(_, secret)| secret)
                .unwrap_or_default();
            let system_access_token = dev_system_admin_token(&state, proof).unwrap_or_default();
            return (
                StatusCode::OK,
                Json(pb::BootstrapResponse {
                    realm_id: rid_str,
                    user_id: uid.as_uuid().to_string(),
                    access_token: at_str,
                    refresh_token: tokens.refresh_token().to_string(),
                    quickstart: qs,
                    admin_password: String::new(),
                    system_access_token,
                    system_realm_id: crate::identity::keys::system_realm_id()
                        .as_uuid()
                        .to_string(),
                    totp_secret,
                    admin_totp_secret,
                }),
            )
                .into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let realm_id = realm.id().clone();

    // RBAC defaults, the admin user with its dev password, `realm.admin`
    // (before tokens are issued, so the token carries the admin permissions)
    // and a TOTP factor: every realm requires MFA by default, and activating
    // the factor proves it for the session below.
    let (user_id, totp_secret) = match crate::protocol::dev_accounts::provision_dev_realm_admin(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &realm_id,
    ) {
        Ok(created) => created,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let proof = crate::identity::MfaProof::Proved;

    // Create session (API-initiated — no browser context)
    let session =
        match state
            .identity
            .create_session(&realm_id, &user_id, &dev_session_context(proof))
        {
            Ok(s) => s,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };

    // Issue tokens — now resolves `realm.admin` role's permissions into
    // the JWT claim set.
    let tokens = match state
        .identity
        .issue_tokens(&realm_id, &user_id, session.id())
    {
        Ok(t) => t,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let realm_id_str = realm_id.as_uuid().to_string();
    let access_token_str = tokens.access_token().to_string();
    let quickstart = bootstrap_quickstart(&headers, &access_token_str, &realm_id_str);

    let (admin_password, admin_totp_secret) = dev_seed_system_admin(&state).unwrap_or_default();
    // Cross-realm system-realm admin token (HEA-2087) — the dev-realm
    // `access_token` above cannot manage other realms.
    let system_access_token = dev_system_admin_token(&state, proof).unwrap_or_default();
    (
        StatusCode::OK,
        Json(pb::BootstrapResponse {
            realm_id: realm_id_str,
            user_id: user_id.as_uuid().to_string(),
            access_token: access_token_str,
            refresh_token: tokens.refresh_token().to_string(),
            quickstart,
            admin_password,
            system_access_token,
            system_realm_id: crate::identity::keys::system_realm_id()
                .as_uuid()
                .to_string(),
            totp_secret,
            admin_totp_secret,
        }),
    )
        .into_response()
}

// =======================================================================
// RBAC admin endpoints (openspec/specs/rbac-admin-api/spec.md)
// =======================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRoleBody {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    parent_roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRoleBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<Option<String>>,
    #[serde(default)]
    permissions: Option<Vec<String>>,
    #[serde(default)]
    parent_roles: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGroupBody {
    name: String,
    slug: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateGroupBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    description: Option<Option<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddGroupMemberBody {
    /// `"user"` or `"group"`.
    #[serde(rename = "type")]
    member_type: String,
    /// UUID of the member entity.
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignRoleBody {
    role_id: String,
    /// Optional org ID for org-scoped assignments; omit for realm scope.
    #[serde(default)]
    org_id: Option<String>,
}

fn parse_role_id(raw: &str) -> Result<RoleId, (StatusCode, Json<serde_json::Value>)> {
    let stripped = raw.strip_prefix("role_").unwrap_or(raw);
    uuid::Uuid::parse_str(stripped)
        .map(RoleId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid role id"})),
            )
        })
}

fn parse_group_id(raw: &str) -> Result<GroupId, (StatusCode, Json<serde_json::Value>)> {
    let stripped = raw.strip_prefix("group_").unwrap_or(raw);
    uuid::Uuid::parse_str(stripped)
        .map(GroupId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid group id"})),
            )
        })
}

fn parse_assignment_id(
    raw: &str,
) -> Result<crate::rbac::AssignmentId, (StatusCode, Json<serde_json::Value>)> {
    let stripped = raw.strip_prefix("assign_").unwrap_or(raw);
    uuid::Uuid::parse_str(stripped)
        .map(crate::rbac::AssignmentId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid assignment id"})),
            )
        })
}

fn parse_user_id_path(raw: &str) -> Result<UserId, (StatusCode, Json<serde_json::Value>)> {
    let stripped = raw.strip_prefix("user_").unwrap_or(raw);
    uuid::Uuid::parse_str(stripped)
        .map(UserId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user id"})),
            )
        })
}

/// Refuses a role definition that would grant a permission the caller does not
/// hold (GA audit M6), through the [`crate::protocol::role_ceiling`] check.
/// `hearth.admin` is exempt.
fn require_role_definition_ceiling(
    state: &AppState,
    auth: &AdminAuth,
    permissions: &[Permission],
    parent_roles: &[RoleId],
) -> Result<(), axum::response::Response> {
    match crate::protocol::role_ceiling::role_definition_ceiling_violation(
        state.rbac.as_ref(),
        &auth.realm_id,
        &auth.permissions,
        permissions,
        parent_roles,
    ) {
        Ok(None) => Ok(()),
        Ok(Some(missing)) => {
            tracing::warn!(
                realm_id = %auth.realm_id,
                missing_permission = %missing,
                "role definition blocked: grantor does not hold the permission being granted"
            );
            Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "forbidden",
                    "error_description": "role grants permissions the caller does not hold"
                })),
            )
                .into_response())
        }
        Err(e) => Err(rbac_error_to_response(&e).into_response()),
    }
}

fn permissions_from_strings(raw: Vec<String>) -> Result<Vec<Permission>, RbacError> {
    raw.into_iter()
        .map(|s| Permission::new(s).map_err(|reason| RbacError::InvalidPermission { reason }))
        .collect()
}

async fn admin_list_roles(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    match state.rbac.list_roles(
        &auth.realm_id,
        pagination.cursor.as_deref(),
        pagination.effective_limit(),
    ) {
        Ok(page) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "items": page.items,
                "next_cursor": page.next_cursor,
            })),
        )
            .into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_create_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let permissions = match permissions_from_strings(body.permissions) {
        Ok(p) => p,
        Err(e) => return rbac_error_to_response(&e).into_response(),
    };
    let parent_roles: Result<Vec<RoleId>, _> = body
        .parent_roles
        .into_iter()
        .map(|s| parse_role_id(&s))
        .collect();
    let parent_roles = match parent_roles {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if let Err(resp) = require_role_definition_ceiling(&state, &auth, &permissions, &parent_roles) {
        return resp;
    }
    match state.rbac.create_role(
        &auth.realm_id,
        &CreateRoleRequest {
            name: body.name,
            description: body.description,
            permissions,
            parent_roles,
            scope_kind: crate::rbac::RoleScopeKind::Realm,
        },
    ) {
        Ok(role) => (StatusCode::CREATED, Json(role)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_get_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    // `extract_admin_auth` is the outer gate only — it admits every
    // `hearth.*.admin` sub-admin. The rest of the role family (list, create,
    // update, delete) names `hearth.realm.admin`; this handler named nothing,
    // so a `hearth.clients.admin` token read role definitions
    // (audit 2026-08-28 §4.1#9).
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let role_id = match parse_role_id(&id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match state.rbac.get_role(&auth.realm_id, &role_id) {
        Ok(Some(role)) => (StatusCode::OK, Json(role)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not_found"})),
        )
            .into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_update_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let role_id = match parse_role_id(&id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let permissions = match body.permissions {
        Some(raw) => match permissions_from_strings(raw) {
            Ok(p) => Some(p),
            Err(e) => return rbac_error_to_response(&e).into_response(),
        },
        None => None,
    };
    let parent_roles = match body.parent_roles {
        Some(raw) => {
            let parsed: Result<Vec<RoleId>, _> =
                raw.into_iter().map(|s| parse_role_id(&s)).collect();
            match parsed {
                Ok(v) => Some(v),
                Err(e) => return e.into_response(),
            }
        }
        None => None,
    };
    if let Err(resp) = require_role_definition_ceiling(
        &state,
        &auth,
        permissions.as_deref().unwrap_or_default(),
        parent_roles.as_deref().unwrap_or_default(),
    ) {
        return resp;
    }
    let update = UpdateRoleRequest {
        name: body.name,
        description: body.description,
        permissions,
        parent_roles,
        scope_kind: None,
        status: None,
    };
    // Removing an admin permission from the role demotes its holders
    // (GA sweep 4).
    if let Err(e) = crate::protocol::admin_auth::check_role_change_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &role_id,
        crate::protocol::admin_auth::RoleChange::Update(&update),
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
    match state.rbac.update_role(&auth.realm_id, &role_id, &update) {
        Ok(role) => (StatusCode::OK, Json(role)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

/// Query of `DELETE /admin/roles/{id}`.
#[derive(Debug, Default, Deserialize)]
struct DeleteRoleParams {
    /// Also remove the role's assignments, parent links and extra org-role
    /// rows; without it a referenced role answers `409 role_in_use`.
    #[serde(default)]
    cascade: bool,
}

async fn admin_delete_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<DeleteRoleParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let role_id = match parse_role_id(&id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = crate::protocol::admin_auth::check_role_change_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &role_id,
        crate::protocol::admin_auth::RoleChange::Delete,
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
    match state
        .rbac
        .delete_role(&auth.realm_id, &role_id, params.cascade)
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_list_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    match state
        .rbac
        .list_groups(&auth.realm_id, &pagination.as_page_request())
    {
        Ok(page) => {
            let next = page.offset + page.items.len() as u64;
            let next_cursor: Option<String> = if next < page.total {
                Some(next.to_string())
            } else {
                None
            };
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "items": page.items,
                    "next_cursor": next_cursor,
                    "total": page.total,
                })),
            )
                .into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateGroupBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    match state.rbac.create_group(
        &auth.realm_id,
        &CreateGroupRequest {
            name: body.name,
            slug: body.slug,
            description: body.description,
        },
    ) {
        Ok(g) => (StatusCode::CREATED, Json(g)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_get_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) =
        require_any_admin_permission(&auth, &["hearth.realm.admin", "hearth.users.admin"])
    {
        return e.into_response();
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    match state.rbac.get_group(&auth.realm_id, &group_id) {
        Ok(Some(g)) => (StatusCode::OK, Json(g)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not_found"})),
        )
            .into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_update_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateGroupBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    match state.rbac.update_group(
        &auth.realm_id,
        &group_id,
        &UpdateGroupRequest {
            name: body.name,
            slug: body.slug,
            description: body.description,
        },
    ) {
        Ok(g) => (StatusCode::OK, Json(g)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_delete_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    // Deleting the group strips its roles from every member: the ceiling
    // applies to each (GA audit round 3).
    if let Err(e) = crate::protocol::admin_auth::check_group_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &group_id,
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
    match state.rbac.delete_group(&auth.realm_id, &group_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_list_group_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) =
        require_any_admin_permission(&auth, &["hearth.realm.admin", "hearth.users.admin"])
    {
        return e.into_response();
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    // Absent parent ⇒ 404, not an empty 200 (audit 2026-08-28 §4.1#10).
    if let Err(resp) = require_group_in_realm(&state, &auth.realm_id, &group_id) {
        return resp;
    }
    match state.rbac.list_group_members(
        &auth.realm_id,
        &group_id,
        pagination.cursor.as_deref(),
        pagination.effective_limit(),
    ) {
        Ok(page) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "items": page.items,
                "next_cursor": page.next_cursor,
            })),
        )
            .into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_add_group_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AddGroupMemberBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let member = match body.member_type.as_str() {
        "user" => match parse_user_id_path(&body.id) {
            Ok(u) => GroupMember::User(u),
            Err(e) => return e.into_response(),
        },
        "group" => match parse_group_id(&body.id) {
            Ok(g) => GroupMember::Group(g),
            Err(e) => return e.into_response(),
        },
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid member type"})),
            )
                .into_response();
        }
    };
    // Adding a member confers the target group's roles on it. A non-superuser
    // admin must not place a member into a group that grants a permission the
    // admin does not hold (the privilege-grant ceiling, the mirror of the
    // role-assignment guard). The REMOVE path carries the symmetric
    // member-rank ceiling.
    if let Some(refusal) = group_grant_ceiling_refusal(&state, &auth, &group_id) {
        return refusal;
    }
    match state
        .rbac
        .add_group_member(&auth.realm_id, &group_id, &member)
    {
        Ok(m) => (StatusCode::CREATED, Json(m)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_remove_group_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, member_id)): Path<(String, String)>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    let member_type = params.get("type").map_or("user", String::as_str);
    let member = match member_type {
        "user" => match parse_user_id_path(&member_id) {
            Ok(u) => GroupMember::User(u),
            Err(e) => return e.into_response(),
        },
        "group" => match parse_group_id(&member_id) {
            Ok(g) => GroupMember::Group(g),
            Err(e) => return e.into_response(),
        },
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid member type"})),
            )
                .into_response();
        }
    };
    // Removing a member strips the group's roles from it (and, for a nested
    // group, from its members): the ceiling applies (GA audit round 3).
    if let Err(e) = crate::protocol::admin_auth::check_member_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &member,
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
    match state
        .rbac
        .remove_group_member(&auth.realm_id, &group_id, &member)
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_list_user_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let user_id = match parse_user_id_path(&id) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    // Absent parent ⇒ 404, not an empty 200 (audit 2026-08-28 §4.1#10).
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    match state.rbac.list_user_assignments(&auth.realm_id, &user_id) {
        Ok(items) => (StatusCode::OK, Json(serde_json::json!({"items": items}))).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

async fn admin_assign_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AssignRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let user_id = match parse_user_id_path(&id) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let role_id = match parse_role_id(&body.role_id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if let Some(refusal) = role_permission_ceiling_refusal(&state, &auth, &role_id) {
        return refusal;
    }
    let scope = match resolve_org_scope(&state, &auth, body.org_id.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    match state.rbac.assign_role(
        &auth.realm_id,
        &AssignRoleRequest {
            subject: Subject::User(user_id),
            role_id,
            scope,
            assigned_by: Some(auth.user_id.clone()),
        },
    ) {
        Ok(a) => {
            audit_role_change(
                &state,
                &auth,
                true,
                &a.subject,
                &ChangedRole::Id(&a.role_id),
                &a.scope,
            );
            (StatusCode::CREATED, Json(a)).into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

/// The role a role change names, as the route knows it.
enum ChangedRole<'a> {
    /// A route that names the role by ID.
    Id(&'a RoleId),
    /// A route that names the role by name.
    Name(&'a str),
}

/// Appends a `RoleAssigned` or `RoleRevoked` event for a role change made
/// through the REST admin API: the event the admin UI writes for the same
/// change (#620).
///
/// The metadata names the role by name and by ID: the name is what an
/// investigator reads, the ID what stays when the role is renamed. A failed
/// role lookup still records what the route knows. A failed append is
/// logged, not fatal: the change already happened (the same rule as the
/// admin UI and the extra-permission routes).
fn audit_role_change(
    state: &AppState,
    auth: &AdminAuth,
    assigned: bool,
    subject: &Subject,
    role: &ChangedRole<'_>,
    scope: &Scope,
) {
    let action = if assigned {
        crate::audit::AuditAction::RoleAssigned
    } else {
        crate::audit::AuditAction::RoleRevoked
    };
    let (resource_type, resource_id) = match subject {
        Subject::User(id) => ("user", id.as_uuid().to_string()),
        Subject::Group(id) => ("group", id.as_uuid().to_string()),
    };
    let found = match role {
        ChangedRole::Id(id) => state.rbac.get_role(&auth.realm_id, id),
        ChangedRole::Name(name) => state.rbac.get_role_by_name(&auth.realm_id, name),
    }
    .ok()
    .flatten();
    let (role_name, role_id) = match (role, found) {
        (_, Some(r)) => (r.name, r.id.as_uuid().to_string()),
        (ChangedRole::Id(id), None) => (String::new(), id.as_uuid().to_string()),
        (ChangedRole::Name(name), None) => ((*name).to_string(), String::new()),
    };
    let mut metadata = serde_json::json!({
        "via": "api",
        "role": role_name,
        "role_id": role_id,
        "scope": "realm",
    });
    if let Scope::Org { org_id } = scope {
        metadata["scope"] = serde_json::json!(format!("org:{}", org_id.as_uuid()));
        metadata["org_id"] = serde_json::json!(org_id.as_uuid().to_string());
    }
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: auth.realm_id.clone(),
        actor: auth.user_id.as_uuid().to_string(),
        action,
        resource_type: resource_type.to_string(),
        resource_id,
        metadata: Some(metadata),
    }) {
        tracing::warn!(error = %e, "role change audit append failed");
    }
}

/// Privilege-ceiling check (HEA-SEC-13) for granting a role: a sub-admin
/// (`hearth.realm.admin`) may only hand out roles whose effective permissions
/// are a subset of its own. `hearth.admin` bypasses this — it unconditionally
/// holds all permissions. Returns the refusal, or `None` when allowed.
///
/// Shared by every route that grants a role: user and group assignment and
/// extra org roles.
fn role_permission_ceiling_refusal(
    state: &AppState,
    auth: &AdminAuth,
    role_id: &RoleId,
) -> Option<Response> {
    if !auth.permissions.iter().any(|p| p == "hearth.admin") {
        let role_perms = match state.rbac.resolve_role_permissions(&auth.realm_id, role_id) {
            Ok(perms) => perms,
            Err(e) => return Some(rbac_error_to_response(&e).into_response()),
        };
        let assigner_perms: std::collections::HashSet<&str> =
            auth.permissions.iter().map(String::as_str).collect();
        if let Some(p) = role_perms
            .iter()
            .find(|p| !assigner_perms.contains(p.as_str()))
        {
            tracing::warn!(
                assigner = %auth.user_id,
                realm_id = %auth.realm_id,
                missing_permission = %p,
                "role assignment blocked: role contains permission assigner does not hold"
            );
            return Some(
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "forbidden",
                        "error_description": "role contains permissions the assigner does not hold"
                    })),
                )
                    .into_response(),
            );
        }
    }
    None
}

/// The privilege-grant ceiling for adding a member to a group: a non-superuser
/// admin may not place a member into a group that confers a permission the
/// admin does not already hold. Adding a member grants it every role the group
/// carries, directly or through a group the target is a member of — the same
/// grant power as assigning those roles, which [`role_permission_ceiling_refusal`]
/// already guards. Returns a `403` response to refuse, `None` to allow.
fn group_grant_ceiling_refusal(
    state: &AppState,
    auth: &AdminAuth,
    group_id: &GroupId,
) -> Option<Response> {
    if auth.permissions.iter().any(|p| p == "hearth.admin") {
        return None;
    }
    let conferred = match state
        .rbac
        .group_conferred_permissions(&auth.realm_id, group_id)
    {
        Ok(perms) => perms,
        Err(e) => return Some(rbac_error_to_response(&e).into_response()),
    };
    let held: std::collections::HashSet<&str> =
        auth.permissions.iter().map(String::as_str).collect();
    if let Some(p) = conferred.iter().find(|p| !held.contains(p.as_str())) {
        tracing::warn!(
            assigner = %auth.user_id,
            realm_id = %auth.realm_id,
            missing_permission = %p,
            "group member add blocked: group confers a permission the assigner does not hold"
        );
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "forbidden",
                    "error_description": "group confers permissions the assigner does not hold"
                })),
            )
                .into_response(),
        );
    }
    None
}

/// Resolves an optional `org_id` into an assignment scope, refusing an
/// organization that does not exist in the caller's realm (task 26.45).
fn resolve_org_scope(
    state: &AppState,
    auth: &AdminAuth,
    org_id: Option<&str>,
) -> Result<Scope, Response> {
    match org_id {
        Some(s) => {
            let stripped = s.strip_prefix("org_").unwrap_or(s);
            match uuid::Uuid::parse_str(stripped).map(crate::core::OrganizationId::new) {
                Ok(oid) => {
                    // Task 26.45: the organisation must exist.
                    //
                    // `assign_role` checks that the role exists and that a
                    // group SUBJECT exists, but says nothing about the scope —
                    // its own comment notes that user existence is "the
                    // identity layer's concern", and organisations are the
                    // same kind of concern, which the RBAC layer may not reach
                    // upward to ask about. So the check belongs here, where the
                    // caller's value enters.
                    //
                    // Without it a typo'd UUID answered 201 and wrote an
                    // assignment that can never grant anything: the
                    // administrator was told the role was assigned and it
                    // silently never took effect. Not a privilege hole today —
                    // task 26.16 made `active_org_context` fail closed on an
                    // unknown organisation — but it was one before that.
                    match state.identity.get_organization(&auth.realm_id, &oid) {
                        Ok(Some(_)) => Ok(Scope::Org { org_id: oid }),
                        Ok(None) => Err((
                            StatusCode::NOT_FOUND,
                            Json(serde_json::json!({
                                "error": "organization not found",
                                "error_description":
                                    "the organization named by org_id does not exist in \
                                     this realm; a role scoped to it could never grant \
                                     anything"
                            })),
                        )
                            .into_response()),
                        Err(e) => Err(identity_error_to_response(&e).into_response()),
                    }
                }
                Err(_) => Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid org id"})),
                )
                    .into_response()),
            }
        }
        None => Ok(Scope::Realm),
    }
}

async fn admin_unassign_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    if let Err(e) = reject_system_realm_write(&auth) {
        return e;
    }
    let aid = match parse_assignment_id(&id) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    // Unassigning demotes the subject (a user, or every member of a group):
    // the ceiling applies (GA audit round 3).
    if let Err(e) = crate::protocol::admin_auth::check_assignment_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &aid,
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
    // Read before the delete: the audit event names the subject and the role.
    let assignment = match state.rbac.get_assignment(&auth.realm_id, &aid) {
        Ok(a) => a,
        Err(e) => return rbac_error_to_response(&e).into_response(),
    };
    match state.rbac.unassign_role(&auth.realm_id, &aid) {
        Ok(()) => {
            if let Some(a) = assignment {
                audit_role_change(
                    &state,
                    &auth,
                    false,
                    &a.subject,
                    &ChangedRole::Id(&a.role_id),
                    &a.scope,
                );
            }
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

// ============================================================================
// WebAuthn / Passkey REST API
// ============================================================================

// === Webhook management (admin) ===

/// JSON body for `POST /admin/webhooks`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWebhookBody {
    url: String,
    secret: FormSecret,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    event_filters: Vec<String>,
}

fn default_enabled() -> bool {
    true
}

/// JSON body for `PUT /admin/webhooks/{id}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateWebhookBody {
    url: Option<String>,
    secret: Option<FormSecret>,
    enabled: Option<bool>,
    event_filters: Option<Vec<String>>,
}

/// Query params for `GET /admin/webhooks`.
#[derive(Debug, Deserialize, Default)]
struct WebhookListParams {
    enabled_only: Option<bool>,
}

/// Query params for `GET /admin/webhooks/{id}/deliveries`.
#[derive(Debug, Deserialize, Default)]
struct DeliveryListParams {
    limit: Option<usize>,
}

fn require_webhook_engine(
    state: &AppState,
) -> Result<Arc<dyn WebhookEngine>, (StatusCode, Json<serde_json::Value>)> {
    state.webhook.clone().ok_or_else(|| {
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({"error": "webhooks not configured"})),
        )
    })
}

fn parse_event_filters(
    raw: &[String],
) -> Result<Vec<crate::audit::AuditAction>, (StatusCode, Json<serde_json::Value>)> {
    raw.iter()
        .map(|s| {
            s.parse::<crate::audit::AuditAction>().map_err(|_| {
                (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"error": format!("unknown event type: {s}")})),
                )
            })
        })
        .collect()
}

/// `GET /admin/webhooks` — list webhook subscriptions for the authenticated realm.
async fn admin_list_webhooks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<WebhookListParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };

    let query = WebhookQuery {
        realm_id: auth.realm_id,
        enabled_only: params.enabled_only.unwrap_or(false),
    };

    match engine.list(&query) {
        Ok(subs) => (
            StatusCode::OK,
            Json(serde_json::json!({ "webhooks": subs })),
        )
            .into_response(),
        Err(e) => {
            error!("list webhooks failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "list webhooks failed"})),
            )
                .into_response()
        }
    }
}

/// `POST /admin/webhooks` — create a webhook subscription.
async fn admin_create_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateWebhookBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };

    let event_filters = match parse_event_filters(&body.event_filters) {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };

    let req = CreateWebhookRequest {
        realm_id: auth.realm_id,
        url: body.url,
        secret: body.secret.expose().to_string(),
        enabled: body.enabled,
        event_filters,
    };

    // SSRF guard at registration time (F3/HEA-1651). DNS I/O is blocking so
    // we run it on the blocking thread pool before persisting the URL.
    let url_to_check = req.url.clone();
    match tokio::task::spawn_blocking(move || {
        crate::webhook::ssrf::check_webhook_url(&url_to_check)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "ssrf check failed"})),
            )
                .into_response();
        }
    }

    match engine.create(&req) {
        Ok(sub) => (StatusCode::CREATED, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => {
            error!("create webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "create webhook failed"})),
            )
                .into_response()
        }
    }
}

/// `GET /admin/webhooks/{id}` — fetch a single webhook subscription.
async fn admin_get_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    match engine.get(&auth.realm_id, &webhook_id) {
        Ok(sub) => (StatusCode::OK, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => {
            error!("get webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "get webhook failed"})),
            )
                .into_response()
        }
    }
}

/// `PUT /admin/webhooks/{id}` — update a webhook subscription.
async fn admin_update_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateWebhookBody>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    let event_filters = match body.event_filters.as_deref() {
        Some(raw) => match parse_event_filters(raw) {
            Ok(f) => Some(f),
            Err(e) => return e.into_response(),
        },
        None => None,
    };

    let req = UpdateWebhookRequest {
        url: body.url,
        secret: body.secret.as_deref().map(str::to_string),
        enabled: body.enabled,
        event_filters,
    };

    // SSRF guard: re-validate the new URL if one was supplied (F3/HEA-1651).
    if let Some(url) = req.url.as_deref() {
        let url_to_check = url.to_string();
        match tokio::task::spawn_blocking(move || {
            crate::webhook::ssrf::check_webhook_url(&url_to_check)
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "ssrf check failed"})),
                )
                    .into_response();
            }
        }
    }

    match engine.update(&auth.realm_id, &webhook_id, &req) {
        Ok(sub) => (StatusCode::OK, Json(sub)).into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::InvalidUrl { reason }) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": reason})),
        )
            .into_response(),
        Err(crate::webhook::WebhookError::SecretTooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": "secret must be at least 16 bytes"})),
        )
            .into_response(),
        Err(e) => {
            error!("update webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "update webhook failed"})),
            )
                .into_response()
        }
    }
}

/// `DELETE /admin/webhooks/{id}` — delete a webhook subscription.
async fn admin_delete_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    match engine.delete(&auth.realm_id, &webhook_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(crate::webhook::WebhookError::NotFound { .. }) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "webhook not found"})),
        )
            .into_response(),
        Err(e) => {
            error!("delete webhook failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "delete webhook failed"})),
            )
                .into_response()
        }
    }
}

/// `GET /admin/webhooks/{id}/deliveries` — list delivery log for a subscription.
async fn admin_list_webhook_deliveries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<DeliveryListParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    // Every sibling in the webhook family names `hearth.realm.admin`; this
    // handler named nothing, so any sub-admin read the delivery log — which
    // carries request and response bodies (audit 2026-08-28 §4.1#9). The gate
    // sits before the engine check so a deployment without webhooks still
    // answers `403` rather than disclosing that the feature is off.
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let engine = match require_webhook_engine(&state) {
        Ok(e) => e,
        Err(e) => return e.into_response(),
    };
    let webhook_id = match parse_webhook_id(&id) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };

    // The delivery scan is realm-scoped, so an unknown webhook produced an
    // empty `200` rather than `404` (audit 2026-08-28 §4.1#10). Confirm the
    // parent subscription exists in this realm first.
    match engine.get(&auth.realm_id, &webhook_id) {
        Ok(_) => {}
        Err(crate::webhook::WebhookError::NotFound { .. }) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "webhook not found"})),
            )
                .into_response();
        }
        Err(e) => {
            error!("get webhook failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "get webhook failed"})),
            )
                .into_response();
        }
    }

    let query = DeliveryQuery {
        realm_id: auth.realm_id,
        webhook_id: Some(webhook_id),
        limit: Some(params.limit.unwrap_or(50).min(200)),
    };

    match engine.list_deliveries(&query) {
        Ok(deliveries) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deliveries": deliveries })),
        )
            .into_response(),
        Err(e) => {
            error!("list webhook deliveries failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "list deliveries failed"})),
            )
                .into_response()
        }
    }
}

fn parse_webhook_id(s: &str) -> Result<WebhookId, (StatusCode, Json<serde_json::Value>)> {
    // IDs arrive either as bare UUIDs or as "wh_{uuid}" — strip the prefix.
    let uuid_str = s.strip_prefix("wh_").unwrap_or(s);
    uuid_str
        .parse::<uuid::Uuid>()
        .map(WebhookId::new)
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid webhook id"})),
            )
        })
}

// === Backup / Restore (admin) ===

/// Query parameters for `POST /admin/backup`.
#[derive(Debug, Deserialize)]
struct BackupCreateParams {
    /// Optional realm slug to restrict the export to a single realm.
    realm: Option<String>,
    /// Include audit events in the archive (default: false).
    #[serde(default)]
    include_audit: bool,
}

/// Query parameters for `POST /admin/backup/restore`.
#[derive(Debug, Deserialize)]
struct BackupRestoreParams {
    /// Conflict resolution strategy: `skip` (default), `overwrite`, or `merge`.
    mode: Option<String>,
    /// Restore only the named realm from the archive.
    realm: Option<String>,
    /// Parse and validate without writing anything.
    #[serde(default)]
    dry_run: bool,
}

/// `POST /admin/backup` — export a backup archive and stream it as a download.
///
/// Optional query params:
/// - `realm=<slug>` — restrict to a single realm
/// - `include_audit=true` — include audit events
///
/// Response: `application/octet-stream` with `Content-Disposition: attachment`.
/// Every section is encrypted with a fresh DEK, and the DEK is wrapped with a
/// key derived from `HEARTH_MASTER_KEY` (`sections_encrypted = true`), so the
/// archive's signing keys and credentials are unreadable without that key. A
/// restore must run with the same `HEARTH_MASTER_KEY`.
#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
async fn admin_backup_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupCreateParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    // A-30: require hearth.export capability (separate from hearth.admin).
    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_system_backup_superuser(&auth) {
        return e.into_response();
    }
    // #654: an archive without the webhook subscriptions loses every working
    // webhook on restore, so a server without the webhook engine refuses.
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    // A-30: per-export rate limit (10/hour per user).
    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

    // B1: the realms this export covers come from the caller's identity, never
    // from the query string (audit 2026-08-28 §3 B1, §4.1#1). Resolved before
    // the watermark so a refused request does not record an export that never
    // happened.
    let scope_identity = Arc::clone(&state.identity);
    let scope_realm = auth.realm_id.clone();
    let scope_slug = params.realm.clone();
    let realms_to_export = match tokio::task::spawn_blocking(move || {
        authorize_export_realms(&scope_identity, &scope_realm, scope_slug.as_deref())
    })
    .await
    {
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("scope task panicked: {e}")})),
            )
                .into_response()
        }
        Ok(Err((status, msg))) => {
            return (status, Json(serde_json::json!({"error": msg}))).into_response()
        }
        Ok(Ok(realms)) => realms,
    };

    // A-30: emit audit watermark at the start of every export.
    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        &state,
        &auth.realm_id,
        &auth.user_id,
        "backup",
        params.realm.as_deref(),
        &export_id,
    );

    let identity = Arc::clone(&state.identity);
    let audit_engine = Arc::clone(&state.audit);
    let rbac = Arc::clone(&state.rbac);
    let include_audit = params.include_audit;
    let auth_realm_id = auth.realm_id.clone();
    let actor = auth.user_id.as_uuid().to_string();
    let marker_dir = state.backup_marker_dir.clone();

    let result = tokio::task::spawn_blocking(move || {
        use crate::backup::{BackupArchive, BackupExporter, BackupManifest, ExportOptions};

        // Write the archive to a temporary file. The response streams it
        // from there (#866), so the archive is never held in memory.
        let tmp = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {e}"))?;
        let tmp_path = tmp.path().to_path_buf();

        // One storage snapshot for every realm of this backup: the archive
        // is one point in time, and writes continue meanwhile (#643).
        let exporter = BackupExporter::new(
            Arc::clone(&identity),
            Arc::clone(&audit_engine),
            Arc::clone(&rbac),
            webhooks,
        )
        .snapshot()
        .map_err(|e| format!("snapshot: {e}"))?;
        let dek = BackupExporter::generate_dek().map_err(|e| format!("generate_dek: {e}"))?;
        let opts = ExportOptions {
            include_audit,
            realm_filter: Some(realms_to_export.clone()),
        };

        let mut writer =
            BackupArchive::create(&tmp_path).map_err(|e| format!("create archive: {e}"))?;
        let mut realm_manifests = Vec::new();
        for realm_id in &realms_to_export {
            let rm = exporter
                .export_realm(realm_id, &mut writer, &opts, &dek)
                .map_err(|e| format!("export_realm: {e}"))?;
            realm_manifests.push(rm);
        }

        // Wrap the DEK with the backup passphrase (#649), never the master key.
        let passphrase = crate::backup::passphrase::required_passphrase_from_env()?;
        let (wrapped_dek_b64, wrapping_params) =
            crate::backup::BackupExporter::wrap_dek(&dek, &passphrase)
                .map_err(|e| format!("DEK wrap: {e}"))?;
        let mut manifest = BackupManifest::new(realm_manifests);
        manifest.sections_encrypted = true;
        manifest.wrapped_dek_b64 = Some(wrapped_dek_b64);
        manifest.dek_wrapping_params = Some(wrapping_params);

        writer
            .finish(manifest)
            .map_err(|e| format!("finish archive: {e}"))?;

        // The open handle keeps the file readable after the path is removed:
        // the temporary file is unlinked here, and its space is freed when
        // the response has streamed it.
        let archive = tmp.reopen().map_err(|e| format!("reopen archive: {e}"))?;
        let len = archive
            .metadata()
            .map_err(|e| format!("archive size: {e}"))?
            .len();
        drop(tmp);
        // #648: the time of this backup, for the backup-time gauge. A failed
        // write costs the metric only, not the backup.
        if let Some(dir) = &marker_dir {
            if let Err(e) = crate::backup::marker::record_success(
                dir,
                crate::backup::marker::BackupSource::Online,
                std::time::SystemTime::now(),
            ) {
                tracing::warn!(error = %e, "the backup succeeded, but its time was not recorded for /metrics");
            }
        }
        Ok::<(std::fs::File, u64), String>((archive, len))
    })
    .await;

    match result {
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("backup task panicked: {e}")})),
        )
            .into_response(),
        Ok(Err(msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": msg})),
        )
            .into_response(),
        Ok(Ok((archive, len))) => {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let filename = format!("hearth-backup-{ts}.hearth-backup");

            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth_realm_id,
                    actor,
                    action: crate::audit::AuditAction::BackupCreated,
                    resource_type: "backup".to_string(),
                    resource_id: filename.clone(),
                    metadata: params.realm.map(|s| serde_json::json!({"realm_slug": s})),
                },
            );

            axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "application/octet-stream")
                .header(axum::http::header::CONTENT_LENGTH, len)
                .header(
                    axum::http::header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                )
                .body(stream_file_body(archive))
                .unwrap_or_else(|_| {
                    axum::http::Response::new(axum::body::Body::from(
                        b"internal error building response" as &[u8],
                    ))
                })
        }
    }
}

/// Bytes of each piece of a streamed backup response.
const BACKUP_STREAM_PIECE_LEN: usize = 64 * 1024;
/// Pieces of a streamed backup response that wait for the client.
const BACKUP_STREAM_QUEUE: usize = 4;

/// A response body that streams `file` from its start (#866).
///
/// A blocking task reads the file in pieces of [`BACKUP_STREAM_PIECE_LEN`]
/// bytes into a queue of [`BACKUP_STREAM_QUEUE`] pieces, so the response holds
/// at most that many pieces in memory, whatever the size of the file. When the
/// client goes away, the queue closes and the task stops.
fn stream_file_body(mut file: std::fs::File) -> axum::body::Body {
    let (tx, rx) =
        tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(BACKUP_STREAM_QUEUE);
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        loop {
            let mut piece = vec![0u8; BACKUP_STREAM_PIECE_LEN];
            let item = match file.read(&mut piece) {
                Ok(0) => return,
                Ok(n) => {
                    piece.truncate(n);
                    Ok(piece)
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            };
            let failed = item.is_err();
            if tx.blocking_send(item).is_err() || failed {
                return;
            }
        }
    });
    axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
}

/// Why `POST /admin/backup/restore` refused, as the blocking restore task
/// reports it.
///
/// `code` is set for an archive-authentication failure and becomes the
/// response's `error` field — the machine-readable contract restore has
/// documented since HEA-1206 (`missing_manifest_signature`,
/// `invalid_manifest_signature`) — with the human explanation moved to
/// `error_description`. Every other refusal keeps `{"error": "<message>"}`.
struct RestoreRefusal {
    status: StatusCode,
    code: Option<&'static str>,
    message: String,
    /// The restore got past every pre-write check (signature, integrity,
    /// authorization of every realm) and started importing, so the failure
    /// may have left some records written and is recorded in the audit log.
    attempted: bool,
}

impl From<(StatusCode, String)> for RestoreRefusal {
    fn from((status, message): (StatusCode, String)) -> Self {
        Self {
            status,
            code: None,
            message,
            attempted: false,
        }
    }
}

/// The HTTP status for an importer error: a realm outside the caller's scope
/// is an authorization refusal and a live target realm a conflict — neither
/// is a malformed request.
fn restore_error_status(e: &crate::backup::BackupError) -> StatusCode {
    match e {
        crate::backup::BackupError::RealmNotPermitted { .. } => StatusCode::FORBIDDEN,
        crate::backup::BackupError::RealmExists { .. } => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// The stable `error` code for a [`crate::backup::check_restore_signature`]
/// refusal, or `None` for an error that is not about the signature.
fn restore_signature_error_code(e: &crate::backup::BackupError) -> Option<&'static str> {
    use crate::backup::BackupError;
    match e {
        BackupError::VerifyKeyNotConfigured => Some("backup_verify_key_not_configured"),
        BackupError::SignatureMissing => Some("missing_manifest_signature"),
        BackupError::SignatureInvalid(_) => Some("invalid_manifest_signature"),
        _ => None,
    }
}

/// `POST /admin/backup/restore` — restore from a `.hearth-backup` archive.
///
/// Body: `multipart/form-data`, field `file` = `.hearth-backup` archive.
///
/// Optional query params:
/// - `mode=skip|overwrite|merge` (default: `skip`)
/// - `realm=<slug>` — restore only the named realm from the archive
/// - `dry_run=true` — validate without writing
///
/// Response: JSON `ImportReport` with per-realm counts and any conflicts.
#[allow(clippy::too_many_lines)] // TODO: HEA-1354 split this function
async fn admin_backup_restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupRestoreParams>,
    mut multipart: axum::extract::Multipart,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    // SEC-14: require hearth.export capability for restore (destructive write operation).
    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_restore_superuser(&auth) {
        return e.into_response();
    }
    // #654: the restore writes the webhook subscriptions through the engine
    // that the dispatcher reads; without it they would be dropped.
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    // SEC-14: per-user rate limit shared with export operations (A-30).
    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

    let mode_str = params.mode.as_deref().unwrap_or("skip").to_string();
    let realm_filter = params.realm.clone();
    let dry_run = params.dry_run;
    // Clone out of Arc before entering spawn_blocking.
    let verify_key_bytes = state.backup_verify_key_bytes;
    // A-30: outside dev mode a restore must be authenticated by a configured
    // verify key. There is no request-level override: the CLI's
    // `--allow-unsigned` is an operator acting on the data directory, while
    // this route is reachable by anyone holding an export-capable token.
    let allow_unsigned = state.dev_mode;

    // Stream the `file` multipart field to a tempfile to avoid holding the
    // entire archive in memory while parsing. The file is anonymous (unlinked
    // from creation) and every later read goes through this one handle, so the
    // bytes imported are exactly the bytes whose signature and checksums were
    // verified: there is no path through which they could be swapped between
    // the two passes.
    let (tmp, mut async_tmp) = match tempfile::tempfile().and_then(|f| {
        let writer = f.try_clone()?;
        Ok((f, writer))
    }) {
        Ok((f, writer)) => (f, tokio::fs::File::from_std(writer)),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("tempfile: {e}")})),
            )
                .into_response()
        }
    };

    let mut file_found = false;
    'fields: while let Ok(Some(field)) = multipart.next_field().await {
        if field.name().unwrap_or("") != "file" {
            continue;
        }
        file_found = true;

        use tokio::io::AsyncWriteExt as _;

        // Chunk the field into the tempfile.
        let mut field = field;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = async_tmp.write_all(&chunk).await {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": format!("write tempfile: {e}")})),
                        )
                            .into_response();
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": format!("read upload: {e}")})),
                    )
                        .into_response();
                }
            }
        }

        if let Err(e) = async_tmp.flush().await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("flush tempfile: {e}")})),
            )
                .into_response();
        }

        break 'fields;
    }

    if !file_found {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "missing 'file' field in multipart body"})),
        )
            .into_response();
    }

    // SEC-14: the restore is recorded in the caller's realm — AFTER it ran,
    // not before. Recorded first, the event preceded every archived audit
    // event the import then added to the same realm, and a caller refused by
    // the authorization below had already written to its realm. It is
    // recorded whenever the import started, whether it completed or failed
    // partway, and never for a request refused before its first write.
    let audit_metadata = serde_json::json!({
        "dry_run": dry_run,
        "mode": mode_str,
        "realm_filter": realm_filter,
    });

    let identity = Arc::clone(&state.identity);
    let rbac = Arc::clone(&state.rbac);
    let import_audit = Arc::clone(&state.audit);

    // B1: the realm this restore may write comes from the caller's identity,
    // never from the query string or the archive's manifest. Only the system
    // realm (nil UUID) may restore a realm other than its own
    // (audit 2026-08-28 §3 B1, §4.1#1).
    let allowed_realm = if auth.realm_id.as_uuid().is_nil() {
        None
    } else {
        Some(auth.realm_id.clone())
    };

    let result = tokio::task::spawn_blocking(move || {
        use crate::backup::{
            BackupArchive, BackupImporter, ImportOptions, ImportReport, RestoreMode,
        };

        let mode = match mode_str.as_str() {
            "overwrite" => RestoreMode::Overwrite,
            "merge" => RestoreMode::Merge,
            "skip" | "" => RestoreMode::Skip,
            other => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("unknown mode '{other}'; expected skip | overwrite | merge"),
                )
                    .into())
            }
        };

        let reader = BackupArchive::from_file(tmp)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("open archive: {e}")))?;

        // A-30: authenticate the archive before anything else reads it. An
        // unsigned archive, a bad signature, or — outside dev mode — no verify
        // key at all is refused (fail-closed).
        match crate::backup::check_restore_signature(
            &reader.manifest,
            verify_key_bytes.as_ref(),
            allow_unsigned,
        ) {
            Ok(crate::backup::SignatureCheck::Verified) => {}
            Ok(_) => tracing::warn!(
                "dev mode: restoring a backup archive WITHOUT signature verification \
                 (security.backup.verify_key is not configured)"
            ),
            Err(e) => {
                return Err(RestoreRefusal {
                    status: StatusCode::BAD_REQUEST,
                    code: restore_signature_error_code(&e),
                    message: e.to_string(),
                    attempted: false,
                })
            }
        }

        // Task 26.42: verify the archive against its manifest BEFORE importing.
        //
        // Neither restore path ran this check, so an archive `hearth backup
        // verify` rejected with exit 3 imported cleanly, and an archive with a
        // member deleted from it imported a realm with zero users and reported
        // success (audit re-run 23.5, B-3 and B-7). Unlike the CLI this route
        // has no opt-out: an archive arriving over HTTP was uploaded by
        // somebody, and there is no "it is too large to re-read" case worth the
        // risk here. It runs before `import_realm_record` writes the realm
        // record, which is the first write a restore performs.
        reader.verify_checksums().map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("archive failed integrity verification, nothing was restored: {e}"),
            )
        })?;

        let importer = BackupImporter::new(identity, rbac, import_audit, webhooks);
        let dek_passphrase: Option<secrecy::SecretString> = if reader.manifest.sections_encrypted {
            let passphrase = crate::backup::passphrase::required_passphrase_from_env()
                .map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
            Some(passphrase)
        } else {
            None
        };
        let opts = ImportOptions {
            mode,
            dry_run,
            realm_target: None,
            dek_passphrase,
            // HTTP restore always fails closed on a missing signing key: an
            // operator recovering over the API must never silently mint a fresh
            // key that invalidates every pre-restore token. The CLI exposes
            // `--allow-missing-signing-key` for the deliberate override (HEA-2168).
            allow_missing_signing_key: false,
            allowed_realm,
            // Over HTTP a restore never replaces a LIVE system signing key: the
            // caller's own token is signed with it, and the deliberate
            // replacement is an operator action on the data directory
            // (`hearth backup restore --replace-system-signing-key`).
            replace_live_system_signing_key: false,
        };

        let slugs: Vec<String> = if let Some(slug) = &realm_filter {
            if reader.realms().iter().any(|r| &r.slug == slug) {
                vec![slug.clone()]
            } else {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("realm '{slug}' not found in archive"),
                )
                    .into());
            }
        } else {
            reader.realms().iter().map(|r| r.slug.clone()).collect()
        };

        // B1: authorize EVERY realm the restore will import before the first
        // write. `import_realm` checks its own realm too, but an archive
        // listing the caller's realm before a foreign one would otherwise
        // have restored the caller's realm and then been refused.
        importer
            .authorize_realms(&slugs, &reader, &opts)
            .map_err(|e| (restore_error_status(&e), format!("{e}")))?;

        let mut reports: std::collections::HashMap<String, ImportReport> =
            std::collections::HashMap::new();
        for slug in &slugs {
            let report =
                importer
                    .import_realm(slug, &reader, &opts)
                    .map_err(|e| RestoreRefusal {
                        status: restore_error_status(&e),
                        code: None,
                        message: format!("import_realm '{slug}': {e}"),
                        attempted: true,
                    })?;
            reports.insert(slug.clone(), report);
        }

        Ok::<_, RestoreRefusal>(reports)
    })
    .await;

    let outcome = match &result {
        Ok(Ok(_)) => Some("completed"),
        Ok(Err(RestoreRefusal {
            attempted: true, ..
        })) => Some("failed"),
        _ => None,
    };
    if let Some(outcome) = outcome {
        let mut metadata = audit_metadata;
        metadata["outcome"] = serde_json::json!(outcome);
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: auth.realm_id.clone(),
                actor: auth.user_id.as_uuid().to_string(),
                action: crate::audit::AuditAction::BackupRestored,
                resource_type: "backup".to_string(),
                resource_id: "restore".to_string(),
                metadata: Some(metadata),
            },
        );
    }

    match result {
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("restore task panicked: {e}")})),
        )
            .into_response(),
        Ok(Err(RestoreRefusal {
            status,
            code: Some(code),
            message,
            ..
        })) => (
            status,
            Json(serde_json::json!({"error": code, "error_description": message})),
        )
            .into_response(),
        Ok(Err(RestoreRefusal {
            status,
            code: None,
            message,
            ..
        })) => (status, Json(serde_json::json!({"error": message}))).into_response(),
        Ok(Ok(reports)) => {
            let mut realms_restored = 0u64;
            let mut counts = serde_json::Map::new();
            let mut errors: Vec<serde_json::Value> = Vec::new();

            for (slug, report) in &reports {
                if report.realms.created > 0 || report.realms.overwritten > 0 {
                    realms_restored += 1;
                }
                counts.insert(
                    slug.clone(),
                    serde_json::json!({
                        "users": {
                            "created": report.users.created,
                            "skipped": report.users.skipped,
                            "overwritten": report.users.overwritten,
                            "errored": report.users.errored,
                        },
                        "mfa_factors": {
                            "created": report.mfa_factors.created,
                            "skipped": report.mfa_factors.skipped,
                            "overwritten": report.mfa_factors.overwritten,
                            "errored": report.mfa_factors.errored,
                        },
                        "clients": {
                            "created": report.clients.created,
                            "skipped": report.clients.skipped,
                            "overwritten": report.clients.overwritten,
                            "errored": report.clients.errored,
                        },
                    }),
                );
                for conflict in &report.conflicts {
                    errors.push(serde_json::json!({
                        "realm": slug,
                        "entity_type": conflict.entity_type,
                        "identifier": conflict.identifier,
                        "reason": conflict.reason,
                    }));
                }
            }

            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "realms_restored": realms_restored,
                    "counts": counts,
                    "errors": errors,
                    "dry_run": dry_run,
                })),
            )
                .into_response()
        }
    }
}

// === RP-Initiated Logout (OIDC RPL §2 + OIDC BCL §2.5) ===

/// The privilege ceiling for a session-level action (revoke, sv-bump): the
/// session's owner must not out-rank the caller. An unknown, expired or
/// revoked session passes, so the action itself answers.
fn require_session_owner_ceiling(
    state: &AppState,
    auth: &AdminAuth,
    session_id: &crate::core::SessionId,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    match state.identity.get_session(&auth.realm_id, session_id) {
        Ok(Some(session)) => {
            require_user_admin_ceiling(state, auth, &auth.realm_id, session.user_id())
        }
        Ok(None) => Ok(()),
        Err(e) => Err(identity_error_to_response(&e)),
    }
}

/// `GET /realms/{realm}/end_session` — realm-path-scoped RP-initiated logout.
///
/// Identical to [`end_session`] but resolves the realm from the URL path
/// instead of the `X-Realm-ID` header, so browser navigations from SPAs work.
async fn admin_sv_bump_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(session_id_str): Path<String>,
) -> Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }

    let uuid = match uuid::Uuid::parse_str(&session_id_str) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid session_id"})),
            )
                .into_response()
        }
    };
    let session_id = crate::core::SessionId::new(uuid);
    if let Err(e) = require_session_owner_ceiling(&state, &auth, &session_id) {
        return e.into_response();
    }

    let result = tokio::task::spawn_blocking({
        let identity = Arc::clone(&state.identity);
        let realm_id = auth.realm_id.clone();
        move || identity.sv_bump_session(&realm_id, &session_id)
    })
    .await;

    match result {
        Ok(Ok(new_min_sv)) => Json(serde_json::json!({"new_min_sv": new_min_sv})).into_response(),
        Ok(Err(crate::identity::IdentityError::SessionVersionDisabled)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal error"})),
        )
            .into_response(),
    }
}

/// `POST /admin/realms/{realm_id}/sv-bump-all` — bump every active session in the realm.
///
/// Returns `{"bumped": <n>}`. Heavy operation — generates O(active_sessions) delta entries.
/// Requires `hearth.admin`.
async fn admin_sv_bump_all(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
) -> Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    // Realm-wide session invalidation is superuser-only (see this function's
    // doc). Unlike the single-session bump, it hits every session in the realm
    // — the realm owner's and every other admin's included — so no per-session
    // owner ceiling can gate it. `hearth.admin` is the ceiling.
    if let Err(e) = require_admin_permission(&auth, "hearth.admin") {
        return e.into_response();
    }

    let uuid = match uuid::Uuid::parse_str(&realm_id_str) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid realm_id"})),
            )
                .into_response()
        }
    };
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(uuid)) {
        Ok(r) => r,
        Err(e) => return e,
    };

    let result = tokio::task::spawn_blocking({
        let identity = Arc::clone(&state.identity);
        move || identity.sv_bump_all(&realm_id)
    })
    .await;

    match result {
        Ok(Ok(bumped)) => Json(serde_json::json!({"bumped": bumped})).into_response(),
        Ok(Err(crate::identity::IdentityError::SessionVersionDisabled)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "session versioning disabled for realm"})),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal error"})),
        )
            .into_response(),
    }
}

/// `GET /admin/users/{id}/sessions` — lists active sessions for a user.
///
/// Returns `{"items": [...], "next_cursor": null|"..."}`.
/// Requires `hearth.users.admin`.
async fn admin_list_user_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(user_id_str): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = user_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid user_id"})),
        )
            .into_response();
    };
    let user_id = crate::core::UserId::new(uuid);
    // Absent parent ⇒ 404, not an empty 200 (audit 2026-08-28 §4.1#10).
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    match state
        .identity
        .list_sessions_by_user(&auth.realm_id, &user_id, &params.as_page_request())
    {
        Ok(page) => {
            // Filter out revoked sessions before serialising — the engine returns
            // all index entries regardless of revocation status.
            let items: Vec<serde_json::Value> = page
                .items
                .iter()
                .filter(|s| !s.is_revoked())
                .map(|s| {
                    serde_json::json!({
                        "id": s.id().as_uuid().to_string(),
                        "user_id": s.user_id().as_uuid().to_string(),
                        "created_at": s.created_at().as_micros(),
                        "expires_at": s.expires_at().as_micros(),
                        "last_refreshed_at": s.last_refreshed_at().as_micros(),
                        "ip_address": s.ip_address(),
                        "device_label": s.device_label(),
                    })
                })
                .collect();
            let next = page.offset + page.items.len() as u64;
            let next_cursor: Option<String> = if next < page.total {
                Some(next.to_string())
            } else {
                None
            };
            let body = serde_json::json!({
                "items": items,
                "next_cursor": next_cursor,
                "total": page.total,
            });
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

/// `DELETE /admin/sessions/{id}` — hard-revokes a session by ID.
///
/// Marks the session record as revoked and cascades to any grant families
/// issued under it. Returns `204 No Content` on success.
/// Requires `hearth.users.admin`.
async fn admin_revoke_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(session_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }
    let Ok(uuid) = session_id_str.parse::<uuid::Uuid>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid session_id"})),
        )
            .into_response();
    };
    let session_id = crate::core::SessionId::new(uuid);
    if let Err(e) = require_session_owner_ceiling(&state, &auth, &session_id) {
        return e.into_response();
    }
    match state.identity.revoke_session(&auth.realm_id, &session_id) {
        Ok(()) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &crate::audit::CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::SessionRevoked,
                    resource_type: "session".to_string(),
                    resource_id: session_id.as_uuid().to_string(),
                    metadata: Some(serde_json::json!({"via": "admin_api"})),
                },
            );
            (StatusCode::NO_CONTENT, ()).into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Cross-realm trust policies, operator side (task 25.14)
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves the target realm for the cross-realm policy routes.
///
/// Deliberately does NOT consult the target realm's cross-realm policy, unlike
/// [`scoped_realm`]. These three routes are the operator's recovery valve: a
/// policy that withholds `hearth.admin` locks the operator out of every other
/// `/admin/realms/{id}/*` route, and a valve that the lock also closes is not a
/// valve. Everything else about the guard is unchanged — a tenant admin still
/// cannot reach a realm that is not their own.
///
/// The exemption is narrow and audited: only these routes use it, and every
/// call still passes through `extract_admin_auth` and a permission gate.
fn scoped_realm_for_recovery(
    auth: &AdminAuth,
    path_realm_id: RealmId,
) -> Result<RealmId, Response> {
    if auth.realm_id == path_realm_id || auth.realm_id.as_uuid().is_nil() {
        return Ok(path_realm_id);
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({"error": "forbidden"})),
    )
        .into_response())
}

/// Parses a realm id from the path and applies the recovery-scoped guard.
fn recovery_target_realm(auth: &AdminAuth, realm_id_str: &str) -> Result<RealmId, Response> {
    let realm_uuid: uuid::Uuid = realm_id_str.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid realm ID"})),
        )
            .into_response()
    })?;
    scoped_realm_for_recovery(auth, RealmId::new(realm_uuid))
}

/// `GET /admin/realms/{realm_id}/cross-realm-policies`
///
/// Lists the cross-realm trust policies stored in the named realm, so an
/// operator can see what governs a realm before changing it.
async fn admin_list_cross_realm_policies(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let identity = Arc::clone(&state.identity);
    match tokio::task::spawn_blocking(move || identity.list_cross_realm_policies(&realm_id)).await {
        Ok(Ok(policies)) => Json(serde_json::json!({"items": policies})).into_response(),
        Ok(Err(e)) => identity_error_to_response(&e).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "admin_list_cross_realm_policies panicked");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /admin/realms/{realm_id}/cross-realm-policies`
///
/// Authors a cross-realm trust policy INTO the named realm. Without this an
/// operator had no way to write a policy for a tenant realm, so the deny branch
/// enforced by [`scoped_realm`] was reachable only through data written before
/// the system-source rule existed.
async fn admin_create_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
    Json(body): Json<crate::identity::CreateCrossRealmPolicyRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // Task 25.11 holds here too: a tenant admin must not author a policy that
    // names the reserved system realm as its source, or they could revoke the
    // platform operator.
    if let Err(e) =
        super::advanced::reject_tenant_authored_system_source(&auth.realm_id, &body.source_realm_id)
    {
        return e;
    }
    let identity = Arc::clone(&state.identity);
    match tokio::task::spawn_blocking(move || identity.create_cross_realm_policy(&realm_id, &body))
        .await
    {
        Ok(Ok(policy)) => (StatusCode::CREATED, Json(policy)).into_response(),
        Ok(Err(e)) => identity_error_to_response(&e).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "admin_create_cross_realm_policy panicked");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `DELETE /admin/realms/{realm_id}/cross-realm-policies/{policy_id}`
///
/// Removes a policy from the named realm. This is the recovery action: a
/// deletion can only ever relax the operator's access, never widen it.
async fn admin_delete_cross_realm_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((realm_id_str, policy_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.realm.admin") {
        return e.into_response();
    }
    let realm_id = match recovery_target_realm(&auth, &realm_id_str) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let identity = Arc::clone(&state.identity);
    match tokio::task::spawn_blocking(move || {
        identity.delete_cross_realm_policy(&realm_id, &policy_id)
    })
    .await
    {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => identity_error_to_response(&e).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "admin_delete_cross_realm_policy panicked");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Secret-bearing request bodies are wiped on drop and never printed by
/// `Debug` (GA audit L20).
#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn create_webhook_body_secret_is_zeroized_and_redacted() {
        let body: CreateWebhookBody =
            serde_json::from_str(r#"{"url":"https://x.test","secret":"CANARY-whs"}"#)
                .expect("json parses");
        assert_zeroize_on_drop(&body.secret);
        assert_eq!(body.secret.expose(), "CANARY-whs");
        assert_redacted(&format!("{body:?}"));
    }

    #[test]
    fn update_webhook_body_secret_is_zeroized_and_redacted() {
        let body: UpdateWebhookBody =
            serde_json::from_str(r#"{"secret":"CANARY-whs"}"#).expect("json parses");
        assert_zeroize_on_drop(&body.secret);
        assert_eq!(
            body.secret.as_ref().map(crate::core::FormSecret::expose),
            Some("CANARY-whs")
        );
        assert_redacted(&format!("{body:?}"));
    }

    #[cfg(feature = "dev-endpoints")]
    #[test]
    fn dev_seed_password_is_zeroized() {
        let body: DevSeedPasswordRequest =
            serde_json::from_str(r#"{"user_id":"u","password":"CANARY-pw"}"#).expect("json parses");
        assert_zeroize_on_drop(&body.password);
        assert_eq!(body.password.expose(), "CANARY-pw");
    }
}
