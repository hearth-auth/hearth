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

#[derive(Debug, Deserialize)]
pub(super) struct PaginationParams {
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<usize>,
    pub(super) search: Option<String>,
    pub(super) email: Option<String>,
    pub(super) username: Option<String>,
    pub(super) status: Option<String>,
    pub(super) attr: Option<String>,
}

impl PaginationParams {
    pub(super) fn effective_limit(&self) -> usize {
        self.limit.unwrap_or(20).clamp(1, 100)
    }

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
        state.clock.now().as_micros(),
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

fn require_system_backup_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if auth.realm_id.as_uuid().is_nil() {
        require_superuser(auth, "a system-realm backup export")?;
    }
    Ok(())
}

fn require_restore_superuser(
    auth: &AdminAuth,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    require_superuser(auth, "a backup restore")
}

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

    if let Some(email) = params.email.as_deref() {
        let user = match state.identity.get_user_by_email(&auth.realm_id, email) {
            Ok(user) => user.filter(|u| matches(u)),
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUsersBody {
    users: Vec<ImportUserEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportUserEntry {
    email: String,
    display_name: String,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    last_name: String,
    status: Option<String>,
    #[serde(default)]
    attributes: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    password_hash: Option<FormSecret>,
}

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

fn import_users_blocking(
    identity: &dyn crate::identity::IdentityEngine,
    realm_id: &RealmId,
    users: &[ImportUserEntry],
) -> Response {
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

#[derive(Debug, Deserialize)]
struct ExportParams {
    format: Option<String>,
}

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

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }
    let export_id = uuid::Uuid::new_v4().to_string();
    emit_export_watermark(
        &state,
        &auth.realm_id,
        &auth.user_id,
        "users",
        None,
        &export_id,
    );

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpBulkUsersRequest {
    operation: String,
    #[serde(default)]
    users: Vec<pb::CreateUserRequest>,
    #[serde(default)]
    user_ids: Vec<String>,
}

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

async fn admin_create_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers)
}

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

async fn admin_update_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(_id): Path<String>,
) -> impl IntoResponse {
    realm_route_disabled(&state, &headers)
}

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

    match state.identity.get_realm(&tid) {
        Ok(Some(_)) => match state.identity.delete_realm(&tid) {
            Ok(()) => {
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
        },
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "not found"})),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn admin_suspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, true)
}

async fn admin_unsuspend_realm(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    admin_set_realm_suspended(&state, &headers, &id, false)
}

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchUserRequiredActionsBody {
    #[serde(default)]
    add: Vec<serde_json::Value>,
    #[serde(default)]
    remove: Vec<serde_json::Value>,
}

#[allow(clippy::too_many_lines)]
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

#[allow(clippy::too_many_lines)]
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
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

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

    match body.get("mfa_methods") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(methods)) => {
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRealmBrandingRequest {
    #[serde(default)]
    logo_url: Option<String>,
    #[serde(default)]
    primary_color: Option<String>,
    #[serde(default)]
    email_branding: Option<EmailBranding>,
}

#[derive(Debug, Serialize)]
struct RealmBrandingResponse {
    logo_url: Option<String>,
    primary_color: Option<String>,
    email_branding: Option<EmailBranding>,
}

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

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AdminUpdateClientBody {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    backchannel_logout_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    frontchannel_logout_uri: Option<Option<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    require_consent: Option<bool>,
    access_token_authorization: Option<String>,
    #[serde(default)]
    mfa_required: Option<bool>,
    cors_origins: Option<Vec<String>>,
    trust_level: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    assertion_public_key: Option<Option<String>>,
    id_token_signed_response_alg: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable_jwks")]
    jwks: Option<Option<String>>,
    dpop_bound_access_tokens: Option<bool>,
    require_pkce: Option<bool>,
}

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

fn deserialize_nullable_string<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(Some(Option::<String>::deserialize(d)?))
}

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
        mfa_required: body.mfa_required.map(Some),
        cors_origins: body.cors_origins,
        assertion_public_key: body.assertion_public_key,
        id_token_signed_response_alg: body.id_token_signed_response_alg,
        jwks: body.jwks,
        dpop_bound_access_tokens: body.dpop_bound_access_tokens,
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

#[derive(Debug, Deserialize)]
struct AuditQueryParams {
    actor: Option<String>,
    action: Option<String>,
    start_time: Option<i64>,
    end_time: Option<i64>,
    limit: Option<usize>,
}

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
#[derive(Debug, serde::Serialize)]
struct MePermissionsResponse {
    roles: Vec<String>,
    groups: Vec<String>,
    permissions: Vec<String>,
    scope: Option<String>,
}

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
    let result = state.identity.get_user_by_email(&realm_id, email);
    let user_id = result.ok().flatten().map(|u| u.id().as_uuid().to_string());
    (
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "user_id": user_id})),
    )
        .into_response()
}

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

#[cfg(feature = "dev-endpoints")]
fn dev_seed_system_admin(state: &AppState) -> Option<(String, String)> {
    crate::protocol::dev_accounts::seed_system_admin(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        state.clock.now(),
    )
}

#[cfg(feature = "dev-endpoints")]
fn dev_session_context(proof: crate::identity::MfaProof) -> crate::identity::SessionContext {
    crate::identity::SessionContext {
        mfa_proof: proof,
        ..Default::default()
    }
}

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

#[allow(clippy::too_many_lines)]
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

    let realm = match crate::protocol::dev_accounts::create_dev_realm(state.identity.as_ref()) {
        Ok(t) => t,
        Err(crate::identity::IdentityError::DuplicateRealmName) => {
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

            let Ok(claims) = state.identity.validate_token(&rid, &bearer) else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({"error": "invalid or expired token"})),
                )
                    .into_response();
            };
            let proof = claims
                .sid
                .parse::<crate::core::SessionId>()
                .ok()
                .and_then(|sid| state.identity.get_session(&rid, &sid).ok().flatten())
                .map_or(crate::identity::MfaProof::None, |s| s.mfa_proof());
            let mut totp_secret = String::new();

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
                    let (new_uid, secret) =
                        match crate::protocol::dev_accounts::provision_dev_realm_admin(
                            state.identity.as_ref(),
                            state.rbac.as_ref(),
                            &rid,
                            state.clock.now(),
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

    let (user_id, totp_secret) = match crate::protocol::dev_accounts::provision_dev_realm_admin(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &realm_id,
        state.clock.now(),
    ) {
        Ok(created) => created,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let proof = crate::identity::MfaProof::Proved;

    let session =
        match state
            .identity
            .create_session(&realm_id, &user_id, &dev_session_context(proof))
        {
            Ok(s) => s,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };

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
    #[serde(rename = "type")]
    member_type: String,
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignRoleBody {
    role_id: String,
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

#[derive(Debug, Default, Deserialize)]
struct DeleteRoleParams {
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

enum ChangedRole<'a> {
    Id(&'a RoleId),
    Name(&'a str),
}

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

fn resolve_org_scope(
    state: &AppState,
    auth: &AdminAuth,
    org_id: Option<&str>,
) -> Result<Scope, Response> {
    match org_id {
        Some(s) => {
            let stripped = s.strip_prefix("org_").unwrap_or(s);
            match uuid::Uuid::parse_str(stripped).map(crate::core::OrganizationId::new) {
                Ok(oid) => match state.identity.get_organization(&auth.realm_id, &oid) {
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
                },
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
    if let Err(e) = crate::protocol::admin_auth::check_assignment_admin_ceiling(
        state.identity.as_ref(),
        state.rbac.as_ref(),
        &auth.realm_id,
        &aid,
        &auth.permissions,
    ) {
        return ceiling_refusal(e).into_response();
    }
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateWebhookBody {
    url: Option<String>,
    secret: Option<FormSecret>,
    enabled: Option<bool>,
    event_filters: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Default)]
struct WebhookListParams {
    enabled_only: Option<bool>,
}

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

#[derive(Debug, Deserialize)]
struct BackupCreateParams {
    realm: Option<String>,
    #[serde(default)]
    include_audit: bool,
}

#[derive(Debug, Deserialize)]
struct BackupRestoreParams {
    mode: Option<String>,
    realm: Option<String>,
    #[serde(default)]
    dry_run: bool,
}

#[allow(clippy::too_many_lines)]
async fn admin_backup_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<BackupCreateParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_system_backup_superuser(&auth) {
        return e.into_response();
    }
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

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
    let clock = Arc::clone(&state.clock);

    let result = tokio::task::spawn_blocking(move || {
        use crate::backup::{BackupArchive, BackupExporter, BackupManifest, ExportOptions};

        let tmp = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {e}"))?;
        let tmp_path = tmp.path().to_path_buf();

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

        let passphrase = crate::backup::passphrase::required_passphrase_from_env()?;
        let (wrapped_dek_b64, wrapping_params) =
            crate::backup::BackupExporter::wrap_dek(&dek, &passphrase)
                .map_err(|e| format!("DEK wrap: {e}"))?;
        let mut manifest = BackupManifest::new(realm_manifests, clock.now());
        manifest.sections_encrypted = true;
        manifest.wrapped_dek_b64 = Some(wrapped_dek_b64);
        manifest.dek_wrapping_params = Some(wrapping_params);

        writer
            .finish(manifest)
            .map_err(|e| format!("finish archive: {e}"))?;

        let archive = tmp.reopen().map_err(|e| format!("reopen archive: {e}"))?;
        let len = archive
            .metadata()
            .map_err(|e| format!("archive size: {e}"))?
            .len();
        drop(tmp);
        if let Some(dir) = &marker_dir {
            if let Err(e) = crate::backup::marker::record_success(
                dir,
                crate::backup::marker::BackupSource::Online,
                clock.now(),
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
            let ts = state.clock.now().as_secs();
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

const BACKUP_STREAM_PIECE_LEN: usize = 64 * 1024;
const BACKUP_STREAM_QUEUE: usize = 4;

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

struct RestoreRefusal {
    status: StatusCode,
    code: Option<&'static str>,
    message: String,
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

fn restore_error_status(e: &crate::backup::BackupError) -> StatusCode {
    match e {
        crate::backup::BackupError::RealmNotPermitted { .. } => StatusCode::FORBIDDEN,
        crate::backup::BackupError::RealmExists { .. } => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn restore_signature_error_code(e: &crate::backup::BackupError) -> Option<&'static str> {
    use crate::backup::BackupError;
    match e {
        BackupError::VerifyKeyNotConfigured => Some("backup_verify_key_not_configured"),
        BackupError::SignatureMissing => Some("missing_manifest_signature"),
        BackupError::SignatureInvalid(_) => Some("invalid_manifest_signature"),
        _ => None,
    }
}

#[allow(clippy::too_many_lines)]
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

    if let Err(e) = check_export_capability(&auth) {
        return e.into_response();
    }
    if let Err(e) = require_restore_superuser(&auth) {
        return e.into_response();
    }
    let webhooks = match require_webhook_engine(&state) {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };

    if let Err(e) = check_export_rate_limit(&state, &auth.user_id) {
        return e.into_response();
    }

    let mode_str = params.mode.as_deref().unwrap_or("skip").to_string();
    let realm_filter = params.realm.clone();
    let dry_run = params.dry_run;
    let verify_key_bytes = state.backup_verify_key_bytes;
    let allow_unsigned = state.dev_mode;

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

    let audit_metadata = serde_json::json!({
        "dry_run": dry_run,
        "mode": mode_str,
        "realm_filter": realm_filter,
    });

    let identity = Arc::clone(&state.identity);
    let rbac = Arc::clone(&state.rbac);
    let import_audit = Arc::clone(&state.audit);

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
            allow_missing_signing_key: false,
            allowed_realm,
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

async fn admin_sv_bump_all(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(realm_id_str): Path<String>,
) -> Response {
    let auth = match extract_admin_auth(&headers, &state) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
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
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    match state
        .identity
        .list_sessions_by_user(&auth.realm_id, &user_id, &params.as_page_request())
    {
        Ok(page) => {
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
