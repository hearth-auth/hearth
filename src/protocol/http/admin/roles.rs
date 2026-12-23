use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::audit::CreateAuditEvent;
use crate::core::UserId;
use crate::rbac::{
    AssignRoleRequest, CreateRoleRequest, GroupId, Permission, RbacError, RoleId, Scope, Subject,
    UpdateRoleRequest,
};

use super::super::{
    ceiling_refusal, extract_admin_auth, identity_error_to_response, rbac_error_to_response,
    require_admin_permission, AdminAuth, AppState,
};
use super::common::{reject_system_realm_write, require_user_in_realm, PaginationParams};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateRoleBody {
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
pub(super) struct UpdateRoleBody {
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
pub(super) struct AssignRoleBody {
    role_id: String,
    #[serde(default)]
    org_id: Option<String>,
}

pub(super) fn parse_role_id(raw: &str) -> Result<RoleId, (StatusCode, Json<serde_json::Value>)> {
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

pub(super) fn parse_user_id_path(
    raw: &str,
) -> Result<UserId, (StatusCode, Json<serde_json::Value>)> {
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

pub(super) async fn admin_list_roles(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_create_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_get_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_update_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &role_id,
        crate::protocol::admin_auth::RoleChange::Update(&update),
        &auth.permissions,
    )
    .await
    {
        return ceiling_refusal(e).into_response();
    }
    match state.rbac.update_role(&auth.realm_id, &role_id, &update) {
        Ok(role) => (StatusCode::OK, Json(role)).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct DeleteRoleParams {
    #[serde(default)]
    cascade: bool,
}

pub(super) async fn admin_delete_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<DeleteRoleParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &role_id,
        crate::protocol::admin_auth::RoleChange::Delete,
        &auth.permissions,
    )
    .await
    {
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

pub(super) async fn admin_list_user_assignments(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_assign_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AssignRoleBody>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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
    let scope = match resolve_org_scope(&state, &auth, body.org_id.as_deref()).await {
        Ok(s) => s,
        Err(e) => return e,
    };
    match crate::protocol::admin_auth::assign_role(
        state.rbac.as_ref(),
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

pub(super) enum ChangedRole<'a> {
    Id(&'a RoleId),
    Name(&'a str),
}

pub(super) fn audit_role_change(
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
        metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
    }) {
        tracing::warn!(error = %e, "role change audit append failed");
    }
}

pub(super) fn role_permission_ceiling_refusal(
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

pub(super) fn group_grant_ceiling_refusal(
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

pub(super) async fn resolve_org_scope(
    state: &AppState,
    auth: &AdminAuth,
    org_id: Option<&str>,
) -> Result<Scope, Response> {
    match org_id {
        Some(s) => {
            let stripped = s.strip_prefix("org_").unwrap_or(s);
            match uuid::Uuid::parse_str(stripped).map(crate::core::OrganizationId::new) {
                Ok(oid) => match state.identity.get_organization(&auth.realm_id, &oid).await {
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

pub(super) async fn admin_unassign_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &aid,
        &auth.permissions,
    )
    .await
    {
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
