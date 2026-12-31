use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::audit::AuditAction;
use crate::core::UserId;
use crate::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, RbacError, Role, RoleId, RoleScopeKind,
    Scope, Subject, UpdateRoleRequest,
};

use super::super::{
    ceiling_refusal, identity_error_to_response, rbac_error_to_response, AdminAuth, AppState,
};
use super::common::{check_and_write, require_user_in_realm, PaginationParams};
use super::gate::{Admin, CallerTenantRealm, RealmAdmin};
use crate::protocol::role_ceiling::{Grant, Recipient};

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
    #[serde(default)]
    scope_kind: RoleScopeKind,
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
    #[serde(default)]
    scope_kind: Option<RoleScopeKind>,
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

fn definition_grants<'a>(
    permissions: &'a [Permission],
    parent_roles: &'a [RoleId],
) -> impl Iterator<Item = Grant<'a>> {
    permissions
        .iter()
        .map(Grant::Permission)
        .chain(parent_roles.iter().map(Grant::Role))
}

fn permissions_from_strings(raw: Vec<String>) -> Result<Vec<Permission>, RbacError> {
    raw.into_iter()
        .map(|s| Permission::new(s).map_err(|reason| RbacError::InvalidPermission { reason }))
        .collect()
}

fn record_role(state: &AppState, auth: &AdminAuth, action: AuditAction, role: &Role) {
    let fields = serde_json::json!({ "name": role.name, "permissions": role.permissions });
    auth.record_change(state, action, ("role", role.id.as_uuid()), &fields);
}

pub(super) async fn admin_list_roles(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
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
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateRoleBody>,
) -> axum::response::Response {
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
    let request = CreateRoleRequest {
        name: body.name,
        description: body.description,
        permissions,
        parent_roles,
        scope_kind: body.scope_kind,
    };
    check_and_write(|| async {
        let grants = definition_grants(&request.permissions, &request.parent_roles);
        let to = Recipient::Nobody;
        if let Err(refusal) = auth.may_grant(&state, &auth.realm_id, grants, to).await {
            return refusal;
        }
        match state.rbac.create_role(&auth.realm_id, &request) {
            Ok(role) => {
                record_role(&state, &auth, AuditAction::RoleCreated, &role);
                (StatusCode::CREATED, Json(role)).into_response()
            }
            Err(e) => rbac_error_to_response(&e).into_response(),
        }
    })
    .await
}

pub(super) async fn admin_get_role(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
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
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<UpdateRoleBody>,
) -> axum::response::Response {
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
    let update = UpdateRoleRequest {
        name: body.name,
        description: body.description,
        permissions,
        parent_roles,
        scope_kind: body.scope_kind,
        status: None,
    };
    check_and_write(|| async {
        let grants = definition_grants(
            update.permissions.as_deref().unwrap_or_default(),
            update.parent_roles.as_deref().unwrap_or_default(),
        );
        let holders = Recipient::HoldersOf(&role_id, &update);
        if let Err(refusal) = auth
            .may_grant(&state, &auth.realm_id, grants, holders)
            .await
        {
            return refusal;
        }
        match state.rbac.update_role(&auth.realm_id, &role_id, &update) {
            Ok(role) => {
                record_role(&state, &auth, AuditAction::RoleUpdated, &role);
                (StatusCode::OK, Json(role)).into_response()
            }
            Err(e) => rbac_error_to_response(&e).into_response(),
        }
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct DeleteRoleParams {
    #[serde(default)]
    cascade: bool,
}

pub(super) async fn admin_delete_role(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<DeleteRoleParams>,
) -> axum::response::Response {
    let role_id = match parse_role_id(&id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    check_and_write(|| async {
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
            Ok(()) => {
                let role = ("role", role_id.as_uuid());
                auth.record_change(&state, AuditAction::RoleDeleted, role, &());
                StatusCode::NO_CONTENT.into_response()
            }
            Err(e) => rbac_error_to_response(&e).into_response(),
        }
    })
    .await
}

pub(super) async fn admin_list_user_assignments(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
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
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<AssignRoleBody>,
) -> axum::response::Response {
    let user_id = match parse_user_id_path(&id) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let role_id = match parse_role_id(&body.role_id) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if let Err(resp) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return resp;
    }
    check_and_write(|| async {
        if let Err(refusal) = auth
            .may_grant(
                &state,
                &auth.realm_id,
                [Grant::Role(&role_id)],
                Recipient::User(&user_id),
            )
            .await
        {
            return refusal;
        }
        let scope = match resolve_org_scope(&state, &auth, body.org_id.as_deref()).await {
            Ok(s) => s,
            Err(e) => return e,
        };
        match crate::protocol::admin_auth::assign_role_to_user(
            &state.identity,
            state.rbac.as_ref(),
            &auth.realm_id,
            &user_id,
            &AssignRoleRequest {
                subject: Subject::User(user_id.clone()),
                role_id: role_id.clone(),
                scope,
                assigned_by: Some(auth.user_id.clone()),
            },
        )
        .await
        {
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
    })
    .await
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
        AuditAction::RoleAssigned
    } else {
        AuditAction::RoleRevoked
    };
    let resource = match subject {
        Subject::User(id) => ("user", id.as_uuid()),
        Subject::Group(id) => ("group", id.as_uuid()),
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
        "role": role_name,
        "role_id": role_id,
        "scope": "realm",
    });
    if let Scope::Org { org_id } = scope {
        metadata["scope"] = serde_json::json!(format!("org:{}", org_id.as_uuid()));
        metadata["org_id"] = serde_json::json!(org_id.as_uuid().to_string());
    }
    auth.record_change(state, action, resource, &metadata);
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
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let aid = match parse_assignment_id(&id) {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    check_and_write(|| async {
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
    })
    .await
}
