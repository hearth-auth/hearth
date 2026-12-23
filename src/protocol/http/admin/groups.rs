use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;

use crate::audit::AuditAction;
use crate::rbac::{CreateGroupRequest, Group, GroupId, GroupMember, UpdateGroupRequest};

use super::super::{
    ceiling_refusal, extract_admin_auth, rbac_error_to_response, require_admin_permission,
    require_any_admin_permission, AdminAuth, AppState,
};
use super::common::{reject_system_realm_write, require_group_in_realm, PaginationParams};
use super::roles::parse_user_id_path;
use crate::protocol::role_ceiling::{Grant, Recipient};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateGroupBody {
    name: String,
    slug: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateGroupBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    description: Option<Option<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddGroupMemberBody {
    #[serde(rename = "type")]
    member_type: String,
    id: String,
}

pub(super) fn parse_group_id(raw: &str) -> Result<GroupId, (StatusCode, Json<serde_json::Value>)> {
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

fn record_group(state: &AppState, auth: &AdminAuth, action: AuditAction, group: &Group) {
    let fields = serde_json::json!({ "name": group.name, "slug": group.slug });
    auth.record_change(state, action, ("group", group.id.as_uuid()), &fields);
}

fn record_member(
    state: &AppState,
    auth: &AdminAuth,
    action: AuditAction,
    group_id: &GroupId,
    member: &GroupMember,
) {
    let (member_type, member_id) = match member {
        GroupMember::User(id) => ("user", id.as_uuid()),
        GroupMember::Group(id) => ("group", id.as_uuid()),
    };
    let fields = serde_json::json!({ "member_type": member_type, "member_id": member_id });
    auth.record_change(state, action, ("group", group_id.as_uuid()), &fields);
}

pub(super) async fn admin_list_groups(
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

pub(super) async fn admin_create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateGroupBody>,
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
    match state.rbac.create_group(
        &auth.realm_id,
        &CreateGroupRequest {
            name: body.name,
            slug: body.slug,
            description: body.description,
        },
    ) {
        Ok(g) => {
            record_group(&state, &auth, AuditAction::GroupCreated, &g);
            (StatusCode::CREATED, Json(g)).into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_get_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_update_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateGroupBody>,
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
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    if let Some(slug) = &body.slug {
        let group = match state.rbac.get_group(&auth.realm_id, &group_id) {
            Ok(group) => group,
            Err(e) => return rbac_error_to_response(&e).into_response(),
        };
        if group.is_some_and(|group| group.slug != *slug) {
            let to = Recipient::Group(&group_id);
            if let Err(refusal) = auth.may_grant(&state, &auth.realm_id, [], to).await {
                return refusal;
            }
        }
    }
    match state.rbac.update_group(
        &auth.realm_id,
        &group_id,
        &UpdateGroupRequest {
            name: body.name,
            slug: body.slug,
            description: body.description,
        },
    ) {
        Ok(g) => {
            record_group(&state, &auth, AuditAction::GroupUpdated, &g);
            (StatusCode::OK, Json(g)).into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_group(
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
    let group_id = match parse_group_id(&id) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = crate::protocol::admin_auth::check_group_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &group_id,
        &auth.permissions,
    )
    .await
    {
        return ceiling_refusal(e).into_response();
    }
    match state.rbac.delete_group(&auth.realm_id, &group_id) {
        Ok(()) => {
            let group = ("group", group_id.as_uuid());
            auth.record_change(&state, AuditAction::GroupDeleted, group, &());
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_list_group_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(pagination): Query<PaginationParams>,
) -> axum::response::Response {
    let auth = match extract_admin_auth(&headers, &state).await {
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

pub(super) async fn admin_add_group_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<AddGroupMemberBody>,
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
    if let Err(refusal) = auth
        .may_grant(
            &state,
            &auth.realm_id,
            [Grant::Group(&group_id)],
            Recipient::Member(&member),
        )
        .await
    {
        return refusal;
    }
    match state
        .rbac
        .add_group_member(&auth.realm_id, &group_id, &member)
    {
        Ok(m) => {
            let action = AuditAction::GroupMemberAdded;
            record_member(&state, &auth, action, &group_id, &member);
            (StatusCode::CREATED, Json(m)).into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_remove_group_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, member_id)): Path<(String, String)>,
    Query(params): Query<std::collections::HashMap<String, String>>,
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
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &member,
        &auth.permissions,
    )
    .await
    {
        return ceiling_refusal(e).into_response();
    }
    match state
        .rbac
        .remove_group_member(&auth.realm_id, &group_id, &member)
    {
        Ok(()) => {
            let action = AuditAction::GroupMemberRemoved;
            record_member(&state, &auth, action, &group_id, &member);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}
