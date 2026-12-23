use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::super::{
    ceiling_refusal, extract_admin_auth, identity_error_to_response, rbac_error_to_response,
    require_admin_permission, AdminAuth, AppState,
};
use super::{
    audit_role_change, parse_user_id_path, reject_system_realm_write, require_user_in_realm,
    ChangedRole, PaginationParams,
};
use crate::core::OrganizationId;
use crate::identity::{
    CreateOrganizationRequest, OrgMfaSetting, Organization, OrganizationConfig, OrganizationStatus,
    UpdateOrganizationRequest,
};
use crate::protocol::role_ceiling::{Grant, Recipient};

#[derive(Debug, Serialize)]
struct OrganizationDto {
    id: String,
    slug: String,
    display_name: String,
    status: &'static str,
    member_limit: Option<u32>,
    mfa_required: OrgMfaSetting,
    attributes: BTreeMap<String, String>,
    created_at: i64,
    updated_at: i64,
}

impl From<&Organization> for OrganizationDto {
    fn from(o: &Organization) -> Self {
        Self {
            id: o.id().as_uuid().to_string(),
            slug: o.slug().to_string(),
            display_name: o.name().to_string(),
            status: match o.status() {
                OrganizationStatus::Active => "active",
                OrganizationStatus::Suspended => "suspended",
                OrganizationStatus::Archived => "archived",
            },
            member_limit: o.config().max_members,
            mfa_required: o.config().mfa_required,
            attributes: o.attributes().clone(),
            created_at: o.created_at().as_micros(),
            updated_at: o.updated_at().as_micros(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateOrganizationBody {
    slug: String,
    display_name: String,
    #[serde(default)]
    member_limit: Option<u32>,
    #[serde(default)]
    mfa_required: bool,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateOrganizationBody {
    #[serde(default)]
    slug: Option<serde_json::Value>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    member_limit: Option<u32>,
    #[serde(default)]
    mfa_required: Option<bool>,
    #[serde(default)]
    attributes: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddAdditionalRoleBody {
    role_name: String,
}

fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": "invalid_request", "error_description": message})),
    )
        .into_response()
}

fn org_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "organization not found"})),
    )
        .into_response()
}

fn parse_org_id(raw: &str) -> Result<OrganizationId, Response> {
    let stripped = raw.strip_prefix("org_").unwrap_or(raw);
    uuid::Uuid::parse_str(stripped)
        .map(OrganizationId::new)
        .map_err(|_| bad_request("invalid organization id"))
}

async fn realm_admin(
    headers: &HeaderMap,
    state: &AppState,
    write: bool,
) -> Result<AdminAuth, Response> {
    let auth = extract_admin_auth(headers, state)
        .await
        .map_err(IntoResponse::into_response)?;
    require_admin_permission(&auth, "hearth.realm.admin").map_err(IntoResponse::into_response)?;
    if write {
        reject_system_realm_write(&auth)?;
    }
    Ok(auth)
}

async fn require_org(
    state: &AppState,
    auth: &AdminAuth,
    org: &OrganizationId,
) -> Result<Organization, Response> {
    match state.identity.get_organization(&auth.realm_id, org).await {
        Ok(Some(o)) => Ok(o),
        Ok(None) => Err(org_not_found()),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

pub(super) async fn admin_list_organizations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(pagination): Query<PaginationParams>,
) -> Response {
    let auth = match realm_admin(&headers, &state, false).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let page = pagination.as_page_request();
    match state
        .identity
        .list_organizations(&auth.realm_id, &page)
        .await
    {
        Ok(result) => {
            let end = page.offset + result.items.len() as u64;
            let next_cursor = (end < result.total).then(|| end.to_string());
            let items: Vec<OrganizationDto> = result.items.iter().map(Into::into).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({"items": items, "next_cursor": next_cursor})),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_create_organization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateOrganizationBody>,
) -> Response {
    let auth = match realm_admin(&headers, &state, true).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let request = CreateOrganizationRequest {
        name: body.display_name,
        slug: body.slug,
        description: None,
        config: Some(OrganizationConfig {
            max_members: body.member_limit,
            mfa_required: body.mfa_required.into(),
        }),
        attributes: body.attributes,
    };
    match state
        .identity
        .create_organization(&auth.realm_id, &request)
        .await
    {
        Ok(org) => (StatusCode::CREATED, Json(OrganizationDto::from(&org))).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_get_organization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let auth = match realm_admin(&headers, &state, false).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    match require_org(&state, &auth, &org_id).await {
        Ok(org) => (StatusCode::OK, Json(OrganizationDto::from(&org))).into_response(),
        Err(e) => e,
    }
}

pub(super) async fn admin_update_organization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateOrganizationBody>,
) -> Response {
    let auth = match realm_admin(&headers, &state, true).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if body.slug.is_some() {
        return bad_request("an organization's slug cannot be changed");
    }
    let status = match body.status.as_deref() {
        None => None,
        Some("active") => Some(OrganizationStatus::Active),
        Some("suspended") => Some(OrganizationStatus::Suspended),
        Some(_) => return bad_request("status must be \"active\" or \"suspended\""),
    };
    let current = match require_org(&state, &auth, &org_id).await {
        Ok(org) => org,
        Err(e) => return e,
    };
    if status == Some(OrganizationStatus::Suspended) {
        if let Err(e) = crate::protocol::admin_auth::check_org_admin_ceiling(
            &state.identity,
            state.rbac.as_ref(),
            &auth.realm_id,
            &org_id,
            &auth.permissions,
        )
        .await
        {
            return ceiling_refusal(e).into_response();
        }
    }
    let update = UpdateOrganizationRequest {
        name: body.display_name,
        description: None,
        status,
        config: (body.member_limit.is_some() || body.mfa_required.is_some()).then(|| {
            OrganizationConfig {
                max_members: body.member_limit.or(current.config().max_members),
                mfa_required: body
                    .mfa_required
                    .map_or(current.config().mfa_required, OrgMfaSetting::from),
            }
        }),
        attributes: body.attributes,
    };
    match state
        .identity
        .update_organization(&auth.realm_id, &org_id, &update)
        .await
    {
        Ok(org) => (StatusCode::OK, Json(OrganizationDto::from(&org))).into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_delete_organization(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let auth = match realm_admin(&headers, &state, true).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = require_org(&state, &auth, &org_id).await {
        return e;
    }
    if let Err(e) = crate::protocol::admin_auth::check_org_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &org_id,
        &auth.permissions,
    )
    .await
    {
        return ceiling_refusal(e).into_response();
    }
    match state
        .identity
        .delete_organization(&auth.realm_id, &org_id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn member_target(
    state: &AppState,
    auth: &AdminAuth,
    org: &str,
    user: &str,
) -> Result<(OrganizationId, crate::core::UserId), Response> {
    let org_id = parse_org_id(org)?;
    let user_id = parse_user_id_path(user).map_err(IntoResponse::into_response)?;
    require_org(state, auth, &org_id).await?;
    require_user_in_realm(state, &auth.realm_id, &user_id)?;
    Ok((org_id, user_id))
}

pub(super) async fn admin_list_additional_roles(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
) -> Response {
    let auth = match realm_admin(&headers, &state, false).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (org_id, user_id) = match member_target(&state, &auth, &org, &user).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    match state
        .rbac
        .list_additional_roles(&auth.realm_id, &org_id, &user_id)
    {
        Ok(names) => (StatusCode::OK, Json(serde_json::json!({"items": names}))).into_response(),
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}

fn not_a_member() -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "not_a_member",
            "error_description": "the user is not a member of the organization"
        })),
    )
        .into_response()
}

pub(super) async fn admin_add_additional_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((org, user)): Path<(String, String)>,
    Json(body): Json<AddAdditionalRoleBody>,
) -> Response {
    let auth = match realm_admin(&headers, &state, true).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (org_id, user_id) = match member_target(&state, &auth, &org, &user).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    let role = match state.rbac.get_role_by_name(&auth.realm_id, &body.role_name) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "role not found"})),
            )
                .into_response()
        }
        Err(e) => return rbac_error_to_response(&e).into_response(),
    };
    if let Err(refusal) = auth
        .may_grant(
            &state,
            &auth.realm_id,
            [Grant::Role(&role.id)],
            Recipient::User(&user_id),
        )
        .await
    {
        return refusal;
    }
    match state
        .identity
        .get_membership(&auth.realm_id, &org_id, &user_id)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return not_a_member(),
        Err(e) => return identity_error_to_response(&e).into_response(),
    }
    if let Err(e) = crate::protocol::admin_auth::refuse_admin_role_in_one_organization(
        state.rbac.as_ref(),
        &auth.realm_id,
        &role.id,
    ) {
        return rbac_error_to_response(&e).into_response();
    }
    match state
        .identity
        .grant_organization_role(&auth.realm_id, &org_id, &user_id, &body.role_name)
        .await
    {
        Ok(true) => {
            audit_role_change(
                &state,
                &auth,
                true,
                &crate::rbac::Subject::User(user_id),
                &ChangedRole::Id(&role.id),
                &crate::rbac::Scope::Org { org_id },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => rbac_error_to_response(&crate::rbac::RbacError::RoleNotFound).into_response(),
        Err(crate::identity::IdentityError::NotAMember) => not_a_member(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_remove_additional_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((org, user, role_name)): Path<(String, String, String)>,
) -> Response {
    let auth = match realm_admin(&headers, &state, true).await {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (org_id, user_id) = match member_target(&state, &auth, &org, &user).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    if let Err(e) = crate::protocol::admin_auth::check_user_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &user_id,
        &auth.permissions,
    )
    .await
    {
        return ceiling_refusal(e).into_response();
    }
    match state
        .rbac
        .remove_additional_role(&auth.realm_id, &org_id, &user_id, &role_name)
    {
        Ok(()) => {
            audit_role_change(
                &state,
                &auth,
                false,
                &crate::rbac::Subject::User(user_id),
                &ChangedRole::Name(&role_name),
                &crate::rbac::Scope::Org { org_id },
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => rbac_error_to_response(&e).into_response(),
    }
}
