use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::super::{ceiling_refusal, identity_error_to_response, AdminAuth, AppState};
use super::common::check_and_write;
use super::gate::{Admin, CallerTenantRealm, RealmAdmin};
use super::orgs::{bad_request, member_target, parse_org_id, require_org};
use super::{parse_user_id_path, require_user_in_realm, PaginationParams};
use crate::core::{InvitationId, OrganizationId, Timestamp, UserId};
use crate::identity::{
    CreateInvitationRequest, IdentityError, InvitationStatus, OrganizationInvitation,
    OrganizationMembership, OrganizationRole,
};
use crate::protocol::invitation_email::{may_invite, send_invitation, Invitation, InviteDelivery};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RoleName {
    Owner,
    Admin,
    Member,
}

impl From<OrganizationRole> for RoleName {
    fn from(role: OrganizationRole) -> Self {
        match role {
            OrganizationRole::Owner => Self::Owner,
            OrganizationRole::Admin => Self::Admin,
            OrganizationRole::Member => Self::Member,
        }
    }
}

impl From<RoleName> for OrganizationRole {
    fn from(role: RoleName) -> Self {
        match role {
            RoleName::Owner => Self::Owner,
            RoleName::Admin => Self::Admin,
            RoleName::Member => Self::Member,
        }
    }
}

#[derive(Debug, Serialize)]
struct MemberDto {
    user_id: String,
    role: RoleName,
    joined_at: i64,
}

impl From<&OrganizationMembership> for MemberDto {
    fn from(m: &OrganizationMembership) -> Self {
        Self {
            user_id: m.user_id().as_uuid().to_string(),
            role: m.role().into(),
            joined_at: m.joined_at().as_micros(),
        }
    }
}

#[derive(Debug, Serialize)]
struct InvitationDto {
    id: String,
    email: String,
    role: RoleName,
    status: &'static str,
    created_at: i64,
    expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_sent: Option<bool>,
}

impl InvitationDto {
    fn at(now: Timestamp, i: &OrganizationInvitation) -> Self {
        Self {
            id: i.id().as_uuid().to_string(),
            email: i.email().to_string(),
            role: i.role().into(),
            status: match i.status() {
                InvitationStatus::Pending if now < i.expires_at() => "pending",
                InvitationStatus::Accepted => "accepted",
                InvitationStatus::Revoked => "revoked",
                InvitationStatus::Pending | InvitationStatus::Expired => "expired",
            },
            created_at: i.created_at().as_micros(),
            expires_at: i.expires_at().as_micros(),
            email_sent: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct ListBody<T> {
    items: Vec<T>,
    next_cursor: Option<String>,
}

fn list_body<S, T: Serialize>(
    items: &[S],
    next_cursor: Option<String>,
    shown: impl Fn(&S) -> T,
) -> Response {
    let items = items.iter().map(shown).collect();
    Json(ListBody { items, next_cursor }).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AddMemberBody {
    user_id: String,
    role: RoleName,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateMemberBody {
    role: RoleName,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InviteBody {
    email: String,
    role: RoleName,
}

async fn outranks(state: &AppState, auth: &AdminAuth, user: &UserId) -> Result<(), Response> {
    crate::protocol::admin_auth::check_user_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        user,
        &auth.permissions,
    )
    .await
    .map_err(|e| ceiling_refusal(e).into_response())
}

pub(super) async fn admin_list_members(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<PaginationParams>,
) -> Response {
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = require_org(&state, &auth, &org_id).await {
        return e;
    }
    let (cursor, limit) = (params.cursor.as_deref(), params.effective_limit());
    match state
        .identity
        .list_members(&auth.realm_id, &org_id, cursor, limit)
        .await
    {
        Ok(page) => list_body(&page.items, page.next_cursor, |m| MemberDto::from(m)),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_add_member(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<AddMemberBody>,
) -> Response {
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let user_id = match parse_user_id_path(&body.user_id) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_org(&state, &auth, &org_id).await {
        return e;
    }
    if let Err(e) = require_user_in_realm(&state, &auth.realm_id, &user_id) {
        return e;
    }
    check_and_write(|| async {
        if let Err(e) = outranks(&state, &auth, &user_id).await {
            return e;
        }
        match auth
            .identity(&state)
            .add_member(&auth.realm_id, &org_id, &user_id, body.role.into())
            .await
        {
            Ok(member) => (StatusCode::CREATED, Json(MemberDto::from(&member))).into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    })
    .await
}

pub(super) async fn admin_update_member(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path((org, user)): Path<(String, String)>,
    Json(body): Json<UpdateMemberBody>,
) -> Response {
    let (org_id, user_id) = match member_target(&state, &auth, &org, &user).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    check_and_write(|| async {
        if let Err(e) = outranks(&state, &auth, &user_id).await {
            return e;
        }
        match auth
            .identity(&state)
            .update_member_role(&auth.realm_id, &org_id, &user_id, body.role.into())
            .await
        {
            Ok(member) => Json(MemberDto::from(&member)).into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    })
    .await
}

pub(super) async fn admin_remove_member(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path((org, user)): Path<(String, String)>,
) -> Response {
    let (org_id, user_id) = match member_target(&state, &auth, &org, &user).await {
        Ok(t) => t,
        Err(e) => return e,
    };
    check_and_write(|| async {
        if let Err(e) = outranks(&state, &auth, &user_id).await {
            return e;
        }
        match auth
            .identity(&state)
            .remove_member(&auth.realm_id, &org_id, &user_id)
            .await
        {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => identity_error_to_response(&e).into_response(),
        }
    })
    .await
}

pub(super) async fn admin_list_invitations(
    Admin { auth, .. }: Admin<RealmAdmin>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<PaginationParams>,
) -> Response {
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = require_org(&state, &auth, &org_id).await {
        return e;
    }
    let (cursor, limit) = (params.cursor.as_deref(), params.effective_limit());
    match state
        .identity
        .list_invitations(&auth.realm_id, &org_id, cursor, limit)
        .await
    {
        Ok(page) => {
            let now = state.clock.now();
            list_body(&page.items, page.next_cursor, |i| InvitationDto::at(now, i))
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

fn address_of_caller(state: &AppState, auth: &AdminAuth) -> String {
    [auth.realm_id.clone(), crate::core::RealmId::system()]
        .iter()
        .find_map(|realm| state.identity.get_user(realm, &auth.user_id).ok()?)
        .map_or_else(|| "An administrator".to_string(), |u| u.email().to_string())
}

pub(super) async fn admin_create_invitation(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<InviteBody>,
) -> Response {
    let org_id = match parse_org_id(&id) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = require_org(&state, &auth, &org_id).await {
        return e;
    }
    let realm = match state.identity.get_realm(&auth.realm_id).await {
        Ok(Some(realm)) => realm,
        Ok(None) => {
            return identity_error_to_response(&IdentityError::RealmNotFound).into_response()
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    if !may_invite(
        state.email.as_deref(),
        &state.abuse_guards,
        state.audit.as_ref(),
        &auth.realm_id,
        &body.email,
    ) {
        let body = serde_json::json!({ "error": "outbound email limit reached" });
        return (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    }
    let request = CreateInvitationRequest {
        org_id: org_id.clone(),
        email: body.email,
        role: body.role.into(),
        invited_by: auth.user_id.clone(),
    };
    let (invitation, token) = match auth
        .identity(&state)
        .create_invitation(&auth.realm_id, &request)
        .await
    {
        Ok(made) => made,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let delivery = send_invitation(
        &state.identity,
        state.email.as_deref(),
        &state.public_base_url,
        &realm,
        &Invitation {
            org_id: &org_id,
            email: invitation.email(),
            token: &token,
            invited_by: &address_of_caller(&state, &auth),
        },
    )
    .await;
    let answer = InvitationDto {
        email_sent: Some(delivery == InviteDelivery::Delivered),
        ..InvitationDto::at(state.clock.now(), &invitation)
    };
    (StatusCode::CREATED, Json(answer)).into_response()
}

async fn is_invitation_of(
    state: &AppState,
    auth: &AdminAuth,
    org: &OrganizationId,
    id: &InvitationId,
) -> Result<bool, IdentityError> {
    let mut cursor = None;
    loop {
        let page = state
            .identity
            .list_invitations(&auth.realm_id, org, cursor.as_deref(), 100)
            .await?;
        if page.items.iter().any(|i| i.id() == id) {
            return Ok(true);
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(false);
        }
    }
}

pub(super) async fn admin_revoke_invitation(
    Admin { auth, .. }: Admin<RealmAdmin, CallerTenantRealm>,
    State(state): State<Arc<AppState>>,
    Path((org, id)): Path<(String, String)>,
) -> Response {
    let org_id = match parse_org_id(&org) {
        Ok(o) => o,
        Err(e) => return e,
    };
    let Ok(id) = uuid::Uuid::parse_str(&id).map(InvitationId::new) else {
        return bad_request("invalid invitation id");
    };
    match is_invitation_of(&state, &auth, &org_id, &id).await {
        Ok(true) => {}
        Ok(false) => {
            let body = serde_json::json!({ "error": "invitation not found" });
            return (StatusCode::NOT_FOUND, Json(body)).into_response();
        }
        Err(e) => return identity_error_to_response(&e).into_response(),
    }
    match auth
        .identity(&state)
        .revoke_invitation(&auth.realm_id, &id)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}
