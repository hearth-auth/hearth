use crate::protocol::admin_auth::{is_own_operator_account, OWN_ADMIN};
use crate::protocol::operator_turn::Operators;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::audit::{Actor, AuditContext, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::protocol::convert::identity::{
    proto_user_status_to_domain, user_bulk_result_to_proto, void_bulk_result_to_proto,
};
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_admin_auth, identity_error_to_response, proto_to_rest_json, require_admin_permission,
    require_user_admin_ceiling, AppState,
};
use super::common::{scoped_realm, PaginationParams};

pub(super) async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    if let Some(q) = &params.search {
        return search_users_response(&state, &auth.realm_id, q, &params).await;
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
        )
        .await;
    }

    let filter = match UserFieldFilter::from_params(&params) {
        Ok(filter) => filter,
        Err(resp) => return resp,
    };

    if let Some(email) = params.email.as_deref() {
        let user = match state.identity.get_user_by_email(&auth.realm_id, email) {
            Ok(user) => user.filter(|u| filter.matches(u)),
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

    walk_filtered_users(
        &state,
        &auth.realm_id,
        &filter,
        after,
        params.effective_limit(),
    )
    .await
}

async fn search_users_response(
    state: &AppState,
    realm_id: &RealmId,
    q: &str,
    params: &PaginationParams,
) -> Response {
    if q.trim().is_empty() {
        return (
            StatusCode::OK,
            Json(serde_json::json!({"items": [], "next_cursor": null})),
        )
            .into_response();
    }
    match state
        .identity
        .search_users(
            realm_id,
            q,
            &params.as_page_request(),
            None,
            crate::identity::search::SortDir::default(),
        )
        .await
    {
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
    }
}

pub(super) struct UserFieldFilter {
    email_norm: Option<String>,
    username_lower: Option<String>,
    status: Option<crate::identity::UserStatus>,
    attr: Option<(String, String)>,
}

impl UserFieldFilter {
    pub(super) fn from_params(params: &PaginationParams) -> Result<Self, Response> {
        let status_filter = if let Some(s) = &params.status {
            match s.as_str() {
                "active" => Some(crate::identity::UserStatus::Active),
                "disabled" => Some(crate::identity::UserStatus::Disabled),
                "pending_verification" => Some(crate::identity::UserStatus::PendingVerification),
                _ => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"error": "invalid status filter; expected active, disabled, or pending_verification"})),
                    )
                        .into_response());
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
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid attr filter; expected key:value format"
                })),
            )
                .into_response());
        }

        Ok(Self {
            email_norm: params.email.as_deref().map(str::to_lowercase),
            username_lower: params.username.as_deref().map(str::to_lowercase),
            status: status_filter,
            attr: attr_filter,
        })
    }

    pub(super) fn walk(&self) -> crate::identity::search::UserWalk {
        use crate::identity::search::UserWalk;
        self.status.map_or(UserWalk::All, UserWalk::Status)
    }

    pub(super) fn matches(&self, u: &crate::identity::User) -> bool {
        if let Some(ref ef) = self.email_norm {
            if u.email() != ef.as_str() {
                return false;
            }
        }
        if let Some(ref uf) = self.username_lower {
            if !u.display_name().to_lowercase().contains(uf.as_str()) {
                return false;
            }
        }
        if let Some(sf) = self.status {
            if u.status() != sf {
                return false;
            }
        }
        if let Some((ref ak, ref av)) = self.attr {
            if u.attributes().get(ak.as_str()).map(String::as_str) != Some(av.as_str()) {
                return false;
            }
        }
        true
    }
}

async fn walk_filtered_users(
    state: &AppState,
    realm_id: &RealmId,
    filter: &UserFieldFilter,
    after: Option<UserId>,
    limit: usize,
) -> Response {
    let walk = filter.walk();
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut cursor = after;
    let mut walked = 0usize;
    let next_cursor: Option<UserId> = loop {
        let step = match state
            .identity
            .walk_users(realm_id, walk, cursor.as_ref(), crate::core::MAX_PAGE_LIMIT)
            .await
        {
            Ok(step) => step,
            Err(e) => return identity_error_to_response(&e).into_response(),
        };
        walked += crate::core::MAX_PAGE_LIMIT as usize;
        let mut full: Option<UserId> = None;
        for user in step.users.iter().filter(|u| filter.matches(u)) {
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

async fn list_users_page(
    state: &AppState,
    realm_id: &RealmId,
    after: Option<&UserId>,
    limit: usize,
) -> Response {
    let step = match state
        .identity
        .walk_users(
            realm_id,
            crate::identity::search::UserWalk::All,
            after,
            u32::try_from(limit).unwrap_or(u32::MAX).saturating_add(1),
        )
        .await
    {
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

pub(super) async fn admin_create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<pb::CreateUserRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    let request = crate::identity::CreateUserRequest::from(body);

    let identity = state.identity.clone();
    let realm_id = auth.realm_id.clone();
    let admin_actor = auth.user_id.clone();
    let result = match super::run_user_create_admitted(
        async move {
            let audit_ctx = AuditContext {
                actor: Actor::User(admin_actor),
                metadata: Some(crate::audit::AuditMetadata::of(
                    &serde_json::json!({"via": "admin_api"}),
                )),
            };
            identity
                .create_user_attributed(&realm_id, &request, &audit_ctx)
                .await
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

pub(super) async fn admin_get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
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

fn operators<'a>(
    state: &'a AppState,
    auth: &'a super::super::AdminAuth,
    audit: Option<&'a AuditContext>,
) -> Operators<'a> {
    Operators {
        identity: &state.identity,
        rbac: state.rbac.as_ref(),
        realm_id: &auth.realm_id,
        actor: Some(&auth.user_id),
        audit,
    }
}

fn own_account_refusal() -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({"error": "own_account", "error_description": OWN_ADMIN})),
    )
        .into_response()
}

pub(super) async fn admin_update_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<pb::UpdateUserRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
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
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid).await {
        return e.into_response();
    }
    if request
        .status
        .is_some_and(|s| s != crate::identity::UserStatus::Active)
        && is_own_operator_account(&auth.realm_id, &auth.user_id, &uid)
    {
        return own_account_refusal();
    }
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({"via": "admin_api"}),
        )),
    };

    let unproven = if request.status.is_some() {
        match state
            .identity
            .unproven_sign_in_methods(&auth.realm_id, &uid)
            .await
        {
            Ok(methods) => methods,
            Err(e) => return identity_error_to_response(&e).into_response(),
        }
    } else {
        Vec::new()
    };

    match operators(&state, &auth, Some(&audit_ctx))
        .update_user(&uid, &request)
        .await
    {
        Ok(user) => {
            let mut response = (
                StatusCode::OK,
                Json(proto_to_rest_json(&pb::User::from(&user))),
            )
                .into_response();
            let waits = user.status() == crate::identity::UserStatus::PendingVerification;
            if let (false, false, Ok(removed)) = (
                waits,
                unproven.is_empty(),
                HeaderValue::from_str(&unproven.join(", ")),
            ) {
                response
                    .headers_mut()
                    .insert("hearth-removed-sign-in-methods", removed);
            }
            response
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

pub(super) async fn admin_send_password_email(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    use crate::protocol::password_email::{send_password_email, PasswordEmailError};

    let auth = match extract_admin_auth(&headers, &state).await {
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
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid).await {
        return e.into_response();
    }

    let refused = |status: StatusCode, error: &str| {
        (status, Json(serde_json::json!({ "error": error }))).into_response()
    };
    match send_password_email(
        &auth.identity(&state),
        state.email.as_deref(),
        &state.abuse_guards,
        state.audit.as_ref(),
        &state.public_base_url,
        &auth.realm_id,
        &uid,
    )
    .await
    {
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

pub(super) async fn admin_delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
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
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &auth.realm_id, &uid).await {
        return e.into_response();
    }
    if is_own_operator_account(&auth.realm_id, &auth.user_id, &uid) {
        return own_account_refusal();
    }
    let audit_ctx = AuditContext {
        actor: Actor::User(auth.user_id.clone()),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({"via": "admin_api"}),
        )),
    };

    match operators(&state, &auth, Some(&audit_ctx))
        .delete_user(&uid)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpBulkUsersRequest {
    operation: String,
    #[serde(default)]
    users: Vec<pb::CreateUserRequest>,
    #[serde(default)]
    user_ids: Vec<String>,
}

pub(super) async fn admin_bulk_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<HttpBulkUsersRequest>,
) -> impl IntoResponse {
    let auth = match extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_permission(&auth, "hearth.users.admin") {
        return e.into_response();
    }

    match body.operation.as_str() {
        "create" => bulk_create_users_response(&state, &auth, body.users).await,
        "disable" => bulk_disable_users_response(&state, &auth, &body.user_ids).await,
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid operation, expected 'create' or 'disable'"})),
        )
            .into_response(),
    }
}

async fn bulk_create_users_response(
    state: &AppState,
    auth: &super::super::AdminAuth,
    users: Vec<pb::CreateUserRequest>,
) -> Response {
    let requests: Vec<crate::identity::CreateUserRequest> = users
        .into_iter()
        .map(crate::identity::CreateUserRequest::from)
        .collect();

    let identity = state.identity.clone();
    let realm_id = auth.realm_id.clone();
    let outcome = match super::run_user_create_admitted(
        async move { identity.bulk_create_users(&realm_id, &requests).await },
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
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );

            let proto_results: Vec<_> = results.iter().map(user_bulk_result_to_proto).collect();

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

async fn bulk_disable_users_response(
    state: &AppState,
    auth: &super::super::AdminAuth,
    user_ids_raw: &[String],
) -> Response {
    let mut user_ids = Vec::new();
    for id_str in user_ids_raw {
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

    if user_ids
        .iter()
        .any(|uid| is_own_operator_account(&auth.realm_id, &auth.user_id, uid))
    {
        return own_account_refusal();
    }
    for uid in &user_ids {
        if let Err(e) = require_user_admin_ceiling(state, auth, &auth.realm_id, uid).await {
            return e.into_response();
        }
    }

    match operators(state, auth, None).disable_users(&user_ids).await {
        Ok(results) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::BulkUsersDisabled,
                    resource_type: "user".to_string(),
                    resource_id: format!("batch:{}", results.len()),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "admin_api"}),
                    )),
                },
            );

            let proto_results: Vec<_> = results.iter().map(void_bulk_result_to_proto).collect();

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PatchUserRequiredActionsBody {
    #[serde(default)]
    add: Vec<serde_json::Value>,
    #[serde(default)]
    remove: Vec<serde_json::Value>,
}

pub(super) async fn admin_patch_user_required_actions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((realm_id_str, user_id_str)): Path<(String, String)>,
    Json(body): Json<PatchUserRequiredActionsBody>,
) -> impl IntoResponse {
    use crate::audit::AuditAction;
    use crate::identity::UpdateUserRequest;

    let auth = match extract_admin_auth(&headers, &state).await {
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
    let realm_id = match scoped_realm(&state, &auth, RealmId::new(realm_uuid)).await {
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
    if let Err(e) = require_user_admin_ceiling(&state, &auth, &realm_id, &uid).await {
        return e.into_response();
    }

    let add_actions = match parse_required_actions(&body.add) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let remove_actions = match parse_required_actions(&body.remove) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let updated = match state
        .identity
        .update_user(
            &realm_id,
            &uid,
            &UpdateUserRequest {
                add_required_actions: add_actions.clone(),
                remove_required_actions: remove_actions.clone(),
                ..Default::default()
            },
        )
        .await
    {
        Ok(u) => u,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };

    let admin_id = auth.user_id.as_uuid().to_string();
    record_required_action_changes(
        &state,
        &realm_id,
        &uid,
        &admin_id,
        &AuditAction::RequiredActionAssigned,
        &add_actions,
    );
    record_required_action_changes(
        &state,
        &realm_id,
        &uid,
        &admin_id,
        &AuditAction::RequiredActionRemoved,
        &remove_actions,
    );

    (
        StatusCode::OK,
        Json(proto_to_rest_json(&pb::User::from(&updated))),
    )
        .into_response()
}

fn parse_required_actions(
    arr: &[serde_json::Value],
) -> Result<Vec<crate::identity::RequiredAction>, Response> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        if let Ok(a) = serde_json::from_value::<crate::identity::RequiredAction>(v.clone()) {
            out.push(a);
        } else {
            let s = v.as_str().unwrap_or("(non-string)");
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("unknown action type: {s}")})),
            )
                .into_response());
        }
    }
    Ok(out)
}

fn record_required_action_changes(
    state: &AppState,
    realm_id: &RealmId,
    uid: &UserId,
    admin_id: &str,
    action: &crate::audit::AuditAction,
    changed: &[crate::identity::RequiredAction],
) {
    for a in changed {
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: admin_id.to_string(),
                action: action.clone(),
                resource_type: "user".to_string(),
                resource_id: uid.as_uuid().to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                    "action_type": serde_json::to_value(a).unwrap_or(serde_json::Value::Null),
                    "admin_id": admin_id,
                    "via": "admin_api",
                }))),
            },
        );
    }
}
