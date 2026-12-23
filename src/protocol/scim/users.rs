use std::collections::BTreeMap;
use std::sync::Arc;
use tracing::Instrument as _;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::abuse::{MAX_SCIM_OPERATIONS, SCIM_FILTER_SCAN_LIMIT};
use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{RealmId, UserId};
use crate::identity::{
    CreateScimUserRequest, CreateUserRequest, ExternalIdChange, UpdateScimUserRequest,
    UpdateUserRequest, User, UserStatus,
};
use crate::protocol::admin_auth::{check_user_admin_ceiling, is_own_operator_account, OWN_ADMIN};
use crate::protocol::http::AppState;
use crate::protocol::operator_turn::Operators;
use crate::protocol::scim::auth::{authenticate, ScimAuth, ScimResource};
use crate::protocol::scim::body::ScimBody;
use crate::protocol::scim::error::{from_ceiling_error, from_identity_error, ScimError};
use crate::protocol::scim::etag::{check_if_match, resource_response, version_of};
use crate::protocol::scim::filter::{self, FilterExpr};
use crate::protocol::scim::mount::{ResourceIdPath, ScimBase};
use crate::protocol::scim::patch_apply::{UserPatch, ONE_ADDRESS};
use crate::protocol::scim::types::{
    ListResponse, Meta, PatchRequest, ScimEmail, ScimName, ScimUser, USER_SCHEMA,
};

fn user_location(base: &ScimBase, user: &User) -> String {
    format!("{}/{}", base.collection("Users"), user.id().as_uuid())
}

fn user_to_scim(user: &User, external_id: Option<String>, base: &ScimBase) -> ScimUser {
    let location = user_location(base, user);
    let version = user_version(user);
    let name = if user.first_name().is_empty() && user.last_name().is_empty() {
        None
    } else {
        Some(ScimName {
            formatted: Some(
                format!("{} {}", user.first_name(), user.last_name())
                    .trim()
                    .to_string(),
            ),
            given_name: if user.first_name().is_empty() {
                None
            } else {
                Some(user.first_name().to_string())
            },
            family_name: if user.last_name().is_empty() {
                None
            } else {
                Some(user.last_name().to_string())
            },
        })
    };
    ScimUser {
        schemas: vec![USER_SCHEMA.to_string()],
        id: Some(user.id().as_uuid().to_string()),
        external_id,
        user_name: user.email().to_string(),
        display_name: if user.display_name().is_empty() {
            None
        } else {
            Some(user.display_name().to_string())
        },
        name,
        emails: vec![ScimEmail {
            value: user.email().to_string(),
            primary: Some(true),
            r#type: None,
        }],
        active: Some(user.status() == UserStatus::Active),
        meta: Some(Meta {
            resource_type: "User".to_string(),
            created: iso8601(user.created_at().as_micros()),
            last_modified: iso8601(user.updated_at().as_micros()),
            location,
            version,
        }),
    }
}

fn user_version(user: &User) -> String {
    version_of(user.updated_at())
}

fn iso8601(micros: i64) -> String {
    let nanos = i128::from(micros) * 1_000;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

fn login_address(u: &ScimUser) -> Result<&str, ScimError> {
    let named = |email: &ScimEmail| email.value.eq_ignore_ascii_case(&u.user_name);
    let mut primaries = u.emails.iter().filter(|e| e.primary == Some(true));
    if primaries.all(named) && (u.emails.is_empty() || u.emails.iter().any(named)) {
        Ok(&u.user_name)
    } else {
        Err(ScimError::invalid_value(ONE_ADDRESS))
    }
}

fn name_parts(u: &ScimUser) -> (String, String) {
    let name = u.name.clone().unwrap_or_default();
    (
        name.given_name.unwrap_or_default(),
        name.family_name.unwrap_or_default(),
    )
}

fn display_name_or(display_name: &str, first: &str, last: &str, address: &str) -> String {
    let full_name = format!("{first} {last}");
    let candidates = [display_name, full_name.as_str(), address];
    let chosen = candidates.iter().find(|name| !name.trim().is_empty());
    chosen.map_or_else(String::new, |name| name.trim().to_string())
}

const fn status_of(active: bool) -> UserStatus {
    if active {
        UserStatus::Active
    } else {
        UserStatus::Disabled
    }
}

fn audit(
    state: &AppState,
    realm_id: &RealmId,
    actor: &str,
    action: AuditAction,
    user_id: &UserId,
    external_id: Option<&str>,
) {
    let metadata = json!({
        "via": "scim",
        "external_id": external_id,
    });
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: actor.to_string(),
            action,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
        },
    );
}

fn operators<'a>(
    state: &'a AppState,
    auth: &'a ScimAuth,
    actor: Option<&'a UserId>,
) -> Operators<'a> {
    Operators {
        identity: &state.identity,
        rbac: state.rbac.as_ref(),
        realm_id: &auth.realm_id,
        actor,
        audit: None,
    }
}

fn refuse_own_account(auth: &ScimAuth, user_id: &UserId) -> Result<(), Response> {
    let own = auth
        .user()
        .is_some_and(|actor| is_own_operator_account(&auth.realm_id, &actor, user_id));
    if own {
        return Err(ScimError::new(StatusCode::CONFLICT, OWN_ADMIN).into_response());
    }
    Ok(())
}

async fn admin_principal_guard(
    state: &AppState,
    auth: &ScimAuth,
    user_id: &UserId,
    refusal: &str,
) -> Result<(), Response> {
    check_user_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        user_id,
        &auth.actor_permissions,
    )
    .await
    .map_err(|e| from_ceiling_error(e, refusal).into_response())
}

pub async fn create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    ScimBody(body): ScimBody<ScimUser>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    match crate::identity::user_create_gate()
        .admitted(create_user_admitted(&state, &auth, &base, &body))
        .await
    {
        Ok(resp) => resp,
        Err(crate::identity::UserCreateGateError::Overloaded { retry_after }) => {
            let mut resp = ScimError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server is busy creating other users. Please retry shortly.",
            )
            .into_response();
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                HeaderValue::from(retry_after.as_secs().max(1)),
            );
            resp
        }
        Err(e) => {
            tracing::error!(error = %e, "SCIM create_user task failed");
            ScimError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

async fn create_user_admitted(
    state: &AppState,
    auth: &ScimAuth,
    base: &ScimBase,
    body: &ScimUser,
) -> Response {
    let span = tracing::info_span!(
        "hearth.scim.users.create",
        "hearth.realm_id" = %auth.realm_id,
        "hearth.scim.resource_type" = "User",
    );
    async {
        let address = match login_address(body) {
            Ok(address) => address,
            Err(e) => return e.into_response(),
        };
        let (first_name, last_name) = name_parts(body);
        let display_name = display_name_or(
            body.display_name.as_deref().unwrap_or_default(),
            &first_name,
            &last_name,
            address,
        );
        let req = CreateScimUserRequest {
            user: CreateUserRequest {
                email: address.to_string(),
                display_name,
                first_name,
                last_name,
                attributes: BTreeMap::new(),
            },
            status: status_of(body.active.unwrap_or(true)),
            external_id: body.external_id.clone(),
            reuse_reserved_email: auth.provisioning_token,
        };
        let user = match state.identity.create_scim_user(&auth.realm_id, &req).await {
            Ok(u) => u,
            Err(e) => return from_identity_error(&e).into_response(),
        };

        audit(
            state,
            &auth.realm_id,
            &auth.actor,
            AuditAction::ScimUserCreated,
            user.id(),
            body.external_id.as_deref(),
        );

        let scim = user_to_scim(&user, body.external_id.clone(), base);
        let mut resp = (StatusCode::CREATED, Json(scim.clone())).into_response();
        if let Ok(location) = HeaderValue::from_str(&user_location(base, &user)) {
            resp.headers_mut()
                .insert(axum::http::header::LOCATION, location);
        }
        if let Some(m) = &scim.meta {
            if let Ok(v) = HeaderValue::from_str(&m.version) {
                resp.headers_mut().insert(axum::http::header::ETAG, v);
            }
        }
        resp.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/scim+json"),
        );
        resp
    }
    .instrument(span)
    .await
}

pub async fn get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let span = tracing::info_span!(
        "hearth.scim.users.get",
        "hearth.realm_id" = %auth.realm_id,
        "hearth.scim.resource_type" = "User",
        "enduser.id" = %id,
    );
    async {
        let Ok(uuid) = id.parse::<uuid::Uuid>() else {
            return ScimError::not_found("user not found").into_response();
        };
        let user_id = UserId::new(uuid);
        match state.identity.get_user(&auth.realm_id, &user_id) {
            Ok(Some(user)) => {
                let ext = state
                    .identity
                    .get_scim_external_id(&auth.realm_id, &user_id)
                    .await
                    .ok()
                    .flatten();
                let version = user_version(&user);
                let scim = user_to_scim(&user, ext, &base);
                resource_response(&scim, &version)
            }
            Ok(None) => ScimError::not_found("user not found").into_response(),
            Err(e) => from_identity_error(&e).into_response(),
        }
    }
    .instrument(span)
    .await
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default, rename = "startIndex")]
    pub start_index: Option<usize>,
    #[serde(default)]
    pub count: Option<usize>,
}

pub async fn list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Query(q): Query<ListQuery>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    let filter_expr: Option<FilterExpr> = match q.filter.as_deref() {
        Some(f) => match filter::parse(f) {
            Ok(e) => Some(e),
            Err(e) => return e.into_response(),
        },
        None => None,
    };

    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).min(200);

    let Some(expr) = filter_expr else {
        let position = u64::try_from(start - 1).unwrap_or(u64::MAX);
        let limit = u32::try_from(count).unwrap_or(crate::core::MAX_PAGE_LIMIT);
        let page = match state
            .identity
            .list_users_at_position(&auth.realm_id, position, limit)
            .await
        {
            Ok(p) => p,
            Err(e) => return from_identity_error(&e).into_response(),
        };
        let mut resources: Vec<ScimUser> = Vec::with_capacity(page.items.len());
        for user in &page.items {
            resources.push(scim_user_with_external_id(&state, &auth.realm_id, user, &base).await);
        }
        let total = usize::try_from(page.total).unwrap_or(usize::MAX);
        return Json(ListResponse::new(total, start, resources)).into_response();
    };

    let matches = match filtered_users(&state, &auth.realm_id, &expr, &base).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let total = matches.len();
    let slice: Vec<ScimUser> = matches.into_iter().skip(start - 1).take(count).collect();
    Json(ListResponse::new(total, start, slice)).into_response()
}

async fn scim_user_with_external_id(
    state: &AppState,
    realm_id: &RealmId,
    user: &User,
    base: &ScimBase,
) -> ScimUser {
    let ext = state
        .identity
        .get_scim_external_id(realm_id, user.id())
        .await
        .ok()
        .flatten();
    user_to_scim(user, ext, base)
}

enum IndexedEq<'a> {
    Email(&'a str),
    ExternalId(&'a str),
    Id(&'a str),
}

fn indexed_eq(expr: &FilterExpr) -> Option<IndexedEq<'_>> {
    match expr {
        FilterExpr::Eq(attr, filter::Value::Str(value)) => {
            match attr.to_ascii_lowercase().as_str() {
                "username" | "emails.value" => Some(IndexedEq::Email(value)),
                "externalid" => Some(IndexedEq::ExternalId(value)),
                "id" => Some(IndexedEq::Id(value)),
                _ => None,
            }
        }
        FilterExpr::And(a, b) => indexed_eq(a).or_else(|| indexed_eq(b)),
        _ => None,
    }
}

async fn indexed_user(
    state: &AppState,
    realm_id: &RealmId,
    eq: &IndexedEq<'_>,
) -> Result<Option<User>, crate::identity::IdentityError> {
    match eq {
        IndexedEq::Email(email) => match state.identity.get_user_by_email(realm_id, email) {
            Err(crate::identity::IdentityError::InvalidInput { .. }) => Ok(None),
            other => other,
        },
        IndexedEq::ExternalId(external_id) => {
            state
                .identity
                .find_user_by_scim_external_id(realm_id, external_id)
                .await
        }
        IndexedEq::Id(id) => match uuid::Uuid::parse_str(id) {
            Ok(uuid) => state.identity.get_user(realm_id, &UserId::new(uuid)),
            Err(_) => Ok(None),
        },
    }
}

async fn filtered_users(
    state: &AppState,
    realm_id: &RealmId,
    expr: &FilterExpr,
    base: &ScimBase,
) -> Result<Vec<ScimUser>, ScimError> {
    if let Some(eq) = indexed_eq(expr) {
        let user = indexed_user(state, realm_id, &eq)
            .await
            .map_err(|e| from_identity_error(&e))?;
        let mut matches = Vec::new();
        if let Some(user) = user {
            let scim = scim_user_with_external_id(state, realm_id, &user, base).await;
            if filter::matches_user(expr, &scim) {
                matches.push(scim);
            }
        }
        return Ok(matches);
    }

    let scan_limit = u64::try_from(SCIM_FILTER_SCAN_LIMIT).unwrap_or(u64::MAX);
    let realm_users = state
        .identity
        .list_users_at_position(realm_id, 0, 0)
        .await
        .map_err(|e| from_identity_error(&e))?
        .total;
    if realm_users > scan_limit {
        return Err(ScimError::bad_request(
            "tooMany",
            format!(
                "This filter reads every user, and the realm has more than \
                 {SCIM_FILTER_SCAN_LIMIT} users. Use eq on userName, emails.value, \
                 externalId or id."
            ),
        ));
    }

    let mut matches = Vec::new();
    let mut position = 0u64;
    while position < scan_limit {
        let page = state
            .identity
            .list_users_at_position(realm_id, position, crate::core::MAX_PAGE_LIMIT)
            .await
            .map_err(|e| from_identity_error(&e))?;
        if page.items.is_empty() {
            break;
        }
        position = position.saturating_add(page.items.len() as u64);
        for user in &page.items {
            let scim = scim_user_with_external_id(state, realm_id, user, base).await;
            if filter::matches_user(expr, &scim) {
                matches.push(scim);
            }
        }
    }
    Ok(matches)
}

pub async fn replace_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
    ScimBody(body): ScimBody<ScimUser>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("user not found").into_response();
    };
    let user_id = UserId::new(uuid);

    let existing = match state.identity.get_user(&auth.realm_id, &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return ScimError::not_found("user not found").into_response(),
        Err(e) => return from_identity_error(&e).into_response(),
    };

    let expected_updated_at = match check_if_match(&headers, existing.updated_at()) {
        Ok(expected) => expected,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = admin_principal_guard(
        &state,
        &auth,
        &user_id,
        "the caller may not replace a principal holding admin permissions it lacks",
    )
    .await
    {
        return resp;
    }

    if body.active == Some(false) {
        if let Err(resp) = refuse_own_account(&auth, &user_id) {
            return resp;
        }
    }

    let address = match login_address(&body) {
        Ok(address) => address.to_string(),
        Err(e) => return e.into_response(),
    };
    let (first_name, last_name) = name_parts(&body);
    let req = UpdateScimUserRequest {
        user: UpdateUserRequest {
            email: Some(address),
            display_name: body.display_name.clone(),
            first_name: Some(first_name),
            last_name: Some(last_name),
            status: body.active.map(status_of),
            ..UpdateUserRequest::default()
        },
        external_id: match body.external_id.clone() {
            Some(external_id) if !external_id.is_empty() => ExternalIdChange::Set(external_id),
            _ => ExternalIdChange::Clear,
        },
        expected_updated_at,
    };
    let actor = auth.user();
    let user = match operators(&state, &auth, actor.as_ref())
        .update_scim_user(&user_id, &req)
        .await
    {
        Ok(u) => u,
        Err(e) => return from_identity_error(&e).into_response(),
    };

    updated_user_response(&state, &auth, &user, &base).await
}

pub async fn patch_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
    ScimBody(body): ScimBody<PatchRequest>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if body.operations.len() > MAX_SCIM_OPERATIONS {
        return ScimError::payload_too_large(format!(
            "PATCH Operations count exceeds maximum of {MAX_SCIM_OPERATIONS}"
        ))
        .into_response();
    }
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("user not found").into_response();
    };
    let user_id = UserId::new(uuid);

    let existing = match state.identity.get_user(&auth.realm_id, &user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return ScimError::not_found("user not found").into_response(),
        Err(e) => return from_identity_error(&e).into_response(),
    };

    let expected_updated_at = match check_if_match(&headers, existing.updated_at()) {
        Ok(expected) => expected,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) = admin_principal_guard(
        &state,
        &auth,
        &user_id,
        "the caller may not patch a principal holding admin permissions it lacks",
    )
    .await
    {
        return resp;
    }

    let patch = match UserPatch::read(&id, existing.email(), &body.operations) {
        Ok(patch) => patch,
        Err(e) => return e.into_response(),
    };
    if patch.active == Some(false) {
        if let Err(resp) = refuse_own_account(&auth, &user_id) {
            return resp;
        }
    }

    let user = match patched_user_update(&patch, &existing) {
        Ok(user) => user,
        Err(e) => return e.into_response(),
    };
    let req = UpdateScimUserRequest {
        user,
        external_id: patch.external_id,
        expected_updated_at,
    };
    let actor = auth.user();
    let user = match operators(&state, &auth, actor.as_ref())
        .update_scim_user(&user_id, &req)
        .await
    {
        Ok(u) => u,
        Err(e) => return from_identity_error(&e).into_response(),
    };
    updated_user_response(&state, &auth, &user, &base).await
}

fn patched_user_update(patch: &UserPatch, existing: &User) -> Result<UpdateUserRequest, ScimError> {
    let address = patch.login_address()?;
    let display_name = patch.display_name.as_deref().map(|display_name| {
        display_name_or(
            display_name,
            patch.given_name.as_deref().unwrap_or(existing.first_name()),
            patch.family_name.as_deref().unwrap_or(existing.last_name()),
            address.unwrap_or(existing.email()),
        )
    });
    Ok(UpdateUserRequest {
        email: address.map(str::to_string),
        display_name,
        first_name: patch.given_name.clone(),
        last_name: patch.family_name.clone(),
        status: patch.active.map(status_of),
        ..UpdateUserRequest::default()
    })
}

async fn updated_user_response(
    state: &AppState,
    auth: &ScimAuth,
    user: &User,
    base: &ScimBase,
) -> Response {
    let scim = scim_user_with_external_id(state, &auth.realm_id, user, base).await;
    audit(
        state,
        &auth.realm_id,
        &auth.actor,
        AuditAction::ScimUserUpdated,
        user.id(),
        scim.external_id.as_deref(),
    );
    resource_response(&scim, &user_version(user))
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Users).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("user not found").into_response();
    };
    let user_id = UserId::new(uuid);

    if headers.contains_key(axum::http::header::IF_MATCH) {
        match state.identity.get_user(&auth.realm_id, &user_id) {
            Ok(Some(user)) => {
                if let Err(e) = check_if_match(&headers, user.updated_at()) {
                    return e.into_response();
                }
            }
            Ok(None) => return ScimError::not_found("user not found").into_response(),
            Err(e) => return from_identity_error(&e).into_response(),
        }
    }

    if let Err(resp) = admin_principal_guard(
        &state,
        &auth,
        &user_id,
        "the caller may not delete a principal holding admin permissions it lacks",
    )
    .await
    {
        return resp;
    }

    if let Err(resp) = refuse_own_account(&auth, &user_id) {
        return resp;
    }
    let actor = auth.user();
    match operators(&state, &auth, actor.as_ref())
        .delete_user(&user_id)
        .await
    {
        Ok(()) => {
            audit(
                &state,
                &auth.realm_id,
                &auth.actor,
                AuditAction::ScimUserDeleted,
                &user_id,
                None,
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => from_identity_error(&e).into_response(),
    }
}
