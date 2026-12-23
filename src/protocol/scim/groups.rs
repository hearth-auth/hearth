use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::abuse::{MAX_SCIM_OPERATIONS, SCIM_FILTER_SCAN_LIMIT};
use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{OrganizationId, PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::{
    CreateOrganizationRequest, Organization, OrganizationRole, UpdateOrganizationRequest,
};
use crate::protocol::admin_auth::{check_org_admin_ceiling, check_users_admin_ceiling};
use crate::protocol::http::AppState;
use crate::protocol::scim::auth::{authenticate, ScimAuth, ScimResource};
use crate::protocol::scim::error::{from_ceiling_error, from_identity_error, ScimError};
use crate::protocol::scim::etag::{check_if_match, resource_response};
use crate::protocol::scim::filter::{self, FilterExpr};
use crate::protocol::scim::mount::{ResourceIdPath, ScimBase};
use crate::protocol::scim::patch_apply::apply_group_patch;
use crate::protocol::scim::types::{
    ListResponse, Meta, PatchRequest, ScimGroup, ScimMember, GROUP_SCHEMA,
};

fn group_version(org: &Organization) -> String {
    format!("W/\"{}\"", org.updated_at().as_micros())
}

fn provisioning_token_may_write(auth: &ScimAuth, org: &Organization) -> Result<(), Response> {
    if auth.provisioning_token && !org.scim_provisioned() {
        return Err(ScimError::forbidden(
            "the SCIM provisioning token may modify only organizations SCIM created",
        )
        .into_response());
    }
    Ok(())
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

fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_hyphen = true;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_hyphen = false;
        } else if !last_hyphen {
            out.push('-');
            last_hyphen = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.len() < 3 {
        format!("{trimmed}-grp")
    } else if trimmed.len() > 63 {
        trimmed[..63].to_string()
    } else {
        trimmed
    }
}

fn group_location(base: &ScimBase, org: &Organization) -> String {
    format!("{}/{}", base.collection("Groups"), org.id().as_uuid())
}

fn group_to_scim(
    org: &Organization,
    members: &[ScimMember],
    external_id: Option<String>,
    base: &ScimBase,
) -> ScimGroup {
    let location = group_location(base, org);
    let version = format!("W/\"{}\"", org.updated_at().as_micros());
    ScimGroup {
        schemas: vec![GROUP_SCHEMA.to_string()],
        id: Some(org.id().as_uuid().to_string()),
        external_id,
        display_name: org.name().to_string(),
        members: members.to_vec(),
        meta: Some(Meta {
            resource_type: "Group".to_string(),
            created: iso8601(org.created_at().as_micros()),
            last_modified: iso8601(org.updated_at().as_micros()),
            location,
            version,
        }),
    }
}

const MEMBER_PAGE: usize = 1000;

async fn all_members(
    state: &AppState,
    realm_id: &RealmId,
    org_id: &OrganizationId,
) -> Result<Vec<crate::identity::OrganizationMembership>, ScimError> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = state
            .identity
            .list_members(realm_id, org_id, cursor.as_deref(), MEMBER_PAGE)
            .await
            .map_err(|e| from_identity_error(&e))?;
        out.extend(page.items);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(out),
        }
    }
}

async fn load_members(
    state: &AppState,
    realm_id: &RealmId,
    org_id: &OrganizationId,
) -> Result<Vec<ScimMember>, ScimError> {
    Ok(all_members(state, realm_id, org_id)
        .await?
        .iter()
        .map(|m| ScimMember {
            value: m.user_id().as_uuid().to_string(),
            display: None,
            r#type: Some("User".to_string()),
        })
        .collect())
}

fn audit(
    state: &AppState,
    realm_id: &RealmId,
    actor: &str,
    action: AuditAction,
    org_id: &OrganizationId,
    external_id: Option<&str>,
) {
    crate::protocol::audit_log::record(
        state.audit.as_ref(),
        &CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: actor.to_string(),
            action,
            resource_type: "organization".to_string(),
            resource_id: org_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &json!({"via": "scim", "external_id": external_id}),
            )),
        },
    );
}

fn desired_member_ids(
    desired: &[ScimMember],
) -> Result<std::collections::HashSet<UserId>, ScimError> {
    desired
        .iter()
        .map(|m| {
            uuid::Uuid::parse_str(&m.value)
                .map(UserId::new)
                .map_err(|_| {
                    ScimError::bad_request(
                        "invalidValue",
                        "a member value is not a user id; nothing was changed",
                    )
                })
        })
        .collect()
}

fn check_members_exist<'u>(
    state: &AppState,
    realm_id: &RealmId,
    ids: impl IntoIterator<Item = &'u UserId>,
) -> Result<(), ScimError> {
    for id in ids {
        match state.identity.get_user(realm_id, id) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(ScimError::bad_request(
                    "invalidValue",
                    format!(
                        "member {} is not a user of this realm; nothing was changed",
                        id.as_uuid()
                    ),
                ))
            }
            Err(e) => return Err(from_identity_error(&e)),
        }
    }
    Ok(())
}

fn stale_members(
    current: &[crate::identity::OrganizationMembership],
    desired: &std::collections::HashSet<UserId>,
) -> Vec<UserId> {
    current
        .iter()
        .filter(|m| !desired.contains(m.user_id()))
        .filter(|m| !matches!(m.role(), OrganizationRole::Owner | OrganizationRole::Admin))
        .map(|m| m.user_id().clone())
        .collect()
}

async fn check_members_ceiling<'u>(
    state: &AppState,
    auth: &ScimAuth,
    changed: impl IntoIterator<Item = &'u UserId>,
) -> Result<(), ScimError> {
    check_users_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        changed,
        &auth.actor_permissions,
    )
    .await
    .map_err(|e| {
        from_ceiling_error(
            e,
            "a member this change adds or removes holds admin permissions the caller lacks",
        )
    })
}

async fn check_member_change(
    state: &AppState,
    auth: &ScimAuth,
    org_id: &OrganizationId,
    desired: &[ScimMember],
) -> Result<(), ScimError> {
    let current = all_members(state, &auth.realm_id, org_id).await?;
    let current_ids: std::collections::HashSet<&UserId> = current
        .iter()
        .map(crate::identity::OrganizationMembership::user_id)
        .collect();
    let desired_ids = desired_member_ids(desired)?;
    let mut changed: Vec<UserId> = desired_ids
        .iter()
        .filter(|id| !current_ids.contains(id))
        .cloned()
        .collect();
    check_members_exist(state, &auth.realm_id, &changed)?;
    changed.extend(stale_members(&current, &desired_ids));
    check_members_ceiling(state, auth, &changed).await
}

async fn reconcile_members(
    state: &AppState,
    auth: &ScimAuth,
    org_id: &OrganizationId,
    desired: &[ScimMember],
) -> Result<(), ScimError> {
    let current = all_members(state, &auth.realm_id, org_id).await?;
    let current_ids: std::collections::HashSet<UserId> =
        current.iter().map(|m| m.user_id().clone()).collect();
    let desired_ids = desired_member_ids(desired)?;
    let to_add: Vec<UserId> = desired_ids.difference(&current_ids).cloned().collect();
    let to_remove = stale_members(&current, &desired_ids);
    apply_membership_diff(
        &to_add,
        &to_remove,
        |id| async move {
            state
                .identity
                .add_member(&auth.realm_id, org_id, &id, OrganizationRole::Member)
                .await
                .map(|_| ())
        },
        |id| async move {
            state
                .identity
                .remove_member(&auth.realm_id, org_id, &id)
                .await
        },
    )
    .await
}

async fn apply_membership_diff<Add, Remove>(
    to_add: &[UserId],
    to_remove: &[UserId],
    mut add: impl FnMut(UserId) -> Add,
    mut remove: impl FnMut(UserId) -> Remove,
) -> Result<(), ScimError>
where
    Add: std::future::Future<Output = Result<(), crate::identity::IdentityError>>,
    Remove: std::future::Future<Output = Result<(), crate::identity::IdentityError>>,
{
    use crate::identity::IdentityError;

    let failed = |step: &str, id: &UserId, e: &IdentityError, added: usize, removed: usize| {
        let cause = from_identity_error(e);
        let status = if cause.status.is_success() {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            cause.status
        };
        tracing::warn!(
            error = %e,
            step,
            added,
            removed,
            "SCIM group membership update failed part-way"
        );
        ScimError::new(
            status,
            format!(
                "membership update failed to {step} member {}: {}; applied {added} of {} \
                 additions and {removed} of {} removals before the failure",
                id.as_uuid(),
                cause.detail,
                to_add.len(),
                to_remove.len(),
            ),
        )
    };
    let mut added = 0usize;
    for id in to_add {
        match add(id.clone()).await {
            Ok(()) | Err(IdentityError::AlreadyMember) => added += 1,
            Err(e) => return Err(failed("add", id, &e, added, 0)),
        }
    }
    let mut removed = 0usize;
    for id in to_remove {
        match remove(id.clone()).await {
            Ok(()) | Err(IdentityError::NotAMember) => removed += 1,
            Err(e) => return Err(failed("remove", id, &e, added, removed)),
        }
    }
    Ok(())
}

async fn updated_group_response(
    state: &AppState,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    fallback: Organization,
    base: &ScimBase,
) -> Response {
    let refreshed = state
        .identity
        .get_organization(realm_id, org_id)
        .await
        .ok()
        .flatten()
        .unwrap_or(fallback);
    let ext = state
        .identity
        .get_scim_group_external_id(realm_id, org_id)
        .await
        .ok()
        .flatten();
    let members = match load_members(state, realm_id, org_id).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let version = group_version(&refreshed);
    let scim = group_to_scim(&refreshed, &members, ext, base);
    resource_response(&scim, &version)
}

pub async fn create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Json(body): Json<ScimGroup>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };

    if let Some(ext) = &body.external_id {
        if let Ok(Some(_)) = state
            .identity
            .find_group_by_scim_external_id(&auth.realm_id, ext)
            .await
        {
            return ScimError::uniqueness("externalId already provisioned").into_response();
        }
    }

    let members = match desired_member_ids(&body.members) {
        Ok(ids) => ids,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_members_exist(&state, &auth.realm_id, &members) {
        return e.into_response();
    }
    if let Err(e) = check_members_ceiling(&state, &auth, &members).await {
        return e.into_response();
    }

    let mut slug = slugify(&body.display_name);
    for _ in 0..3 {
        let exists = state
            .identity
            .get_organization_by_slug(&auth.realm_id, &slug)
            .await
            .is_ok_and(|o| o.is_some());
        if !exists {
            break;
        }
        let tail = uuid::Uuid::new_v4().to_string();
        slug = format!("{}-{}", slug, &tail[..6]);
    }

    let req = CreateOrganizationRequest {
        name: body.display_name.clone(),
        slug,
        description: None,
        config: None,
        attributes: std::collections::BTreeMap::new(),
    };
    let org = match state
        .identity
        .create_scim_organization(&auth.realm_id, &req)
        .await
    {
        Ok(o) => o,
        Err(e) => return from_identity_error(&e).into_response(),
    };

    if let Some(ext) = &body.external_id {
        if let Err(e) = state
            .identity
            .set_scim_group_external_id(&auth.realm_id, org.id(), ext)
            .await
        {
            return from_identity_error(&e).into_response();
        }
    }

    if let Err(e) = reconcile_members(&state, &auth, org.id(), &body.members).await {
        return e.into_response();
    }

    audit(
        &state,
        &auth.realm_id,
        &auth.actor,
        AuditAction::ScimGroupCreated,
        org.id(),
        body.external_id.as_deref(),
    );

    let members = match load_members(&state, &auth.realm_id, org.id()).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let scim = group_to_scim(&org, &members, body.external_id.clone(), &base);
    let mut resp = (StatusCode::CREATED, Json(scim.clone())).into_response();
    if let Ok(location) = HeaderValue::from_str(&group_location(&base, &org)) {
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

pub async fn get_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("group not found").into_response();
    };
    let org_id = OrganizationId::new(uuid);
    match state
        .identity
        .get_organization(&auth.realm_id, &org_id)
        .await
    {
        Ok(Some(org)) => {
            let ext = state
                .identity
                .get_scim_group_external_id(&auth.realm_id, &org_id)
                .await
                .ok()
                .flatten();
            let members = match load_members(&state, &auth.realm_id, &org_id).await {
                Ok(m) => m,
                Err(e) => return e.into_response(),
            };
            let version = group_version(&org);
            let scim = group_to_scim(&org, &members, ext, &base);
            resource_response(&scim, &version)
        }
        Ok(None) => ScimError::not_found("group not found").into_response(),
        Err(e) => from_identity_error(&e).into_response(),
    }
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

pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Query(q): Query<ListQuery>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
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
    let count = q.count.unwrap_or(100).min(MAX_PAGE_LIMIT as usize);
    let listed = match filter_expr {
        None => unfiltered_groups(&state, &auth.realm_id, start, count).await,
        Some(expr) => filtered_groups(&state, &auth.realm_id, &expr, &base)
            .await
            .map(|matches| page_of(matches, start, count)),
    };
    let (total, page) = match listed {
        Ok(listed) => listed,
        Err(e) => return e.into_response(),
    };
    let mut slice: Vec<ScimGroup> = Vec::with_capacity(page.len());
    for (org, external_id) in page {
        let members = match load_members(&state, &auth.realm_id, org.id()).await {
            Ok(m) => m,
            Err(e) => return e.into_response(),
        };
        slice.push(group_to_scim(&org, &members, external_id, &base));
    }
    Json(ListResponse::new(total, start, slice)).into_response()
}

type GroupRow = (Organization, Option<String>);

async fn external_id_of(
    state: &AppState,
    realm_id: &RealmId,
    org: &Organization,
) -> Option<String> {
    state
        .identity
        .get_scim_group_external_id(realm_id, org.id())
        .await
        .ok()
        .flatten()
}

fn page_of(matches: Vec<GroupRow>, start: usize, count: usize) -> (usize, Vec<GroupRow>) {
    let total = matches.len();
    let page = matches
        .into_iter()
        .skip(start.saturating_sub(1))
        .take(count)
        .collect();
    (total, page)
}

async fn unfiltered_groups(
    state: &AppState,
    realm_id: &RealmId,
    start: usize,
    count: usize,
) -> Result<(usize, Vec<GroupRow>), ScimError> {
    let offset = u64::try_from(start.saturating_sub(1)).unwrap_or(u64::MAX);
    let limit = u32::try_from(count).unwrap_or(MAX_PAGE_LIMIT);
    let page = state
        .identity
        .list_organizations(realm_id, &PageRequest::new(offset, limit))
        .await
        .map_err(|e| from_identity_error(&e))?;
    let total = usize::try_from(page.total).unwrap_or(usize::MAX);
    let mut rows = Vec::with_capacity(page.items.len());
    for org in page.items.into_iter().take(count) {
        let ext = external_id_of(state, realm_id, &org).await;
        rows.push((org, ext));
    }
    Ok((total, rows))
}

async fn filtered_groups(
    state: &AppState,
    realm_id: &RealmId,
    expr: &FilterExpr,
    base: &ScimBase,
) -> Result<Vec<GroupRow>, ScimError> {
    let scan_limit = u64::try_from(SCIM_FILTER_SCAN_LIMIT).unwrap_or(u64::MAX);
    let realm_groups = state
        .identity
        .list_organizations(realm_id, &PageRequest::new(0, 1))
        .await
        .map_err(|e| from_identity_error(&e))?
        .total;
    if realm_groups > scan_limit {
        return Err(ScimError::bad_request(
            "tooMany",
            format!(
                "This filter reads every group, and the realm has more than \
                 {SCIM_FILTER_SCAN_LIMIT} groups. Use GET /Groups/{{id}} or page \
                 the list without a filter."
            ),
        ));
    }

    let mut matches = Vec::new();
    let mut offset = 0u64;
    while offset < scan_limit {
        let page = state
            .identity
            .list_organizations(realm_id, &PageRequest::new(offset, MAX_PAGE_LIMIT))
            .await
            .map_err(|e| from_identity_error(&e))?;
        if page.items.is_empty() {
            break;
        }
        offset = offset.saturating_add(page.items.len() as u64);
        for org in page.items {
            let ext = external_id_of(state, realm_id, &org).await;
            let scim = group_to_scim(&org, &[], ext, base);
            if filter::matches_group(expr, &scim) {
                matches.push((org, scim.external_id));
            }
        }
    }
    Ok(matches)
}

pub async fn replace_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
    Json(body): Json<ScimGroup>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("group not found").into_response();
    };
    let org_id = OrganizationId::new(uuid);

    let existing = match state
        .identity
        .get_organization(&auth.realm_id, &org_id)
        .await
    {
        Ok(Some(o)) => o,
        Ok(None) => return ScimError::not_found("group not found").into_response(),
        Err(e) => return from_identity_error(&e).into_response(),
    };

    if let Err(e) = check_if_match(&headers, &group_version(&existing)) {
        return e.into_response();
    }
    if let Err(resp) = provisioning_token_may_write(&auth, &existing) {
        return resp;
    }
    if let Err(e) = check_member_change(&state, &auth, &org_id, &body.members).await {
        return e.into_response();
    }

    let req = UpdateOrganizationRequest {
        name: Some(body.display_name.clone()),
        description: None,
        status: None,
        config: None,
        attributes: None,
    };
    if let Err(e) = state
        .identity
        .update_organization(&auth.realm_id, &org_id, &req)
        .await
    {
        return from_identity_error(&e).into_response();
    }

    match body.external_id.as_deref() {
        Some(ext) if !ext.is_empty() => {
            if let Err(e) = state
                .identity
                .set_scim_group_external_id(&auth.realm_id, &org_id, ext)
                .await
            {
                return from_identity_error(&e).into_response();
            }
        }
        _ => {
            let _ = state
                .identity
                .clear_scim_group_external_id(&auth.realm_id, &org_id)
                .await;
        }
    }

    if let Err(e) = reconcile_members(&state, &auth, &org_id, &body.members).await {
        return e.into_response();
    }

    audit(
        &state,
        &auth.realm_id,
        &auth.actor,
        AuditAction::ScimGroupUpdated,
        &org_id,
        body.external_id.as_deref(),
    );

    updated_group_response(&state, &auth.realm_id, &org_id, existing, &base).await
}

pub async fn patch_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
    Json(body): Json<PatchRequest>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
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
        return ScimError::not_found("group not found").into_response();
    };
    let org_id = OrganizationId::new(uuid);

    let existing = match state
        .identity
        .get_organization(&auth.realm_id, &org_id)
        .await
    {
        Ok(Some(o)) => o,
        Ok(None) => return ScimError::not_found("group not found").into_response(),
        Err(e) => return from_identity_error(&e).into_response(),
    };

    if let Err(e) = check_if_match(&headers, &group_version(&existing)) {
        return e.into_response();
    }
    if let Err(resp) = provisioning_token_may_write(&auth, &existing) {
        return resp;
    }

    let current_ext = state
        .identity
        .get_scim_group_external_id(&auth.realm_id, &org_id)
        .await
        .ok()
        .flatten();
    let members = match load_members(&state, &auth.realm_id, &org_id).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let mut scim = group_to_scim(&existing, &members, current_ext.clone(), &base);
    if let Err(e) = apply_group_patch(&mut scim, &body.operations) {
        return e.into_response();
    }
    if let Err(e) = check_member_change(&state, &auth, &org_id, &scim.members).await {
        return e.into_response();
    }

    if scim.display_name != existing.name() {
        let req = UpdateOrganizationRequest {
            name: Some(scim.display_name.clone()),
            description: None,
            status: None,
            config: None,
            attributes: None,
        };
        if let Err(e) = state
            .identity
            .update_organization(&auth.realm_id, &org_id, &req)
            .await
        {
            return from_identity_error(&e).into_response();
        }
    }

    if scim.external_id != current_ext {
        match scim.external_id.as_deref() {
            Some(ext) if !ext.is_empty() => {
                if let Err(e) = state
                    .identity
                    .set_scim_group_external_id(&auth.realm_id, &org_id, ext)
                    .await
                {
                    return from_identity_error(&e).into_response();
                }
            }
            _ => {
                let _ = state
                    .identity
                    .clear_scim_group_external_id(&auth.realm_id, &org_id)
                    .await;
            }
        }
    }

    if let Err(e) = reconcile_members(&state, &auth, &org_id, &scim.members).await {
        return e.into_response();
    }

    audit(
        &state,
        &auth.realm_id,
        &auth.actor,
        AuditAction::ScimGroupUpdated,
        &org_id,
        scim.external_id.as_deref(),
    );

    updated_group_response(&state, &auth.realm_id, &org_id, existing, &base).await
}

pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ResourceIdPath { id }): Path<ResourceIdPath>,
) -> Response {
    let auth = match authenticate(&headers, &state, ScimResource::Groups).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("group not found").into_response();
    };
    let org_id = OrganizationId::new(uuid);

    if auth.provisioning_token || headers.contains_key(axum::http::header::IF_MATCH) {
        match state
            .identity
            .get_organization(&auth.realm_id, &org_id)
            .await
        {
            Ok(Some(org)) => {
                if let Err(e) = check_if_match(&headers, &group_version(&org)) {
                    return e.into_response();
                }
                if let Err(resp) = provisioning_token_may_write(&auth, &org) {
                    return resp;
                }
            }
            Ok(None) => return ScimError::not_found("group not found").into_response(),
            Err(e) => return from_identity_error(&e).into_response(),
        }
    }

    if let Err(e) = check_org_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        &org_id,
        &auth.actor_permissions,
    )
    .await
    {
        return from_ceiling_error(
            e,
            "a member of this group holds admin permissions the caller lacks",
        )
        .into_response();
    }
    match state
        .identity
        .delete_organization(&auth.realm_id, &org_id)
        .await
    {
        Ok(()) => {
            audit(
                &state,
                &auth.realm_id,
                &auth.actor,
                AuditAction::ScimGroupDeleted,
                &org_id,
                None,
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => from_identity_error(&e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityError;

    fn ids(n: usize) -> Vec<UserId> {
        (0..n).map(|_| UserId::generate()).collect()
    }

    #[tokio::test]
    async fn a_failed_removal_fails_the_request_and_reports_progress() {
        let (add, remove) = (ids(1), ids(3));
        let mut attempted = Vec::new();

        let err = apply_membership_diff(
            &add,
            &remove,
            |_| std::future::ready(Ok(())),
            |id| {
                attempted.push(id.clone());
                std::future::ready(if id == remove[1] {
                    Err(IdentityError::Internal {
                        reason: "disk full".into(),
                    })
                } else {
                    Ok(())
                })
            },
        )
        .await
        .expect_err("a failed removal must fail the request");

        assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            err.detail.contains("failed to remove member")
                && err.detail.contains(&remove[1].as_uuid().to_string())
                && err
                    .detail
                    .contains("applied 1 of 1 additions and 1 of 3 removals"),
            "{}",
            err.detail
        );
        assert_eq!(
            attempted,
            remove[..2].to_vec(),
            "the diff stops at the failure"
        );
    }

    #[tokio::test]
    async fn a_failed_addition_stops_before_removals() {
        let (add, remove) = (ids(2), ids(2));
        let mut removals = 0usize;

        let err = apply_membership_diff(
            &add,
            &remove,
            |id| {
                std::future::ready(if id == add[0] {
                    Err(IdentityError::UserNotFound)
                } else {
                    Ok(())
                })
            },
            |_| {
                removals += 1;
                std::future::ready(Ok(()))
            },
        )
        .await
        .expect_err("a failed addition must fail the request");

        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert!(
            err.detail.contains("failed to add member"),
            "{}",
            err.detail
        );
        assert_eq!(removals, 0);
    }

    #[tokio::test]
    async fn already_applied_steps_are_benign() {
        let (add, remove) = (ids(1), ids(1));

        let mut calls = 0usize;
        apply_membership_diff(
            &add,
            &remove,
            |_| {
                calls += 1;
                std::future::ready(Err(IdentityError::AlreadyMember))
            },
            |_| std::future::ready(Err(IdentityError::NotAMember)),
        )
        .await
        .expect("steps a concurrent change already applied are benign");

        assert_eq!(calls, 1, "the addition was attempted");
    }
}
