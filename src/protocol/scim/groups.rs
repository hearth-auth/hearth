use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;

use crate::abuse::{MAX_SCIM_OPERATIONS, SCIM_FILTER_SCAN_LIMIT};
use crate::audit::AuditAction;
use crate::core::{OrganizationId, PageRequest, RealmId, UserId, MAX_PAGE_LIMIT};
use crate::identity::{
    CreateOrganizationRequest, ExternalIdChange, IdentityError, Organization,
    OrganizationMembership, ScimMembersStored, UpdateScimOrganizationRequest,
};
use crate::protocol::admin_auth::{
    self, check_org_admin_ceiling, check_users_admin_ceiling, UserCeilingError,
};
use crate::protocol::audit_log::record_change;
use crate::protocol::http::AppState;
use crate::protocol::scim::auth::{GroupsCaller, ScimAuth};
use crate::protocol::scim::body::ScimBody;
use crate::protocol::scim::error::{
    check_and_write, from_ceiling_error, from_identity_error, ScimError,
};
use crate::protocol::scim::etag::{check_if_match, resource_response, version_of};
use crate::protocol::scim::filter::{self, FilterExpr};
use crate::protocol::scim::mount::{ResourceIdPath, ScimBase};
use crate::protocol::scim::patch_apply::{member_ids, GroupPatch};
use crate::protocol::scim::types::{
    ListQuery, ListResponse, Meta, PatchRequest, ScimGroup, ScimMember, GROUP_SCHEMA,
};

fn group_version(org: &Organization) -> String {
    version_of(org.updated_at())
}

fn provisioning_token_may_write(auth: &ScimAuth, org: &Organization) -> Result<(), ScimError> {
    if auth.provisioning_token && !org.scim_provisioned() {
        return Err(ScimError::forbidden(
            "the SCIM provisioning token may modify only organizations SCIM created",
        ));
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

const MAX_SLUG_BASE: usize = 56;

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
    let slug = out.get(..MAX_SLUG_BASE).unwrap_or(&out).trim_matches('-');
    match slug.len() {
        0 => "group".to_string(),
        1 | 2 => format!("{slug}-grp"),
        _ => slug.to_string(),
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
    let version = group_version(org);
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
) -> Result<Vec<OrganizationMembership>, ScimError> {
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

fn user_member(value: String) -> ScimMember {
    ScimMember {
        value,
        display: None,
        r#type: Some("User".to_string()),
    }
}

fn scim_members(memberships: &[OrganizationMembership]) -> Vec<ScimMember> {
    memberships
        .iter()
        .map(|m| user_member(m.user_id().as_uuid().to_string()))
        .collect()
}

async fn load_members(
    state: &AppState,
    realm_id: &RealmId,
    org_id: &OrganizationId,
) -> Result<Vec<ScimMember>, ScimError> {
    Ok(scim_members(&all_members(state, realm_id, org_id).await?))
}

fn audit(
    state: &AppState,
    auth: &ScimAuth,
    action: AuditAction,
    org_id: &OrganizationId,
    fields: &impl Serialize,
) {
    record_change(
        state.audit.as_ref(),
        auth.audit_context(),
        &auth.realm_id,
        action,
        ("org", org_id.as_uuid()),
        fields,
    );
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

async fn check_member_ceiling(
    state: &AppState,
    auth: &ScimAuth,
    changed: Vec<&UserId>,
) -> Result<(), ScimError> {
    check_users_admin_ceiling(
        &state.identity,
        state.rbac.as_ref(),
        &auth.realm_id,
        changed,
        &auth.actor_permissions,
    )
    .await
    .map_err(member_refusal)
}

fn member_refusal(e: UserCeilingError) -> ScimError {
    from_ceiling_error(
        e,
        "a member this change adds or removes holds admin permissions the caller lacks",
    )
}

fn not_carried_out(mut error: ScimError, part_stored: bool) -> ScimError {
    let outcome = if part_stored {
        "a part of the member changes is stored; send the request again, with the current ETag if \
         it has If-Match"
    } else if error.status.is_server_error() {
        "the change may be stored; read the group before you send the request again"
    } else {
        "nothing was changed"
    };
    error.detail = format!("{}; {outcome}", error.detail);
    error
}

#[derive(Default)]
struct GroupChanges {
    part_stored: bool,
    name: bool,
    external_id: bool,
    members: bool,
}

impl GroupChanges {
    fn attributes(&self) -> Vec<&'static str> {
        [
            ("displayName", self.name),
            ("externalId", self.external_id),
            ("members", self.members),
        ]
        .into_iter()
        .filter_map(|(attribute, differs)| differs.then_some(attribute))
        .collect()
    }
}

async fn store_group(
    state: &AppState,
    auth: &ScimAuth,
    org_id: &OrganizationId,
    headers: &HeaderMap,
    done: &mut GroupChanges,
    read: impl Fn(HashSet<UserId>) -> Result<GroupPatch, ScimError>,
) -> Result<(), ScimError> {
    let realm_id = &auth.realm_id;
    loop {
        let stored = match state.identity.get_organization(realm_id, org_id).await {
            Ok(Some(org)) => org,
            Ok(None) => return Err(ScimError::not_found("group not found")),
            Err(e) => return Err(from_identity_error(&e)),
        };
        let asked_version = if done.part_stored {
            None
        } else {
            check_if_match(headers, stored.updated_at())?
        };
        provisioning_token_may_write(auth, &stored)?;

        let current: HashSet<UserId> = all_members(state, realm_id, org_id)
            .await?
            .iter()
            .map(|m| m.user_id().clone())
            .collect();
        let change = read(current.clone())?;
        let add_members: Vec<UserId> = change.members.difference(&current).cloned().collect();
        let remove_members: Vec<UserId> = current.difference(&change.members).cloned().collect();

        let compared_with_stored = change.replaces_members
            || (!done.part_stored
                && (change.display_name.is_some() || change.external_id != ExternalIdChange::Keep));
        let mut req = UpdateScimOrganizationRequest {
            expected_updated_at: asked_version
                .or_else(|| compared_with_stored.then(|| stored.updated_at())),
            add_members,
            remove_members,
            audit: Some(auth.audit_context()),
            ..UpdateScimOrganizationRequest::default()
        };
        if !done.part_stored {
            let current_id = external_id_of(state, realm_id, &stored).await;
            done.name = change
                .display_name
                .as_deref()
                .is_some_and(|n| n != stored.name());
            done.external_id = match &change.external_id {
                ExternalIdChange::Keep => false,
                ExternalIdChange::Set(id) => current_id.as_ref() != Some(id),
                ExternalIdChange::Clear => current_id.is_some(),
            };
            req.name = change.display_name;
            req.external_id = change.external_id;
        }
        let changes_members = !(req.add_members.is_empty() && req.remove_members.is_empty());
        let stored = admin_auth::check_and_write(|| async {
            let changed = req.add_members.iter().chain(&req.remove_members);
            check_member_ceiling(state, auth, changed.collect()).await?;
            let update = state
                .identity
                .update_scim_organization(realm_id, org_id, &req);
            Ok::<_, ScimError>(update.await)
        });
        match stored.await.map_err(member_refusal)?? {
            Ok(ScimMembersStored::All) => {
                done.members |= changes_members;
                return Ok(());
            }
            Ok(ScimMembersStored::Part) => {
                done.members = true;
                done.part_stored = true;
            }
            Err(IdentityError::VersionMismatch) if asked_version.is_none() => {}
            Err(e) => return Err(from_identity_error(&e)),
        }
    }
}

async fn written_group_response(
    state: &AppState,
    auth: &ScimAuth,
    org_id: &OrganizationId,
    changes: Option<&GroupChanges>,
    base: &ScimBase,
) -> Response {
    let realm_id = &auth.realm_id;
    let ext = state
        .identity
        .get_scim_group_external_id(realm_id, org_id)
        .await
        .ok()
        .flatten();
    match changes {
        None => {
            let action = AuditAction::ScimGroupCreated;
            audit(state, auth, action, org_id, &json!({"external_id": ext}));
        }
        Some(changes) => {
            let fields = json!({"external_id": ext, "changed": changes.attributes()});
            audit(state, auth, AuditAction::ScimGroupUpdated, org_id, &fields);
        }
    }
    let org = match state.identity.get_organization(realm_id, org_id).await {
        Ok(Some(org)) => org,
        Ok(None) => return ScimError::not_found("group not found").into_response(),
        Err(e) => return from_identity_error(&e).into_response(),
    };
    let members = match load_members(state, realm_id, org_id).await {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let scim = group_to_scim(&org, &members, ext, base);
    resource_response(&scim, &group_version(&org))
}

const SLUG_ATTEMPTS: usize = 5;

async fn create_organization_named(
    state: &AppState,
    realm_id: &RealmId,
    body: &ScimGroup,
) -> Result<Organization, IdentityError> {
    let base = slugify(&body.display_name);
    let mut req = CreateOrganizationRequest {
        name: body.display_name.clone(),
        slug: base.clone(),
        description: None,
        config: None,
        attributes: std::collections::BTreeMap::new(),
    };
    let mut attempt = 1;
    loop {
        let created = state
            .identity
            .create_scim_organization(realm_id, &req, body.external_id.as_deref())
            .await;
        match created {
            Err(
                IdentityError::DuplicateOrgSlug
                | IdentityError::ReservedSlug { .. }
                | IdentityError::SlugInCooldown { .. },
            ) if attempt < SLUG_ATTEMPTS => {
                let tail = uuid::Uuid::new_v4().simple().to_string();
                req.slug = format!("{base}-{}", &tail[..6]);
                attempt += 1;
            }
            other => return other,
        }
    }
}

pub async fn create_group(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    base: ScimBase,
    ScimBody(body): ScimBody<ScimGroup>,
) -> Response {
    let desired = match member_ids(&body.members) {
        Ok(ids) => ids,
        Err(e) => return e.into_response(),
    };
    let members: Vec<UserId> = desired.into_iter().collect();
    if let Err(e) = check_members_exist(&state, &auth.realm_id, &members) {
        return e.into_response();
    }
    let created = admin_auth::check_and_write(|| async {
        check_member_ceiling(&state, &auth, members.iter().collect()).await?;
        let created = create_organization_named(&state, &auth.realm_id, &body).await;
        created.map_err(|e| from_identity_error(&e))
    });
    let org = match created
        .await
        .map_err(member_refusal)
        .and_then(|created| created)
    {
        Ok(org) => org,
        Err(e) => return e.into_response(),
    };

    let add_all = |mut current: HashSet<UserId>| {
        current.extend(members.iter().cloned());
        Ok(GroupPatch {
            display_name: None,
            external_id: ExternalIdChange::Keep,
            members: current,
            replaces_members: false,
        })
    };
    if let Err(mut e) = store_group(
        &state,
        &auth,
        org.id(),
        &HeaderMap::new(),
        &mut GroupChanges::default(),
        add_all,
    )
    .await
    {
        let undone = state
            .identity
            .delete_organization(&auth.realm_id, org.id())
            .await;
        e.detail.push_str(if undone.is_ok() {
            "; the group was not created"
        } else {
            "; the incomplete group could not be removed"
        });
        return e.into_response();
    }

    let mut resp = written_group_response(&state, &auth, org.id(), None, &base).await;
    if resp.status() == StatusCode::OK {
        *resp.status_mut() = StatusCode::CREATED;
        if let Ok(location) = HeaderValue::from_str(&group_location(&base, &org)) {
            resp.headers_mut()
                .insert(axum::http::header::LOCATION, location);
        }
    }
    resp
}

pub async fn get_group(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    base: ScimBase,
    ResourceIdPath { id }: ResourceIdPath,
) -> Response {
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

pub async fn list_groups(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    base: ScimBase,
    asked: ListQuery,
) -> Response {
    let ListQuery {
        filter,
        start,
        count,
    } = asked;
    let filter_expr: Option<FilterExpr> = match filter.as_deref() {
        Some(f) => match filter::parse(f, filter::GROUP_ATTRIBUTES) {
            Ok(e) => Some(e),
            Err(e) => return e.into_response(),
        },
        None => None,
    };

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
    ListResponse::new(total, start, slice).into_response()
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

async fn groups_of_user(
    state: &AppState,
    realm_id: &RealmId,
    named: &str,
) -> Result<BTreeSet<OrganizationId>, ScimError> {
    let mut groups = BTreeSet::new();
    let Ok(uuid) = uuid::Uuid::parse_str(named) else {
        return Ok(groups);
    };
    let user_id = UserId::new(uuid);
    let mut cursor: Option<String> = None;
    loop {
        let page = state
            .identity
            .list_user_organizations(realm_id, &user_id, cursor.as_deref(), MEMBER_PAGE)
            .await
            .map_err(|e| from_identity_error(&e))?;
        groups.extend(page.items.iter().map(|m| m.org_id().clone()));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(groups),
        }
    }
}

async fn indexed_groups(
    state: &AppState,
    realm_id: &RealmId,
    expr: &FilterExpr,
    groups_of: &[(&str, BTreeSet<OrganizationId>)],
) -> Result<Option<Vec<OrganizationId>>, ScimError> {
    let mut parts = vec![expr];
    while let Some(part) = parts.pop() {
        match part {
            FilterExpr::And(a, b) => parts.extend([a.as_ref(), b.as_ref()]),
            FilterExpr::Eq("id", filter::Value::Str(id)) => {
                let id = uuid::Uuid::parse_str(id).map(OrganizationId::new);
                return Ok(Some(id.into_iter().collect()));
            }
            FilterExpr::Eq("externalId", filter::Value::Str(id)) => {
                let found = state.identity.find_group_by_scim_external_id(realm_id, id);
                let found = found.await.map_err(|e| from_identity_error(&e))?;
                return Ok(Some(found.iter().map(|org| org.id().clone()).collect()));
            }
            FilterExpr::Eq("members" | "members.value", filter::Value::Str(id)) => {
                let named = groups_of.iter().find(|(named, _)| named == id);
                return Ok(Some(
                    named
                        .map(|(_, groups)| groups.iter().cloned().collect())
                        .unwrap_or_default(),
                ));
            }
            _ => {}
        }
    }
    Ok(None)
}

async fn filtered_groups(
    state: &AppState,
    realm_id: &RealmId,
    expr: &FilterExpr,
    base: &ScimBase,
) -> Result<Vec<GroupRow>, ScimError> {
    let mut groups_of = Vec::new();
    for named in filter::named_members(expr)? {
        groups_of.push((named, groups_of_user(state, realm_id, named).await?));
    }
    let row_if_matching = async |org: Organization| {
        let members: Vec<ScimMember> = groups_of
            .iter()
            .filter(|(_, groups)| groups.contains(org.id()))
            .map(|(named, _)| user_member((*named).to_string()))
            .collect();
        let ext = external_id_of(state, realm_id, &org).await;
        let scim = group_to_scim(&org, &members, ext, base);
        filter::matches_group(expr, &scim).then_some((org, scim.external_id))
    };

    if let Some(candidates) = indexed_groups(state, realm_id, expr, &groups_of).await? {
        let mut matches = Vec::new();
        for id in candidates {
            let org = state.identity.get_organization(realm_id, &id).await;
            if let Some(org) = org.map_err(|e| from_identity_error(&e))? {
                matches.extend(row_if_matching(org).await);
            }
        }
        return Ok(matches);
    }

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
                 {SCIM_FILTER_SCAN_LIMIT} groups. Use eq on id, externalId or members, \
                 or page the list without a filter."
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
            matches.extend(row_if_matching(org).await);
        }
    }
    Ok(matches)
}

pub async fn replace_group(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    ResourceIdPath { id }: ResourceIdPath,
    ScimBody(body): ScimBody<ScimGroup>,
) -> Response {
    let Ok(uuid) = id.parse::<uuid::Uuid>() else {
        return ScimError::not_found("group not found").into_response();
    };
    let org_id = OrganizationId::new(uuid);

    let read = |_| {
        Ok(GroupPatch {
            display_name: Some(body.display_name.clone()),
            external_id: match &body.external_id {
                Some(id) if !id.is_empty() => ExternalIdChange::Set(id.clone()),
                _ => ExternalIdChange::Clear,
            },
            members: member_ids(&body.members)?,
            replaces_members: true,
        })
    };
    update_group(&state, &auth, &org_id, &headers, &base, read).await
}

async fn update_group(
    state: &AppState,
    auth: &ScimAuth,
    org_id: &OrganizationId,
    headers: &HeaderMap,
    base: &ScimBase,
    read: impl Fn(HashSet<UserId>) -> Result<GroupPatch, ScimError>,
) -> Response {
    let mut done = GroupChanges::default();
    if let Err(e) = store_group(state, auth, org_id, headers, &mut done, read).await {
        return not_carried_out(e, done.part_stored).into_response();
    }
    written_group_response(state, auth, org_id, Some(&done), base).await
}

pub async fn patch_group(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    base: ScimBase,
    ResourceIdPath { id }: ResourceIdPath,
    ScimBody(body): ScimBody<PatchRequest>,
) -> Response {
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

    let read = |current| GroupPatch::read(&id, current, &body.operations);
    update_group(&state, &auth, &org_id, &headers, &base, read).await
}

pub async fn delete_group(
    GroupsCaller(auth): GroupsCaller,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ResourceIdPath { id }: ResourceIdPath,
) -> Response {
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
                if let Err(e) = check_if_match(&headers, org.updated_at()) {
                    return e.into_response();
                }
                if let Err(e) = provisioning_token_may_write(&auth, &org) {
                    return e.into_response();
                }
            }
            Ok(None) => return ScimError::not_found("group not found").into_response(),
            Err(e) => return from_identity_error(&e).into_response(),
        }
    }

    check_and_write(|| async {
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
                    &auth,
                    AuditAction::ScimGroupDeleted,
                    &org_id,
                    &json!({}),
                );
                StatusCode::NO_CONTENT.into_response()
            }
            Err(e) => from_identity_error(&e).into_response(),
        }
    })
    .await
}
