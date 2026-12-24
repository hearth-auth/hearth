use super::*;

mod api;
mod create;
mod invitations;
mod members;

pub use api::{
    admin_api_config_reload, admin_api_nav_realms, admin_api_rbac_user_search,
    admin_api_user_search, UserSearchParams,
};
pub use create::{admin_org_create_form, admin_org_create_submit, CreateOrgForm};
pub use invitations::{
    admin_org_invite, admin_org_resend_invite, admin_org_revoke_invite, InviteForm,
};
pub use members::{
    admin_org_add_member, admin_org_member_picker, admin_org_remove_member, admin_org_update_role,
    AddMemberForm, MemberPickerParams, UpdateRoleForm,
};

pub struct MemberRbacRole {
    pub assignment_id: String,
    pub role_id: String,
    pub role_name: String,
    pub permissions: Vec<String>,
}

pub struct MemberPermGrant {
    pub permission: String,
    pub scope_raw: String,
}

pub struct MemberWithAccess {
    pub view: MemberView,
    pub is_last_owner: bool,
    pub rbac_roles: Vec<MemberRbacRole>,
    pub extra_perms: Vec<MemberPermGrant>,
    pub available_permissions: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct OrgListParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
}

impl OrgListParams {
    fn per_page_validated(&self) -> u32 {
        super::pagination::validate_per_page(self.per_page.unwrap_or(DEFAULT_PER_PAGE))
    }

    fn as_page_request(&self) -> crate::core::PageRequest {
        crate::core::PageRequest::from_page_number(
            self.page.unwrap_or(1),
            self.per_page_validated(),
        )
    }

    fn sort_field(&self) -> Option<crate::identity::search::OrgSortField> {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(crate::identity::search::OrgSortField::from_param)
    }

    fn sort_dir(&self) -> crate::identity::search::SortDir {
        self.dir
            .as_deref()
            .map(crate::identity::search::SortDir::from_param)
            .unwrap_or_default()
    }
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/list.html")]
struct OrgListTemplate {
    organizations: Vec<Organization>,
    pagination: PaginationView,
    search_query: String,
    sort_field: String,
    sort_dir: String,
    list_url: String,
    realm_name: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_orgs_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    DedupQuery(params): DedupQuery<OrgListParams>,
) -> Response {
    let search_query = params.q.clone().unwrap_or_default();
    let sort_field = params.sort_field();
    let sort_dir = params.sort_dir();
    let realm_name = target.0.name().to_string();
    let has_search = search_query.len() >= 2;
    let has_sort = sort_field.is_some();

    let result = if has_search || has_sort {
        use crate::identity::search::{OrgSortField, SearchQuery, SortDir};
        state
            .identity
            .list_organizations(
                target.id(),
                &crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT),
            )
            .await
            .map(|page| {
                let matcher = SearchQuery::compile(&search_query);
                let mut filtered: Vec<Organization> = page
                    .items
                    .into_iter()
                    .filter(|o| matcher.matches_any(&[o.name(), o.slug()]))
                    .collect();
                if let Some(field) = sort_field {
                    filtered.sort_by(|a, b| {
                        let ord = match field {
                            OrgSortField::Name => a.name().cmp(b.name()),
                            OrgSortField::Slug => a.slug().cmp(b.slug()),
                        };
                        if sort_dir == SortDir::Desc {
                            ord.reverse()
                        } else {
                            ord
                        }
                    });
                }
                let total = filtered.len() as u64;
                let per_page = params.per_page_validated();
                let per = per_page as usize;
                let offset = ((params.page.unwrap_or(1).saturating_sub(1)) as usize) * per;
                let start = offset.min(filtered.len());
                let end = (start + per).min(filtered.len());
                crate::core::PagedResult::new(
                    filtered[start..end].to_vec(),
                    total,
                    offset as u64,
                    per_page,
                )
            })
    } else {
        state
            .identity
            .list_organizations(target.id(), &params.as_page_request())
            .await
    };

    match result {
        Ok(page) => {
            let base_url = format!("/ui/admin/realms/{realm_name}/organizations");
            let sort_field_str = params.sort.clone().unwrap_or_default();
            let sort_dir_str = params.dir.clone().unwrap_or_default();
            let preserved = super::pagination::join_params(&[
                super::pagination::encode_param("q", &search_query),
                super::pagination::encode_param("sort", &sort_field_str),
                super::pagination::encode_param("dir", &sort_dir_str),
            ]);
            let pagination = PaginationView::new(&page, base_url.clone(), preserved);
            render(&OrgListTemplate {
                organizations: page.items,
                pagination,
                search_query,
                sort_field: sort_field_str,
                sort_dir: sort_dir_str,
                list_url: base_url,
                realm_name,
                chrome: true,
                active: "organizations",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: None,
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "list_organizations failed");
            super::handlers_common::server_error()
        }
    }
}

pub struct MemberView {
    pub membership: OrganizationMembership,
    pub user_name: String,
    pub user_email: String,
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/detail.html")]
struct OrgDetailTemplate {
    org: Organization,
    realm_name: String,
    org_id: String,
    members: Vec<MemberWithAccess>,
    member_count: usize,
    invitations: Vec<OrganizationInvitation>,
    invitation_count: usize,
    pagination: PaginationView,
    max_members: Option<u32>,
    available_roles: Vec<AvailableRole>,
    active_subtab: &'static str,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OrgDetailParams {
    #[serde(default)]
    pub flash: Option<String>,
    #[serde(default)]
    pub flash_kind: Option<String>,
    #[serde(default)]
    pub tab: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

const WHOLE_LIST: usize = u32::MAX as usize;

fn page_of<T: Clone>(all: &[T], params: &OrgDetailParams) -> crate::core::PagedResult<T> {
    let per_page =
        super::pagination::validate_per_page(params.per_page.unwrap_or(DEFAULT_PER_PAGE));
    let pages = all.chunks(per_page as usize);
    let last = u32::try_from(pages.len()).unwrap_or(u32::MAX).max(1);
    let page = params.page.unwrap_or(1).clamp(1, last);
    let at = crate::core::PageRequest::from_page_number(page, per_page);
    let items = all.chunks(per_page as usize).nth(page as usize - 1);
    crate::core::PagedResult::new(
        items.unwrap_or_default().to_vec(),
        all.len() as u64,
        at.offset,
        per_page,
    )
}

pub async fn admin_org_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    Query(params): Query<OrgDetailParams>,
    headers: axum::http::HeaderMap,
) -> Response {
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let org = match state.identity.get_organization(target.id(), &org_id).await {
        Ok(Some(o)) => o,
        Ok(None) => return super::handlers_common::not_found("Organization not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_organization failed");
            return super::handlers_common::server_error();
        }
    };

    let identity = &state.identity;
    let memberships = identity.list_members(target.id(), &org_id, None, WHOLE_LIST);
    let invitations = identity.list_invitations(target.id(), &org_id, None, WHOLE_LIST);
    let (memberships, invitations) = match tokio::try_join!(memberships, invitations) {
        Ok((memberships, invitations)) => (memberships.items, invitations.items),
        Err(e) => {
            tracing::warn!(error = %e, "listing the members or invitations of an organization failed");
            return super::handlers_common::server_error();
        }
    };

    let available_roles = build_org_available_roles(&state, target.id());
    let org_id_str = org_id.as_uuid().to_string();

    let owner_count = owners_among(&memberships);
    let member_count = memberships.len();
    let invitation_count = invitations.len();
    let memberships = page_of(&memberships, &params);
    let invitations = page_of(&invitations, &params);

    let flash = org_detail_flash(&headers, &params);

    let max_members = org.config().max_members;

    let active_subtab = match params.tab.as_deref() {
        Some("members") => "members",
        Some("invitations") => "invitations",
        Some("danger") => "danger",
        _ => "overview",
    };

    let base_url = format!(
        "/ui/admin/realms/{}/organizations/{org_id_str}",
        target.0.name()
    );
    let tab = format!("tab={active_subtab}");
    let pagination = match active_subtab {
        "invitations" => PaginationView::new(&invitations, base_url, tab),
        _ => PaginationView::new(&memberships, base_url, tab),
    };
    let members =
        org_members_with_access(&state, target.id(), &org_id, memberships.items, owner_count);

    let had_flash = flash.is_some();
    let mut response = render(&OrgDetailTemplate {
        org,
        realm_name: target.0.name().to_string(),
        org_id: org_id_str,
        members,
        member_count,
        invitations: invitations.items,
        invitation_count,
        pagination,
        max_members,
        available_roles,
        active_subtab,
        chrome: true,
        active: "organizations",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    });
    if had_flash {
        if let Ok(value) = axum::http::HeaderValue::from_str(&super::templates::clear_flash_cookie(
            state.is_secure_request(&headers),
        )) {
            response
                .headers_mut()
                .append(axum::http::header::SET_COOKIE, value);
        }
    }
    response
}

fn owners_among(memberships: &[OrganizationMembership]) -> usize {
    let owners = memberships
        .iter()
        .filter(|m| m.role() == OrganizationRole::Owner);
    owners.count()
}

fn org_members_with_access(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    memberships: Vec<OrganizationMembership>,
    owner_count: usize,
) -> Vec<MemberWithAccess> {
    memberships
        .into_iter()
        .map(|m| {
            let is_last_owner = m.role() == OrganizationRole::Owner && owner_count == 1;
            let (name, email) = state
                .identity
                .get_user(realm_id, m.user_id())
                .ok()
                .flatten()
                .map_or_else(
                    || (m.user_id().as_uuid().to_string(), String::from("(unknown)")),
                    |u| (u.display_name().to_string(), u.email().to_string()),
                );
            let view = MemberView {
                membership: m,
                user_name: name,
                user_email: email,
            };
            build_member_with_access(state, realm_id, org_id, view, is_last_owner)
        })
        .collect()
}

fn org_detail_flash(headers: &axum::http::HeaderMap, params: &OrgDetailParams) -> Option<Flash> {
    super::templates::take_flash_cookie(headers).or_else(|| {
        params.flash.clone().map(|msg| {
            let kind = params.flash_kind.as_deref().unwrap_or("success");
            if kind == "error" {
                Flash::error(msg)
            } else {
                Flash::success(msg)
            }
        })
    })
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/edit.html")]
struct OrgEditTemplate {
    org: Organization,
    realm_name: String,
    opened: String,
    error: Option<String>,
    form_name: String,
    form_description: String,
    form_status: String,
    form_max_members: Option<u32>,
    form_mfa_required: bool,
    form_attributes: Vec<(String, String)>,
    attr_fields: Vec<(crate::identity::AttributeDefinition, String)>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_org_edit_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
) -> Response {
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    match state.identity.get_organization(target.id(), &org_id).await {
        Ok(Some(org)) => {
            let form = EditOrgForm {
                name: org.name().to_string(),
                description: org.description().to_string(),
                status: format!("{:?}", org.status()),
                max_members: org.config().max_members,
                mfa_required: org.config().mfa_required == OrgMfaSetting::from(true),
                attr_keys: org.attributes().keys().cloned().collect(),
                attr_vals: org.attributes().values().cloned().collect(),
                opened: org_version(&org),
                csrf: String::new(),
            };
            render(&org_edit_page(&state, &session, &target, org, form, None))
        }
        Ok(None) => super::handlers_common::not_found("Organization not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_organization failed");
            super::handlers_common::server_error()
        }
    }
}

fn org_version(org: &Organization) -> String {
    super::handlers_common::version_of(&(
        org.name(),
        org.description(),
        org.status(),
        org.config(),
        org.attributes(),
    ))
}

fn org_edit_page(
    state: &WebState,
    session: &super::auth::UiSession,
    target: &TargetRealm,
    org: Organization,
    form: EditOrgForm,
    error: Option<String>,
) -> OrgEditTemplate {
    let form_attributes: Vec<(String, String)> =
        form.attr_keys.into_iter().zip(form.attr_vals).collect();
    let attr_defs = target
        .0
        .config()
        .attribute_definitions
        .as_ref()
        .map(|d| d.organizations.clone())
        .unwrap_or_default();
    let attr_fields: Vec<(crate::identity::AttributeDefinition, String)> = attr_defs
        .into_iter()
        .map(|def| {
            let val = form_attributes
                .iter()
                .find(|(k, _)| k == &def.key)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            (def, val)
        })
        .collect();
    OrgEditTemplate {
        opened: form.opened,
        form_name: form.name,
        form_description: form.description,
        form_status: form.status,
        form_max_members: form.max_members,
        form_mfa_required: form.mfa_required,
        org,
        realm_name: target.0.name().to_string(),
        error,
        form_attributes,
        attr_fields,
        chrome: true,
        active: "organizations",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    }
}

#[derive(Debug, Deserialize)]
pub struct EditOrgForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub status: String,
    #[serde(
        default,
        deserialize_with = "super::handlers_common::empty_string_as_none"
    )]
    pub max_members: Option<u32>,
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(
        default,
        rename = "attr_key",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_keys: Vec<String>,
    #[serde(
        default,
        rename = "attr_val",
        deserialize_with = "super::handlers_common::string_or_vec"
    )]
    pub attr_vals: Vec<String>,
    #[serde(default)]
    pub opened: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for EditOrgForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        Ok(Self {
            name: super::handlers_common::form_scalar(&p, "name"),
            description: super::handlers_common::form_scalar(&p, "description"),
            status: super::handlers_common::form_scalar(&p, "status"),
            max_members: super::handlers_common::form_opt_u32(&p, "max_members"),
            mfa_required: super::handlers_common::form_scalar(&p, "mfa_required") == "1",
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
            opened: super::handlers_common::form_scalar(&p, "opened"),
            csrf: super::handlers_common::form_scalar(&p, "_csrf"),
        })
    }
}

pub async fn admin_org_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    form: EditOrgForm,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let loaded = state.identity.get_organization(target.id(), &org_id).await;
    if let Err(refusal) = super::handlers_common::opened_record(
        loaded,
        org_version,
        &form.opened,
        "Organization not found",
    ) {
        return refusal;
    }

    let status = match form.status.as_str() {
        "Active" => Some(OrganizationStatus::Active),
        "Suspended" => Some(OrganizationStatus::Suspended),
        _ => None,
    };

    let description = if form.description.trim().is_empty() {
        None
    } else {
        Some(form.description.clone())
    };

    let org_config = Some(OrganizationConfig {
        max_members: form.max_members,
        mfa_required: form.mfa_required.into(),
    });

    let realm_name = target.0.name().to_string();

    let attributes: std::collections::BTreeMap<String, String> = form
        .attr_keys
        .iter()
        .zip(form.attr_vals.iter())
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    match state
        .identity_as(&session)
        .update_organization(
            target.id(),
            &org_id,
            &UpdateOrganizationRequest {
                name: Some(form.name.clone()),
                description,
                status,
                config: org_config,
                attributes: Some(attributes),
            },
        )
        .await
    {
        Ok(_) => Redirect::to(&format!(
            "/ui/admin/realms/{}/organizations/{}",
            realm_name,
            org_id.as_uuid()
        ))
        .into_response(),
        Err(IdentityError::OrganizationNotFound) => {
            super::handlers_common::not_found("Organization not found")
        }
        Err(e @ IdentityError::MfaCannotBeMet) => {
            match state.identity.get_organization(target.id(), &org_id).await {
                Ok(Some(org)) => {
                    let error = Some(e.to_string());
                    let page = org_edit_page(&state, &session, &target, org, form, error);
                    super::templates::render_status(&page, StatusCode::BAD_REQUEST)
                }
                Ok(None) => super::handlers_common::not_found("Organization not found"),
                Err(_) => super::handlers_common::server_error(),
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_organization failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_org_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let realm_name = target.0.name().to_string();

    match state
        .identity_as(&session)
        .delete_organization(target.id(), &org_id)
        .await
    {
        Ok(()) => {
            Redirect::to(&format!("/ui/admin/realms/{realm_name}/organizations")).into_response()
        }
        Err(IdentityError::OrganizationNotFound) => {
            super::handlers_common::not_found("Organization not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "delete_organization failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct BulkDeleteOrgsForm {
    #[serde(default)]
    pub ids: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_orgs_bulk_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<BulkDeleteOrgsForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_name = target.0.name().to_string();
    for raw in form.ids.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let Ok(uuid) = raw.parse::<uuid::Uuid>() else {
            continue;
        };
        let org_id = OrganizationId::new(uuid);
        match state
            .identity_as(&session)
            .delete_organization(target.id(), &org_id)
            .await
        {
            Ok(()) | Err(IdentityError::OrganizationNotFound) => {}
            Err(e) => {
                tracing::warn!(error = %e, org_id = %org_id.as_uuid(), "bulk delete_organization failed");
            }
        }
    }

    Redirect::to(&format!("/ui/admin/realms/{realm_name}/organizations")).into_response()
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_member_row.html")]
struct MemberRowTemplate {
    realm_name: String,
    org_id: String,
    m: MemberWithAccess,
    available_roles: Vec<AvailableRole>,
    csrf: Option<String>,
}

fn is_htmx_request(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("HX-Request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "true")
}

pub(super) async fn render_member_row_with_toast(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm: &RealmId,
    realm_name: &str,
    org_id: &OrganizationId,
    m: OrganizationMembership,
    message: &str,
    kind: &str,
) -> Response {
    let (name, email) = state
        .identity
        .get_user(realm, m.user_id())
        .ok()
        .flatten()
        .map_or_else(
            || (m.user_id().as_uuid().to_string(), String::from("(unknown)")),
            |u| (u.display_name().to_string(), u.email().to_string()),
        );
    let owners_left = count_org_owners(state, realm, org_id).await;
    let is_last_owner = m.role() == OrganizationRole::Owner && owners_left == 1;
    let view = MemberView {
        membership: m,
        user_name: name,
        user_email: email,
    };
    let m_access = build_member_with_access(state, realm, org_id, view, is_last_owner);
    let available_roles = build_org_available_roles(state, realm);
    let tmpl = MemberRowTemplate {
        realm_name: realm_name.to_string(),
        org_id: org_id.as_uuid().to_string(),
        m: m_access,
        available_roles,
        csrf: session.csrf.clone(),
    };
    let mut response = render(&tmpl);
    let json = format!(
        r#"{{"showToast":{{"message":"{}","kind":"{}"}}}}"#,
        message.replace('"', r#"\""#),
        kind.replace('"', r#"\""#),
    );
    if let Ok(val) = axum::http::HeaderValue::from_str(&json) {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("hx-trigger"),
            val,
        );
    }
    response
}

#[derive(Debug, Deserialize)]
pub struct StatusToggleForm {
    #[serde(default)]
    pub status: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_status_toggle(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<StatusToggleForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let new_status = match form.status.as_str() {
        "Active" => OrganizationStatus::Active,
        "Suspended" => OrganizationStatus::Suspended,
        _ => {
            return org_redirect_flash(
                &org_id,
                target.0.name(),
                "Unknown organization status",
                "error",
                secure,
            )
        }
    };

    let mut who = session.as_admin();
    who.metadata = who
        .metadata
        .map(|m| m.with(&serde_json::json!({ "op": "status_change", "status": form.status })));
    match state
        .identity
        .acting_as(who)
        .update_organization(
            target.id(),
            &org_id,
            &UpdateOrganizationRequest {
                name: None,
                description: None,
                status: Some(new_status),
                config: None,
                attributes: None,
            },
        )
        .await
    {
        Ok(_) => {
            let label = match new_status {
                OrganizationStatus::Active => "Organization resumed",
                OrganizationStatus::Suspended => "Organization suspended",
                OrganizationStatus::Archived => "Organization archived",
            };
            org_redirect_flash(&org_id, target.0.name(), label, "success", secure)
        }
        Err(IdentityError::OrganizationNotFound) => {
            super::handlers_common::not_found("Organization not found")
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_organization (status) failed");
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to change status",
                "error",
                secure,
            )
        }
    }
}

pub(super) fn org_redirect_flash(
    org_id: &OrganizationId,
    realm_name: &str,
    message: &str,
    kind: &str,
    secure: bool,
) -> Response {
    let url = format!(
        "/ui/admin/realms/{realm_name}/organizations/{}",
        org_id.as_uuid()
    );
    super::templates::redirect_with_flash(&url, message, kind, secure)
}

fn invite_flash(email: &str, verb: &str, delivery: InviteDelivery) -> (String, &'static str) {
    match delivery {
        InviteDelivery::Delivered => (format!("Invitation {verb} to {email}"), "success"),
        InviteDelivery::TransportFailed => (
            format!(
                "Invitation created for {email}, but the email could not be delivered. \
                 Check the server log and the email transport configuration."
            ),
            "error",
        ),
        InviteDelivery::NoTransport => (
            format!(
                "Invitation created for {email}, but no email transport is configured, \
                 so nothing was sent."
            ),
            "error",
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InviteDelivery {
    Delivered,
    TransportFailed,
    NoTransport,
}

fn parse_org_role(s: &str) -> OrganizationRole {
    match s {
        "Owner" => OrganizationRole::Owner,
        "Admin" => OrganizationRole::Admin,
        _ => OrganizationRole::Member,
    }
}

fn org_role_to_relation(role: OrganizationRole) -> &'static str {
    match role {
        OrganizationRole::Owner => "owner",
        OrganizationRole::Admin => "admin",
        OrganizationRole::Member => "member",
    }
}

fn mirror_org_member_added(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    user_id: &crate::core::UserId,
    role: OrganizationRole,
) {
    let relation = org_role_to_relation(role);
    audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        true,
        "org",
        &org_id.as_uuid().to_string(),
        relation,
    );
}

fn mirror_org_role_changed(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    user_id: &crate::core::UserId,
    old: OrganizationRole,
    new: OrganizationRole,
) {
    if old == new {
        return;
    }
    let old_rel = org_role_to_relation(old);
    let new_rel = org_role_to_relation(new);
    audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        false,
        "org",
        &org_id.as_uuid().to_string(),
        old_rel,
    );
    audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        true,
        "org",
        &org_id.as_uuid().to_string(),
        new_rel,
    );
}

fn mirror_org_member_removed(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    user_id: &crate::core::UserId,
    role: OrganizationRole,
) {
    let relation = org_role_to_relation(role);
    audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        false,
        "org",
        &org_id.as_uuid().to_string(),
        relation,
    );
}

fn build_member_with_access(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    org_id: &OrganizationId,
    view: MemberView,
    is_last_owner: bool,
) -> MemberWithAccess {
    let uid = view.membership.user_id();
    let org_scope = crate::rbac::Scope::Org {
        org_id: org_id.clone(),
    };
    let rbac_roles: Vec<MemberRbacRole> = state
        .rbac
        .list_user_assignments(realm_id, uid)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.scope == org_scope)
        .filter_map(|a| {
            let role = state.rbac.get_role(realm_id, &a.role_id).ok().flatten();
            if let Some(ref r) = role {
                if r.scope_kind == crate::rbac::RoleScopeKind::Realm {
                    return None;
                }
            }
            let (role_name, mut permissions) = match role {
                Some(r) => {
                    let perms: Vec<String> = r
                        .permissions
                        .iter()
                        .map(|p| p.as_str().to_string())
                        .collect();
                    (r.name, perms)
                }
                None => (a.role_id.as_uuid().to_string(), Vec::new()),
            };
            permissions.sort_unstable();
            permissions.dedup();
            Some(MemberRbacRole {
                assignment_id: a.id.as_uuid().to_string(),
                role_id: a.role_id.as_uuid().to_string(),
                role_name,
                permissions,
            })
        })
        .collect();
    let scope_raw = format!("org:{}", org_id.as_uuid());
    let extra_perms: Vec<MemberPermGrant> = state
        .rbac
        .list_user_permissions(realm_id, uid)
        .unwrap_or_default()
        .into_iter()
        .filter(|g| g.scope == org_scope)
        .map(|g| MemberPermGrant {
            permission: g.permission.into_string(),
            scope_raw: scope_raw.clone(),
        })
        .collect();
    let mut already_held: std::collections::HashSet<String> =
        extra_perms.iter().map(|p| p.permission.clone()).collect();
    for r in &rbac_roles {
        for p in &r.permissions {
            already_held.insert(p.clone());
        }
    }
    let available_permissions: Vec<String> = collect_org_permissions(state, realm_id)
        .into_iter()
        .filter(|p| !already_held.contains(p))
        .collect();
    MemberWithAccess {
        view,
        is_last_owner,
        rbac_roles,
        extra_perms,
        available_permissions,
    }
}

async fn count_org_owners(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    org_id: &OrganizationId,
) -> usize {
    state
        .identity
        .list_members(realm_id, org_id, None, WHOLE_LIST)
        .await
        .map_or(0, |page| owners_among(&page.items))
}

fn build_org_available_roles(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<AvailableRole> {
    state
        .rbac
        .list_roles(realm_id, None, usize::MAX)
        .map(|p| p.items)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            matches!(
                r.scope_kind,
                crate::rbac::RoleScopeKind::Organization | crate::rbac::RoleScopeKind::Any
            )
        })
        .map(|r| {
            let mut perms: Vec<String> = r
                .permissions
                .iter()
                .map(|p| p.as_str().to_string())
                .collect();
            perms.sort_unstable();
            AvailableRole {
                id: r.id.as_uuid().to_string(),
                name: r.name,
                description: r.description.unwrap_or_default(),
                scope_kind: format!("{:?}", r.scope_kind),
                permissions: perms,
            }
        })
        .collect()
}
