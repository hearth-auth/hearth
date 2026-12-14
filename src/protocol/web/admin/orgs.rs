use super::*;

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
#[allow(clippy::struct_excessive_bools)]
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
                let per = params.per_page_validated() as usize;
                let offset = ((params.page.unwrap_or(1).saturating_sub(1)) as usize) * per;
                let start = offset.min(filtered.len());
                let end = (start + per).min(filtered.len());
                crate::core::PagedResult::new(
                    filtered[start..end].to_vec(),
                    total,
                    offset as u64,
                    per as u32,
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

#[derive(Template)]
#[template(path = "ui/admin/organizations/new.html")]
struct OrgNewTemplate {
    error: Option<String>,
    realm_name: String,
    form_name: String,
    form_slug: String,
    form_description: String,
    form_max_members: Option<u32>,
    form_mfa_required: bool,
    attr_definitions: Vec<crate::identity::AttributeDefinition>,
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

pub async fn admin_org_create_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let attr_definitions = target
        .0
        .config()
        .attribute_definitions
        .as_ref()
        .map(|d| d.organizations.clone())
        .unwrap_or_default();
    render(&OrgNewTemplate {
        error: None,
        realm_name: target.0.name().to_string(),
        form_name: String::new(),
        form_slug: String::new(),
        form_description: String::new(),
        form_max_members: None,
        form_mfa_required: false,
        attr_definitions,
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

#[derive(Debug, Deserialize)]
pub struct CreateOrgForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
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
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for CreateOrgForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(|e| e.into_response())?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        Ok(Self {
            name: super::handlers_common::form_scalar(&p, "name"),
            slug: super::handlers_common::form_scalar(&p, "slug"),
            description: super::handlers_common::form_scalar(&p, "description"),
            max_members: super::handlers_common::form_opt_u32(&p, "max_members"),
            mfa_required: super::handlers_common::form_scalar(&p, "mfa_required") == "1",
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
            csrf: super::handlers_common::form_scalar(&p, "_csrf"),
        })
    }
}

#[allow(clippy::too_many_lines)]
pub async fn admin_org_create_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    form: CreateOrgForm,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let description = if form.description.trim().is_empty() {
        None
    } else {
        Some(form.description.clone())
    };

    let config = Some(OrganizationConfig {
        max_members: form.max_members,
        mfa_required: form.mfa_required.into(),
    });

    let realm_name = target.0.name().to_string();

    let attr_definitions = target
        .0
        .config()
        .attribute_definitions
        .as_ref()
        .map(|d| d.organizations.clone())
        .unwrap_or_default();

    let attributes: std::collections::BTreeMap<String, String> = form
        .attr_keys
        .iter()
        .zip(form.attr_vals.iter())
        .filter(|(k, v)| !k.is_empty() && !v.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    match state
        .identity
        .create_organization(
            target.id(),
            &CreateOrganizationRequest {
                name: form.name.clone(),
                slug: form.slug.clone(),
                description,
                config,
                attributes,
            },
        )
        .await
    {
        Ok(org) => {
            audit_org_event(&state, &session, &target.0, org.id(), "create");
            if session.realm_id == *target.id() {
                match state
                    .identity
                    .add_member(
                        target.id(),
                        org.id(),
                        &session.user_id,
                        OrganizationRole::Owner,
                    )
                    .await
                {
                    Ok(_) => {
                        mirror_org_member_added(
                            &state,
                            &session,
                            target.id(),
                            org.id(),
                            &session.user_id,
                            OrganizationRole::Owner,
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            org_id = %org.id().as_uuid(),
                            "auto-add creator as owner failed; org was created without an owner"
                        );
                    }
                }
            }
            Redirect::to(&format!(
                "/ui/admin/realms/{}/organizations/{}",
                realm_name,
                org.id().as_uuid()
            ))
            .into_response()
        }
        Err(IdentityError::DuplicateOrgSlug) => render(&OrgNewTemplate {
            error: Some("An organization with that slug already exists.".to_string()),
            realm_name: realm_name.clone(),
            form_name: form.name,
            form_slug: form.slug,
            form_description: form.description,
            form_max_members: form.max_members,
            form_mfa_required: form.mfa_required,
            attr_definitions: attr_definitions.clone(),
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
        }),
        Err(e) => {
            tracing::warn!(error = %e, "create_organization failed");
            render(&OrgNewTemplate {
                error: Some(format!("Unable to create organization: {e}")),
                realm_name: realm_name.clone(),
                form_name: form.name,
                form_slug: form.slug,
                form_description: form.description,
                form_max_members: form.max_members,
                form_mfa_required: form.mfa_required,
                attr_definitions,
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
}

#[allow(clippy::too_many_lines)]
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

    let memberships = state
        .identity
        .list_members(target.id(), &org_id, None, 100)
        .await
        .map(|p| p.items)
        .unwrap_or_default();

    let available_roles = build_org_available_roles(&state, target.id());
    let org_id_str = org_id.as_uuid().to_string();

    let owner_count = memberships
        .iter()
        .filter(|m| m.role() == OrganizationRole::Owner)
        .count();

    let members: Vec<MemberWithAccess> = memberships
        .into_iter()
        .map(|m| {
            let is_last_owner = m.role() == OrganizationRole::Owner && owner_count == 1;
            let (name, email) = state
                .identity
                .get_user(target.id(), m.user_id())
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
            build_member_with_access(&state, target.id(), &org_id, view, is_last_owner)
        })
        .collect();

    let invitations = state
        .identity
        .list_invitations(target.id(), &org_id, None, 100)
        .await
        .map(|p| p.items)
        .unwrap_or_default();

    let flash = super::templates::take_flash_cookie(&headers).or_else(|| {
        params.flash.clone().map(|msg| {
            let kind = params.flash_kind.as_deref().unwrap_or("success");
            if kind == "error" {
                Flash::error(msg)
            } else {
                Flash::success(msg)
            }
        })
    });

    let max_members = org.config().max_members;
    let member_count = members.len();

    let active_subtab = match params.tab.as_deref() {
        Some("members") => "members",
        Some("invitations") => "invitations",
        Some("danger") => "danger",
        _ => "overview",
    };

    let had_flash = flash.is_some();
    let mut response = render(&OrgDetailTemplate {
        org,
        realm_name: target.0.name().to_string(),
        org_id: org_id_str,
        members,
        member_count,
        invitations,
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

#[derive(Template)]
#[template(path = "ui/admin/organizations/edit.html")]
struct OrgEditTemplate {
    org: Organization,
    realm_name: String,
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
            let form_attributes: Vec<(String, String)> = org
                .attributes()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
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
            render(&OrgEditTemplate {
                form_name: org.name().to_string(),
                form_description: org.description().to_string(),
                form_status: format!("{:?}", org.status()),
                form_max_members: org.config().max_members,
                form_mfa_required: org.config().mfa_required == OrgMfaSetting::from(true),
                org,
                realm_name: target.0.name().to_string(),
                error: None,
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
            })
        }
        Ok(None) => super::handlers_common::not_found("Organization not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_organization failed");
            super::handlers_common::server_error()
        }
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
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for EditOrgForm {
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(|e| e.into_response())?;
        let p = super::handlers_common::collect_form_pairs(&bytes);
        Ok(Self {
            name: super::handlers_common::form_scalar(&p, "name"),
            description: super::handlers_common::form_scalar(&p, "description"),
            status: super::handlers_common::form_scalar(&p, "status"),
            max_members: super::handlers_common::form_opt_u32(&p, "max_members"),
            mfa_required: super::handlers_common::form_scalar(&p, "mfa_required") == "1",
            attr_keys: super::handlers_common::form_vec(&p, "attr_key"),
            attr_vals: super::handlers_common::form_vec(&p, "attr_val"),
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
        .identity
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
        Ok(_) => {
            audit_org_event(&state, &session, &target.0, &org_id, "update");
            Redirect::to(&format!(
                "/ui/admin/realms/{}/organizations/{}",
                realm_name,
                org_id.as_uuid()
            ))
            .into_response()
        }
        Err(IdentityError::OrganizationNotFound) => {
            super::handlers_common::not_found("Organization not found")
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
        .identity
        .delete_organization(target.id(), &org_id)
        .await
    {
        Ok(()) => {
            audit_org_event(&state, &session, &target.0, &org_id, "delete");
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
            .identity
            .delete_organization(target.id(), &org_id)
            .await
        {
            Ok(()) => audit_org_event(&state, &session, &target.0, &org_id, "delete"),
            Err(IdentityError::OrganizationNotFound) => {}
            Err(e) => {
                tracing::warn!(error = %e, org_id = %org_id.as_uuid(), "bulk delete_organization failed");
            }
        }
    }

    Redirect::to(&format!("/ui/admin/realms/{realm_name}/organizations")).into_response()
}

#[derive(Debug, Deserialize)]
pub struct AddMemberForm {
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_add_member(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AddMemberForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let user_id = match form.user_id.trim().parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => {
            return org_redirect_flash(
                &org_id,
                target.0.name(),
                "Invalid user selection",
                "error",
                secure,
            );
        }
    };

    let role = parse_org_role(&form.role);

    match state
        .identity
        .add_member(target.id(), &org_id, &user_id, role)
        .await
    {
        Ok(_) => {
            mirror_org_member_added(&state, &session, target.id(), &org_id, &user_id, role);
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Member added successfully",
                "success",
                secure,
            )
        }
        Err(IdentityError::AlreadyMember) => org_redirect_flash(
            &org_id,
            target.0.name(),
            "User is already a member",
            "error",
            secure,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "add_member failed");
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to add member",
                "error",
                secure,
            )
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_member_picker_rows.html")]
#[allow(dead_code)]
struct MemberPickerRowsTemplate {
    realm_name: String,
    org_id: String,
    users: Vec<User>,
    query: String,
    next_cursor: Option<String>,
    csrf: Option<String>,
    available_roles: Vec<AvailableRole>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_member_row.html")]
#[allow(dead_code)]
struct MemberRowTemplate {
    realm_name: String,
    org_id: String,
    m: MemberWithAccess,
    available_roles: Vec<AvailableRole>,
    csrf: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MemberPickerParams {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub cursor: Option<String>,
}

impl MemberPickerParams {
    pub(super) fn as_page_request(&self, per_page: u32) -> crate::core::PageRequest {
        let offset: u64 = self
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        crate::core::PageRequest::new(offset, per_page)
    }
}

pub async fn admin_org_member_picker(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    Query(params): Query<MemberPickerParams>,
) -> Response {
    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let query = params.q.trim().to_string();
    let (users, next_cursor) = if query.len() >= 2 {
        match state
            .identity
            .search_users(
                target.id(),
                &query,
                &params.as_page_request(20),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
        {
            Ok(r) => {
                let nc = PaginationParams::next_cursor_from(&r);
                (r.items, nc)
            }
            Err(e) => {
                tracing::warn!(error = %e, "member picker search_users failed");
                (Vec::new(), None)
            }
        }
    } else {
        match state
            .identity
            .list_users(target.id(), &params.as_page_request(20))
            .await
        {
            Ok(p) => {
                let nc = PaginationParams::next_cursor_from(&p);
                (p.items, nc)
            }
            Err(e) => {
                tracing::warn!(error = %e, "member picker list_users failed");
                (Vec::new(), None)
            }
        }
    };

    let org_id_str = org_id.as_uuid().to_string();

    let available_roles = build_org_available_roles(&state, target.id());
    render(&MemberPickerRowsTemplate {
        realm_name: target.0.name().to_string(),
        org_id: org_id_str,
        users,
        query,
        next_cursor,
        csrf: session.csrf.clone(),
        available_roles,
        product_name: String::new(),
        logo_url: String::new(),
        realm_theme_url: None,
        inline_theme_css: None,
    })
}

pub async fn admin_org_remove_member(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let is_htmx = is_htmx_request(&headers);

    let prior_role = state
        .identity
        .get_membership(target.id(), &org_id, &user_id)
        .await
        .ok()
        .flatten()
        .map(|m| m.role());

    match state
        .identity
        .remove_member(target.id(), &org_id, &user_id)
        .await
    {
        Ok(()) => {
            if let Some(role) = prior_role {
                mirror_org_member_removed(&state, &session, target.id(), &org_id, &user_id, role);
            }
            if is_htmx {
                super::templates::htmx_toast_response("Member removed", "success")
            } else {
                org_redirect_flash(
                    &org_id,
                    target.0.name(),
                    "Member removed",
                    "success",
                    secure,
                )
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "remove_member failed");
            let msg = format!("{e}");
            if is_htmx {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    return render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        &msg,
                        "error",
                    )
                    .await;
                }
                super::templates::htmx_toast_response(&msg, "error")
            } else {
                org_redirect_flash(&org_id, target.0.name(), &msg, "error", secure)
            }
        }
    }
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
pub struct UpdateRoleForm {
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_update_role(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, uid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<UpdateRoleForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let user_id = match uid.parse::<uuid::Uuid>() {
        Ok(u) => crate::core::UserId::new(u),
        Err(_) => return super::handlers_common::not_found("User not found"),
    };

    let new_role = parse_org_role(&form.role);
    let is_htmx = is_htmx_request(&headers);
    let old_role = state
        .identity
        .get_membership(target.id(), &org_id, &user_id)
        .await
        .ok()
        .flatten()
        .map(|m| m.role());

    match state
        .identity
        .update_member_role(target.id(), &org_id, &user_id, new_role)
        .await
    {
        Ok(_) => {
            if let Some(old) = old_role {
                mirror_org_role_changed(
                    &state,
                    &session,
                    target.id(),
                    &org_id,
                    &user_id,
                    old,
                    new_role,
                );
            } else {
                mirror_org_member_added(&state, &session, target.id(), &org_id, &user_id, new_role);
            }
            if is_htmx {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        "Role updated",
                        "success",
                    )
                    .await
                } else {
                    super::templates::htmx_toast_response("Role updated", "success")
                }
            } else {
                org_redirect_flash(&org_id, target.0.name(), "Role updated", "success", secure)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_member_role failed");
            let msg = format!("{e}");
            if is_htmx {
                if let Ok(Some(m)) = state
                    .identity
                    .get_membership(target.id(), &org_id, &user_id)
                    .await
                {
                    return render_member_row_with_toast(
                        &state,
                        &session,
                        target.id(),
                        target.0.name(),
                        &org_id,
                        m,
                        &msg,
                        "error",
                    )
                    .await;
                }
                super::templates::htmx_toast_response(&msg, "error")
            } else {
                org_redirect_flash(&org_id, target.0.name(), &msg, "error", secure)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct InviteForm {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn admin_org_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<InviteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let role = parse_org_role(&form.role);

    match state
        .identity
        .create_invitation(
            target.id(),
            &CreateInvitationRequest {
                org_id: org_id.clone(),
                email: form.email.clone(),
                role,
                invited_by: session.user_id.clone(),
            },
        )
        .await
    {
        Ok((_invitation, token)) => {
            let mut delivery = InviteDelivery::NoTransport;
            if let Some(ref email_service) = state.email {
                let org_name = state
                    .identity
                    .get_organization(target.id(), &org_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| "your organization".to_string(), |o| o.name().to_string());

                let base_url = state
                    .config
                    .as_ref()
                    .and_then(|c| c.onboarding.base_url.clone())
                    .unwrap_or_else(|| "https://hearth.local".to_string());
                let accept_url = format!("{base_url}/ui/accept-invitation?token={token}");

                let realm_branding = state
                    .identity
                    .get_realm(target.id())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|t| t.config().email_branding.clone());

                let stored_invitation = state
                    .identity
                    .get_realm(target.id())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|t| t.config().email_templates.get("invitation").cloned());
                if let Err(e) = email_service.send_invitation_email(
                    &form.email,
                    &accept_url,
                    &org_name,
                    &session.user_email,
                    realm_branding.as_ref(),
                    stored_invitation.as_ref(),
                    None,
                ) {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        "failed to send invitation email"
                    );
                    delivery = InviteDelivery::TransportFailed;
                } else {
                    delivery = InviteDelivery::Delivered;
                }
            }
            let (msg, kind) = invite_flash(&form.email, "sent", delivery);
            org_redirect_flash(&org_id, target.0.name(), &msg, kind, secure)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&form.email),
                "create_invitation failed"
            );
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to create invitation",
                "error",
                secure,
            )
        }
    }
}

pub async fn admin_org_revoke_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let invitation_id = match iid.parse::<uuid::Uuid>() {
        Ok(u) => InvitationId::new(u),
        Err(_) => return super::handlers_common::not_found("Invitation not found"),
    };

    match state
        .identity
        .revoke_invitation(target.id(), &invitation_id)
        .await
    {
        Ok(()) => {}
        Err(e) => {
            tracing::warn!(error = %e, "revoke_invitation failed");
        }
    }

    Redirect::to(&format!(
        "/ui/admin/realms/{}/organizations/{}",
        target.0.name(),
        org_id.as_uuid()
    ))
    .into_response()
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

    match state
        .identity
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
            audit_org_event_with(
                &state,
                &session,
                &target.0,
                &org_id,
                "status_change",
                Some(serde_json::json!({ "status": form.status })),
            );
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

#[allow(clippy::too_many_lines)]
pub async fn admin_org_resend_invite(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, oid, iid)): AxumPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let org_id = match oid.parse::<uuid::Uuid>() {
        Ok(u) => OrganizationId::new(u),
        Err(_) => return super::handlers_common::not_found("Organization not found"),
    };

    let invitation_id = match iid.parse::<uuid::Uuid>() {
        Ok(u) => InvitationId::new(u),
        Err(_) => return super::handlers_common::not_found("Invitation not found"),
    };

    let existing = match state
        .identity
        .list_invitations(target.id(), &org_id, None, 200)
        .await
    {
        Ok(page) => page
            .items
            .into_iter()
            .find(|i| i.id().as_uuid() == invitation_id.as_uuid()),
        Err(e) => {
            tracing::warn!(error = %e, "list_invitations failed during resend");
            return org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to load invitation",
                "error",
                secure,
            );
        }
    };

    let Some(existing) = existing else {
        return super::handlers_common::not_found("Invitation not found");
    };

    let email = existing.email().to_string();
    let role = existing.role();

    if let Err(e) = state
        .identity
        .revoke_invitation(target.id(), &invitation_id)
        .await
    {
        tracing::debug!(error = %e, "revoke_invitation during resend (non-fatal)");
    }

    match state
        .identity
        .create_invitation(
            target.id(),
            &CreateInvitationRequest {
                org_id: org_id.clone(),
                email: email.clone(),
                role,
                invited_by: session.user_id.clone(),
            },
        )
        .await
    {
        Ok((_invitation, token)) => {
            let mut delivery = InviteDelivery::NoTransport;
            if let Some(ref email_service) = state.email {
                let org_name = state
                    .identity
                    .get_organization(target.id(), &org_id)
                    .await
                    .ok()
                    .flatten()
                    .map_or_else(|| "your organization".to_string(), |o| o.name().to_string());
                let base_url = state
                    .config
                    .as_ref()
                    .and_then(|c| c.onboarding.base_url.clone())
                    .unwrap_or_else(|| "https://hearth.local".to_string());
                let accept_url = format!("{base_url}/ui/accept-invitation?token={token}");
                let realm_branding = state
                    .identity
                    .get_realm(target.id())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|t| t.config().email_branding.clone());
                let stored_invitation = state
                    .identity
                    .get_realm(target.id())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|t| t.config().email_templates.get("invitation").cloned());
                if let Err(e) = email_service.send_invitation_email(
                    &email,
                    &accept_url,
                    &org_name,
                    &session.user_email,
                    realm_branding.as_ref(),
                    stored_invitation.as_ref(),
                    None,
                ) {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        "failed to send resend invitation email"
                    );
                    delivery = InviteDelivery::TransportFailed;
                } else {
                    delivery = InviteDelivery::Delivered;
                }
            }
            let (msg, kind) = invite_flash(&email, "resent", delivery);
            org_redirect_flash(&org_id, target.0.name(), &msg, kind, secure)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                email = %crate::identity::email::mask_email_address(&email),
                "resend create_invitation failed"
            );
            org_redirect_flash(
                &org_id,
                target.0.name(),
                "Failed to resend invitation",
                "error",
                secure,
            )
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UserSearchParams {
    #[serde(default)]
    pub q: String,
}

#[derive(Template)]
#[template(path = "ui/admin/organizations/_user_search_results.html")]
#[allow(dead_code)]
struct UserSearchResultsTemplate {
    users: Vec<User>,
    query: String,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn admin_api_user_search(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<UserSearchParams>,
) -> Response {
    let query = params.q.trim().to_string();
    let users = if query.len() < 2 {
        Vec::new()
    } else {
        state
            .identity
            .search_users(
                target.id(),
                &query,
                &crate::core::PageRequest::new(0, 10),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .map(|r| r.items)
            .unwrap_or_default()
    };

    render(&UserSearchResultsTemplate {
        users,
        query,
        product_name: String::new(),
        logo_url: String::new(),
        realm_theme_url: None,
        inline_theme_css: None,
    })
}

#[derive(Template)]
#[template(path = "ui/admin/rbac/_user_search_options.html")]
struct RbacUserSearchOptionsTemplate {
    users: Vec<User>,
    query: String,
}

pub async fn admin_api_rbac_user_search(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<UserSearchParams>,
) -> Response {
    let query = params.q.trim().to_string();
    let users = if query.len() < 2 {
        Vec::new()
    } else {
        state
            .identity
            .search_users(
                target.id(),
                &query,
                &crate::core::PageRequest::new(0, 10),
                None,
                crate::identity::search::SortDir::default(),
            )
            .await
            .map(|r| r.items)
            .unwrap_or_default()
    };
    render(&RbacUserSearchOptionsTemplate { users, query })
}

pub async fn admin_api_nav_realms(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
) -> Response {
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let system_id = crate::identity::keys::system_realm_id();
    let mut offset = 0u64;
    let batch = crate::core::MAX_PAGE_LIMIT;
    loop {
        let page = match state
            .identity
            .list_realms(&crate::core::PageRequest::new(offset, batch))
            .await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "list_realms failed in nav endpoint");
                return super::handlers_common::server_error();
            }
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            if realm.id() == &system_id {
                continue;
            }
            if !seen_names.insert(realm.name().to_string()) {
                tracing::warn!(
                    name = realm.name(),
                    "duplicate realm name in nav listing — skipping extra entry"
                );
                continue;
            }
            items.push(serde_json::json!({
                "name": realm.name(),
                "archived": realm.status() == RealmStatus::Archived,
            }));
        }
        if n == 0 || offset + n >= page.total {
            break;
        }
        offset += n;
    }
    axum::response::Json(serde_json::json!({ "realms": items })).into_response()
}

pub async fn admin_api_config_reload(
    State(state): State<Arc<WebState>>,
    RequireAdmin(_session): RequireAdmin,
    _csrf: RequireCsrf,
) -> Response {
    if let Some(notify) = &state.reload_notify {
        notify.notify_one();
        axum::response::Json(serde_json::json!({
            "status": "ok",
            "message": "configuration reload triggered"
        }))
        .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::response::Json(serde_json::json!({
                "status": "error",
                "message": "reload not available (no config file loaded)"
            })),
        )
            .into_response()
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

fn audit_org_event(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    org_id: &OrganizationId,
    op: &'static str,
) {
    audit_org_event_with(state, session, target_realm, org_id, op, None);
}

fn audit_org_event_with(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    target_realm: &Realm,
    org_id: &OrganizationId,
    op: &'static str,
    extra: Option<serde_json::Value>,
) {
    use crate::audit::{AuditAction, CreateAuditEvent};
    let action = match op {
        "create" => AuditAction::OrgCreated,
        "update" | "status_change" => AuditAction::OrgUpdated,
        "delete" => AuditAction::OrgDeleted,
        other => {
            tracing::warn!(op = %other, "org admin audit: unmapped operation, event dropped");
            return;
        }
    };
    let mut metadata = serde_json::json!({ "via": "ui", "op": op });
    if let (Some(serde_json::Value::Object(fields)), Some(target)) =
        (extra, metadata.as_object_mut())
    {
        for (k, v) in fields {
            target.insert(k, v);
        }
    }
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: target_realm.id().clone(),
        actor: session.user_id.as_uuid().to_string(),
        action,
        resource_type: "organization".to_string(),
        resource_id: org_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&metadata)),
    }) {
        tracing::warn!(error = %e, "org admin audit append failed");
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
        "organization",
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
        "organization",
        &org_id.as_uuid().to_string(),
        old_rel,
    );
    audit_role_event(
        state,
        session,
        realm_id,
        user_id,
        true,
        "organization",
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
        "organization",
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
        .list_members(realm_id, org_id, None, 1000)
        .await
        .map(|p| {
            p.items
                .into_iter()
                .filter(|m| m.role() == OrganizationRole::Owner)
                .count()
        })
        .unwrap_or(0)
}

fn build_org_available_roles(state: &Arc<WebState>, realm_id: &RealmId) -> Vec<AvailableRole> {
    state
        .rbac
        .list_roles(realm_id, None, 200)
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
