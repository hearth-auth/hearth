use super::*;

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
            .map_err(axum::response::IntoResponse::into_response)?;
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
        .identity_as(&session)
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
            if session.realm_id == *target.id() {
                add_creator_as_org_owner(&state, &session, target.id(), org.id()).await;
            }
            Redirect::to(&format!(
                "/ui/admin/realms/{}/organizations/{}",
                realm_name,
                org.id().as_uuid()
            ))
            .into_response()
        }
        Err(e @ IdentityError::MfaCannotBeMet) => {
            let mut response = render_org_create_error(
                &state,
                &session,
                realm_name,
                form,
                attr_definitions,
                e.to_string(),
            );
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response
        }
        Err(IdentityError::DuplicateOrgSlug) => render_org_create_error(
            &state,
            &session,
            realm_name,
            form,
            attr_definitions,
            "An organization with that slug already exists.".to_string(),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "create_organization failed");
            render_org_create_error(
                &state,
                &session,
                realm_name,
                form,
                attr_definitions,
                format!("Unable to create organization: {e}"),
            )
        }
    }
}

async fn add_creator_as_org_owner(
    state: &Arc<WebState>,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    org_id: &OrganizationId,
) {
    match state
        .identity_as(session)
        .add_member(realm_id, org_id, &session.user_id, OrganizationRole::Owner)
        .await
    {
        Ok(_) => {
            mirror_org_member_added(
                state,
                session,
                realm_id,
                org_id,
                &session.user_id,
                OrganizationRole::Owner,
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                org_id = %org_id.as_uuid(),
                "auto-add creator as owner failed; org was created without an owner"
            );
        }
    }
}

fn render_org_create_error(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_name: String,
    form: CreateOrgForm,
    attr_definitions: Vec<crate::identity::AttributeDefinition>,
    error: String,
) -> Response {
    render(&OrgNewTemplate {
        error: Some(error),
        realm_name,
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
