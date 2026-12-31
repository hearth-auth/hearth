use super::*;

#[derive(Template)]
#[template(path = "ui/admin/applications/list.html")]
struct AppListTemplate {
    applications: Vec<OAuthClient>,
    agent_pages: bool,
    pagination: PaginationView,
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

pub async fn admin_apps_list(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    Query(params): Query<AdminPageParams>,
) -> Response {
    let realm_name = target.0.name().to_string();
    match state
        .identity
        .list_clients(target.id(), &params.as_page_request())
        .await
    {
        Ok(page) => {
            let base_url = format!("/ui/admin/realms/{realm_name}/applications");
            let pagination = PaginationView::new(&page, base_url, "");
            render(&AppListTemplate {
                applications: page.items,
                agent_pages: state.agent_identity_enabled,
                pagination,
                realm_name,
                chrome: true,
                active: "applications",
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
            tracing::warn!(error = %e, "list_clients failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/applications/detail.html")]
struct AppDetailTemplate {
    app: OAuthClient,
    agent_pages: bool,
    endpoints: Option<[(&'static str, String); 5]>,
    realm_name: String,
    client_secret: Option<String>,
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

async fn endpoints_of(state: &WebState, realm_id: &RealmId) -> Option<[(&'static str, String); 5]> {
    match state.identity.realm_oidc_discovery(realm_id).await {
        Ok(doc) => Some([
            (
                "OIDC Discovery",
                format!("{}/.well-known/openid-configuration", doc.issuer),
            ),
            ("Issuer", doc.issuer),
            ("Authorization", doc.authorization_endpoint),
            ("Token", doc.token_endpoint),
            ("UserInfo", doc.userinfo_endpoint),
        ]),
        Err(e) => {
            tracing::warn!(error = %e, "the endpoints of the realm could not be read");
            None
        }
    }
}

async fn refuse_taken_slug(
    state: &WebState,
    realm_id: &RealmId,
    slug: Option<&str>,
) -> Result<(), IdentityError> {
    let Some(slug) = slug else {
        return Ok(());
    };
    let mut offset = 0;
    loop {
        let request = crate::core::PageRequest::new(offset, crate::core::MAX_PAGE_LIMIT);
        let page = state.identity.list_clients(realm_id, &request).await?;
        if page.items.iter().any(|app| app.slug() == slug) {
            return Err(IdentityError::InvalidInput {
                reason: format!("another application of this realm has the slug '{slug}'"),
            });
        }
        offset += page.items.len() as u64;
        if page.items.is_empty() || offset >= page.total {
            return Ok(());
        }
    }
}

pub async fn admin_app_detail(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, cid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let client_id = match cid.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return super::handlers_common::not_found("Application not found"),
    };

    match state.identity.get_client(target.id(), &client_id).await {
        Ok(Some(app)) => {
            let page = render(&AppDetailTemplate {
                app,
                agent_pages: state.agent_identity_enabled,
                endpoints: endpoints_of(&state, target.id()).await,
                realm_name: target.0.name().to_string(),
                client_secret: state
                    .secret_reveals
                    .take(&session.session_id, &client_id)
                    .map(|secret| secret.as_str().to_string()),
                chrome: true,
                active: "applications",
                user_email: Some(session.user_email.clone()),
                is_admin: true,
                flash: super::templates::take_flash_cookie(&headers),
                csrf: session.csrf.clone(),
                narrow: false,
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            });
            super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
        }
        Ok(None) => super::handlers_common::not_found("Application not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_client failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_app_regenerate_secret(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, cid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let client_id = match cid.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return super::handlers_common::not_found("Application not found"),
    };

    match state
        .identity_as(&session)
        .regenerate_client_secret(target.id(), &client_id)
        .await
    {
        Ok(new_secret) => {
            state.secret_reveals.stash(
                &session.session_id,
                &client_id,
                zeroize::Zeroizing::new(new_secret),
            );
            Redirect::to(&format!(
                "/ui/admin/realms/{}/applications/{}",
                target.0.name(),
                client_id.as_uuid()
            ))
            .into_response()
        }
        Err(IdentityError::InvalidClient) => {
            super::handlers_common::not_found("Application not found")
        }
        Err(IdentityError::InvalidInput { .. }) => {
            super::handlers_common::not_found("Cannot regenerate secret for a public client")
        }
        Err(IdentityError::YamlManagedResource { .. }) => super::templates::redirect_with_flash(
            &format!(
                "/ui/admin/realms/{}/applications/{}",
                target.0.name(),
                client_id.as_uuid()
            ),
            "The secret of this application is set in hearth.yaml. Change it there.",
            "error",
            secure,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "regenerate_client_secret failed");
            super::handlers_common::server_error()
        }
    }
}

fn changed_id_token_alg(
    submitted: &str,
    stored: Option<crate::identity::IdTokenSigningAlg>,
) -> Option<String> {
    if submitted.is_empty() || stored.is_some_and(|alg| alg.as_str() == submitted) {
        return None;
    }
    Some(submitted.to_string())
}

#[derive(Template)]
#[template(path = "ui/admin/applications/new.html")]
struct AppNewTemplate {
    error: Option<String>,
    realm_name: String,
    form_client_name: String,
    form_slug: String,
    form_client_type: String,
    form_redirect_uris: String,
    form_grant_authorization_code: bool,
    form_grant_client_credentials: bool,
    form_grant_refresh_token: bool,
    form_grant_device_code: bool,
    form_trust_level: String,
    form_declared_scopes: String,
    form_client_logo_url: String,
    form_access_token_authorization: String,
    form_id_token_signed_response_alg: String,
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

impl AppNewTemplate {
    fn blank(realm: &Realm, session: &super::auth::UiSession, state: &Arc<WebState>) -> Self {
        Self {
            error: None,
            realm_name: realm.name().to_string(),
            form_client_name: String::new(),
            form_slug: String::new(),
            form_client_type: "public".to_string(),
            form_redirect_uris: String::new(),
            form_grant_authorization_code: true,
            form_grant_client_credentials: false,
            form_grant_refresh_token: true,
            form_grant_device_code: false,
            form_trust_level: "third_party".to_string(),
            form_declared_scopes: String::new(),
            form_client_logo_url: String::new(),
            form_access_token_authorization: "embedded".to_string(),
            form_id_token_signed_response_alg: "EdDSA".to_string(),
            chrome: true,
            active: "applications",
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
}

pub async fn admin_app_create_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    render(&AppNewTemplate::blank(&target.0, &session, &state))
}

#[derive(Debug, Deserialize)]
pub struct AppCreateForm {
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub client_type: String,
    #[serde(default)]
    pub redirect_uris: String,
    #[serde(default)]
    pub grant_authorization_code: String,
    #[serde(default)]
    pub grant_client_credentials: String,
    #[serde(default)]
    pub grant_refresh_token: String,
    #[serde(default)]
    pub grant_device_code: String,
    #[serde(default)]
    pub trust_level: String,
    #[serde(default)]
    pub declared_scopes: String,
    #[serde(default)]
    pub client_logo_url: String,
    #[serde(default)]
    pub access_token_authorization: String,
    #[serde(default)]
    pub id_token_signed_response_alg: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn parse_app_create_form(form: &AppCreateForm) -> RegisterClientRequest {
    let redirect_uris: Vec<String> = form
        .redirect_uris
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let mut grant_types = Vec::new();
    if form.grant_authorization_code == "1" {
        grant_types.push("authorization_code".to_string());
    }
    if form.grant_client_credentials == "1" {
        grant_types.push("client_credentials".to_string());
    }
    if form.grant_refresh_token == "1" {
        grant_types.push("refresh_token".to_string());
    }
    if form.grant_device_code == "1" {
        grant_types.push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    }
    if grant_types.is_empty() {
        grant_types.push("authorization_code".to_string());
    }

    let generated_client_secret =
        (form.client_type == "confidential").then(crate::identity::GeneratedClientSecret::generate);

    let trust_level = if form.trust_level == "first_party" {
        ClientTrustLevel::FirstParty
    } else {
        ClientTrustLevel::ThirdParty
    };

    let declared_scopes: Vec<String> = form
        .declared_scopes
        .split_whitespace()
        .map(ToString::to_string)
        .collect();

    let slug = if form.slug.is_empty() {
        None
    } else {
        Some(form.slug.clone())
    };

    let client_logo_url = if form.client_logo_url.is_empty() {
        None
    } else {
        Some(form.client_logo_url.clone())
    };

    use crate::identity::oidc::AccessTokenAuthorization;
    let access_token_authorization = match form.access_token_authorization.as_str() {
        "introspection" => AccessTokenAuthorization::Introspection,
        "decision" => AccessTokenAuthorization::Decision,
        _ => AccessTokenAuthorization::Embedded,
    };

    RegisterClientRequest {
        client_name: form.client_name.clone(),
        redirect_uris,
        client_secret: None,
        generated_client_secret,
        grant_types,
        require_consent: trust_level == ClientTrustLevel::ThirdParty,
        client_logo_url,
        slug,
        trust_level,
        declared_scopes,
        consent_spans_orgs: false,
        access_token_authorization,
        cors_origins: Vec::new(),
        jwks: None,
        jwks_uri: None,
        id_token_signed_response_alg: (!form.id_token_signed_response_alg.is_empty())
            .then(|| form.id_token_signed_response_alg.clone()),
        dpop_bound_access_tokens: false,
        mfa_required: None,
        require_pkce: true,
        ..Default::default()
    }
}

pub async fn admin_app_create_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
    FriendlyForm(form): FriendlyForm<AppCreateForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let req = parse_app_create_form(&form);
    let realm_name = target.0.name().to_string();

    let registered = match refuse_taken_slug(&state, target.id(), req.slug.as_deref()).await {
        Ok(()) => {
            state
                .identity_as(&session)
                .register_client(target.id(), &req)
                .await
        }
        Err(e) => Err(e),
    };
    match registered {
        Ok(client) => {
            if let Some(secret) = &req.generated_client_secret {
                state.secret_reveals.stash(
                    &session.session_id,
                    client.client_id(),
                    zeroize::Zeroizing::new(secret.expose().to_string()),
                );
            }
            Redirect::to(&format!(
                "/ui/admin/realms/{}/applications/{}",
                realm_name,
                client.client_id().as_uuid(),
            ))
            .into_response()
        }
        Err(IdentityError::InvalidInput { reason }) => {
            let mut tpl = AppNewTemplate::blank(&target.0, &session, &state);
            tpl.error = Some(reason);
            tpl.form_client_name.clone_from(&form.client_name);
            tpl.form_slug.clone_from(&form.slug);
            tpl.form_client_type.clone_from(&form.client_type);
            tpl.form_redirect_uris.clone_from(&form.redirect_uris);
            tpl.form_grant_authorization_code = form.grant_authorization_code == "1";
            tpl.form_grant_client_credentials = form.grant_client_credentials == "1";
            tpl.form_grant_refresh_token = form.grant_refresh_token == "1";
            tpl.form_grant_device_code = form.grant_device_code == "1";
            tpl.form_trust_level.clone_from(&form.trust_level);
            tpl.form_declared_scopes.clone_from(&form.declared_scopes);
            tpl.form_client_logo_url.clone_from(&form.client_logo_url);
            tpl.form_access_token_authorization
                .clone_from(&form.access_token_authorization);
            if !form.id_token_signed_response_alg.is_empty() {
                tpl.form_id_token_signed_response_alg
                    .clone_from(&form.id_token_signed_response_alg);
            }
            render(&tpl)
        }
        Err(e) => {
            tracing::warn!(error = %e, "register_client failed");
            let mut tpl = AppNewTemplate::blank(&target.0, &session, &state);
            tpl.error = Some("Unable to register application right now.".to_string());
            render(&tpl)
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/applications/edit.html")]
struct AppEditTemplate {
    app: OAuthClient,
    opened: String,
    error: Option<String>,
    realm_name: String,
    form_client_name: String,
    form_slug: String,
    form_redirect_uris: String,
    form_grant_authorization_code: bool,
    form_grant_client_credentials: bool,
    form_grant_refresh_token: bool,
    form_grant_device_code: bool,
    form_trust_level: String,
    form_declared_scopes: String,
    form_token_exchange_clients: String,
    form_client_logo_url: String,
    form_access_token_authorization: String,
    form_id_token_signed_response_alg: String,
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

fn app_version(app: &OAuthClient) -> String {
    super::handlers_common::version_of(&(
        app.client_name(),
        app.slug(),
        app.redirect_uris(),
        app.grant_types(),
        app.trust_level(),
        app.require_consent(),
        app.declared_scopes(),
        app.token_exchange_clients(),
        app.client_logo_url(),
        app.access_token_authorization(),
        app.id_token_signed_response_alg().as_str(),
    ))
}

impl AppEditTemplate {
    fn from_client(
        app: OAuthClient,
        realm: &Realm,
        session: &super::auth::UiSession,
        state: &Arc<WebState>,
    ) -> Self {
        let redirect_uris = app.redirect_uris().join("\n");
        let grant_authorization_code = app
            .grant_types()
            .contains(&"authorization_code".to_string());
        let grant_client_credentials = app
            .grant_types()
            .contains(&"client_credentials".to_string());
        let grant_refresh_token = app.allows_refresh_token();
        let grant_device_code = app
            .grant_types()
            .contains(&"urn:ietf:params:oauth:grant-type:device_code".to_string());
        let trust_level = if format!("{:?}", app.trust_level()) == "FirstParty" {
            "first_party".to_string()
        } else {
            "third_party".to_string()
        };
        let declared_scopes = app.declared_scopes().join(" ");
        let token_exchange_clients = app
            .token_exchange_clients()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let client_logo_url = app.client_logo_url().unwrap_or("").to_string();
        let slug = app.slug().to_string();

        use crate::identity::oidc::AccessTokenAuthorization;
        let access_token_authorization_mode = match app.access_token_authorization() {
            AccessTokenAuthorization::Introspection => "introspection",
            AccessTokenAuthorization::Decision => "decision",
            AccessTokenAuthorization::Embedded => "embedded",
        }
        .to_string();
        let id_token_alg = app.id_token_signed_response_alg();

        Self {
            opened: app_version(&app),
            app,
            error: None,
            realm_name: realm.name().to_string(),
            form_client_name: String::new(),
            form_slug: slug,
            form_redirect_uris: redirect_uris,
            form_grant_authorization_code: grant_authorization_code,
            form_grant_client_credentials: grant_client_credentials,
            form_grant_refresh_token: grant_refresh_token,
            form_grant_device_code: grant_device_code,
            form_trust_level: trust_level,
            form_declared_scopes: declared_scopes,
            form_token_exchange_clients: token_exchange_clients,
            form_client_logo_url: client_logo_url,
            form_access_token_authorization: access_token_authorization_mode,
            form_id_token_signed_response_alg: id_token_alg.as_str().to_string(),
            chrome: true,
            active: "applications",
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
}

pub async fn admin_app_edit_form(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, cid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
) -> Response {
    let secure = state.is_secure_request(&headers);
    let client_id = match cid.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return super::handlers_common::not_found("Application not found"),
    };
    match state.identity.get_client(target.id(), &client_id).await {
        Ok(Some(app)) => {
            if app.is_yaml_managed() {
                return super::templates::redirect_with_flash(
                    &format!(
                        "/ui/admin/realms/{}/applications/{}",
                        target.0.name(),
                        client_id.as_uuid()
                    ),
                    "This application is managed by hearth.yaml and cannot be edited via the UI.",
                    "error",
                    secure,
                );
            }
            let mut tpl = AppEditTemplate::from_client(app.clone(), &target.0, &session, &state);
            tpl.form_client_name = app.client_name().to_string();
            render(&tpl)
        }
        Ok(None) => super::handlers_common::not_found("Application not found"),
        Err(e) => {
            tracing::warn!(error = %e, "get_client failed");
            super::handlers_common::server_error()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AppEditForm {
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub redirect_uris: String,
    #[serde(default)]
    pub grant_authorization_code: String,
    #[serde(default)]
    pub grant_client_credentials: String,
    #[serde(default)]
    pub grant_refresh_token: String,
    #[serde(default)]
    pub grant_device_code: String,
    #[serde(default)]
    pub trust_level: String,
    #[serde(default)]
    pub declared_scopes: String,
    pub token_exchange_clients: Option<String>,
    #[serde(default)]
    pub client_logo_url: String,
    #[serde(default)]
    pub access_token_authorization: String,
    #[serde(default)]
    pub id_token_signed_response_alg: String,
    #[serde(default)]
    pub opened: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn edit_form_grant_types(form: &AppEditForm, existing: Option<&OAuthClient>) -> Vec<String> {
    let mut grant_types = Vec::new();
    if form.grant_authorization_code == "1" {
        grant_types.push("authorization_code".to_string());
    }
    if form.grant_client_credentials == "1" {
        grant_types.push("client_credentials".to_string());
    }
    if form.grant_refresh_token == "1" {
        grant_types.push("refresh_token".to_string());
    }
    if form.grant_device_code == "1" {
        grant_types.push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    }
    if let Some(app) = existing {
        for grant in app.grant_types() {
            let managed = matches!(
                grant.as_str(),
                "authorization_code"
                    | "client_credentials"
                    | "refresh_token"
                    | "urn:ietf:params:oauth:grant-type:device_code"
            );
            if !managed && !grant_types.contains(grant) {
                grant_types.push(grant.clone());
            }
        }
    }
    if grant_types.is_empty() {
        grant_types.push("authorization_code".to_string());
    }
    grant_types
}

fn parse_exchange_clients(form: &AppEditForm) -> Result<Option<Vec<ClientId>>, IdentityError> {
    form.token_exchange_clients
        .as_deref()
        .map(|list| {
            list.split_whitespace()
                .map(|id| {
                    id.parse().map_err(|_| IdentityError::InvalidInput {
                        reason: format!("'{id}' is not a client ID"),
                    })
                })
                .collect()
        })
        .transpose()
}

fn build_app_update_request(
    form: &AppEditForm,
    existing: Option<&OAuthClient>,
    token_exchange_clients: Option<Vec<ClientId>>,
) -> UpdateClientRequest {
    let redirect_uris: Vec<String> = form
        .redirect_uris
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let grant_types = edit_form_grant_types(form, existing);

    let trust_level = if form.trust_level == "first_party" {
        Some(ClientTrustLevel::FirstParty)
    } else {
        Some(ClientTrustLevel::ThirdParty)
    };

    let declared_scopes: Vec<String> = form
        .declared_scopes
        .split_whitespace()
        .map(ToString::to_string)
        .collect();

    let client_logo_url = if form.client_logo_url.is_empty() {
        Some(None)
    } else {
        Some(Some(form.client_logo_url.clone()))
    };

    let slug = if form.slug.is_empty() {
        None
    } else {
        Some(form.slug.clone())
    };

    use crate::identity::oidc::AccessTokenAuthorization;
    let access_token_authorization = Some(match form.access_token_authorization.as_str() {
        "introspection" => AccessTokenAuthorization::Introspection,
        "decision" => AccessTokenAuthorization::Decision,
        _ => AccessTokenAuthorization::Embedded,
    });

    UpdateClientRequest {
        cors_origins: None,
        require_pkce: None,
        client_name: if form.client_name.is_empty() {
            None
        } else {
            Some(form.client_name.clone())
        },
        redirect_uris: Some(redirect_uris),
        grant_types: Some(grant_types),
        require_consent: None,
        client_logo_url,
        slug,
        trust_level,
        declared_scopes: Some(declared_scopes),
        token_exchange_clients,
        consent_spans_orgs: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        post_logout_redirect_uris: None,
        status: None,
        assertion_public_key: None,
        access_token_authorization,
        id_token_signed_response_alg: changed_id_token_alg(
            &form.id_token_signed_response_alg,
            existing.map(OAuthClient::id_token_signed_response_alg),
        ),
        dpop_bound_access_tokens: None,
        jwks: None,
        mfa_required: None,
    }
}

fn render_app_edit_invalid(
    app: OAuthClient,
    target: &TargetRealm,
    session: &super::auth::UiSession,
    state: &Arc<WebState>,
    form: &AppEditForm,
    reason: String,
) -> Response {
    let mut tpl = AppEditTemplate::from_client(app, &target.0, session, state);
    tpl.error = Some(reason);
    tpl.opened.clone_from(&form.opened);
    tpl.form_client_name.clone_from(&form.client_name);
    tpl.form_slug.clone_from(&form.slug);
    tpl.form_redirect_uris.clone_from(&form.redirect_uris);
    tpl.form_declared_scopes.clone_from(&form.declared_scopes);
    tpl.form_client_logo_url.clone_from(&form.client_logo_url);
    if let Some(exchangers) = &form.token_exchange_clients {
        tpl.form_token_exchange_clients.clone_from(exchangers);
    }
    tpl.form_access_token_authorization
        .clone_from(&form.access_token_authorization);
    if !form.id_token_signed_response_alg.is_empty() {
        tpl.form_id_token_signed_response_alg
            .clone_from(&form.id_token_signed_response_alg);
    }
    render(&tpl)
}

pub async fn admin_app_edit_submit(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, cid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<AppEditForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let client_id = match cid.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return super::handlers_common::not_found("Application not found"),
    };

    let loaded = state.identity.get_client(target.id(), &client_id).await;
    let existing = match super::handlers_common::opened_record(
        loaded,
        app_version,
        &form.opened,
        "Application not found",
    ) {
        Ok(app) => app,
        Err(refusal) => return refusal,
    };
    if existing.is_yaml_managed() {
        return super::templates::redirect_with_flash(
            &format!(
                "/ui/admin/realms/{}/applications/{}",
                target.0.name(),
                client_id.as_uuid()
            ),
            "This application is managed by hearth.yaml and cannot be edited via the UI.",
            "error",
            secure,
        );
    }

    let realm_name = target.0.name().to_string();

    let updated = match parse_exchange_clients(&form) {
        Ok(exchangers) => {
            let req = build_app_update_request(&form, Some(&existing), exchangers);
            let new_slug = req.slug.as_deref().filter(|slug| *slug != existing.slug());
            match refuse_taken_slug(&state, target.id(), new_slug).await {
                Ok(()) => {
                    state
                        .identity_as(&session)
                        .update_client(target.id(), &client_id, &req)
                        .await
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    match updated {
        Ok(_client) => Redirect::to(&format!(
            "/ui/admin/realms/{}/applications/{}",
            realm_name,
            client_id.as_uuid(),
        ))
        .into_response(),
        Err(IdentityError::InvalidClient) => {
            super::handlers_common::not_found("Application not found")
        }
        Err(IdentityError::InvalidInput { reason }) => {
            match state.identity.get_client(target.id(), &client_id).await {
                Ok(Some(app)) => {
                    render_app_edit_invalid(app, &target, &session, &state, &form, reason)
                }
                _ => super::handlers_common::server_error(),
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_client failed");
            super::handlers_common::server_error()
        }
    }
}

pub async fn admin_app_delete(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath((_realm_name, cid)): AxumPath<(String, String)>,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<DeleteForm>,
) -> Response {
    let secure = state.is_secure_request(&headers);
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let client_id = match cid.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return super::handlers_common::not_found("Application not found"),
    };

    let realm_name = target.0.name().to_string();

    match state
        .identity_as(&session)
        .delete_client(target.id(), &client_id)
        .await
    {
        Ok(()) => {
            Redirect::to(&format!("/ui/admin/realms/{realm_name}/applications")).into_response()
        }
        Err(IdentityError::InvalidClient) => {
            super::handlers_common::not_found("Application not found")
        }
        Err(IdentityError::YamlManagedResource { .. }) => super::templates::redirect_with_flash(
            &format!(
                "/ui/admin/realms/{}/applications/{}",
                realm_name,
                client_id.as_uuid()
            ),
            "This application is managed by hearth.yaml and cannot be deleted via the UI.",
            "error",
            secure,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "delete_client failed");
            super::handlers_common::server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_form(body: &str) -> AppCreateForm {
        serde_urlencoded::from_str(body).expect("create form parses")
    }

    #[test]
    fn create_form_carries_the_id_token_signing_algorithm() {
        let base = "client_name=Console+App&redirect_uris=https%3A%2F%2Fapp.example.com%2Fcb";
        let rs256 = parse_app_create_form(&create_form(&format!(
            "{base}&id_token_signed_response_alg=RS256"
        )));
        assert_eq!(rs256.id_token_signed_response_alg.as_deref(), Some("RS256"));

        let unset = parse_app_create_form(&create_form(base));
        assert_eq!(unset.id_token_signed_response_alg, None);
    }

    #[test]
    fn edit_form_forwards_only_a_changed_id_token_algorithm() {
        use crate::identity::IdTokenSigningAlg::{EdDsa, Rs256};

        assert_eq!(changed_id_token_alg("RS256", Some(Rs256)), None);
        assert_eq!(changed_id_token_alg("EdDSA", Some(EdDsa)), None);
        assert_eq!(
            changed_id_token_alg("RS256", Some(EdDsa)).as_deref(),
            Some("RS256")
        );
        assert_eq!(
            changed_id_token_alg("EdDSA", Some(Rs256)).as_deref(),
            Some("EdDSA")
        );
        assert_eq!(changed_id_token_alg("", Some(Rs256)), None);
        assert_eq!(
            changed_id_token_alg("HS256", None).as_deref(),
            Some("HS256")
        );
    }

    #[test]
    fn confidential_create_form_uses_a_generated_client_secret() {
        let base = "client_name=Console+App&redirect_uris=https%3A%2F%2Fapp.example.com%2Fcb";
        let conf = parse_app_create_form(&create_form(&format!("{base}&client_type=confidential")));
        assert!(
            conf.client_secret.is_none(),
            "a console-minted secret must not travel as a caller-chosen one"
        );
        assert!(conf.generated_client_secret.is_some());

        let public = parse_app_create_form(&create_form(&format!("{base}&client_type=public")));
        assert!(public.client_secret.is_none());
        assert!(public.generated_client_secret.is_none());
    }
}
