use super::*;
use crate::identity::oidc::ClientTrustLevel;
use crate::rbac::{AssignRoleRequest, Scope as RbacScope, Subject};

fn qenc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[derive(Debug, Deserialize)]
pub struct WizardStepParams {
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub invited: String,
    #[serde(default)]
    pub app: String,
}

impl WizardStepParams {
    fn link_to(&self, step: &str) -> String {
        format!(
            "/ui/admin/onboarding/{step}?realm={}&client_id={}&app={}&invited={}",
            qenc(&self.realm),
            qenc(&self.client_id),
            qenc(&self.app),
            qenc(&self.invited),
        )
    }
}

fn unknown_realm() -> Response {
    handlers_common::not_found(
        "Realm not found. Declare it in hearth.yaml and reload Hearth first.",
    )
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/wizard.html")]
struct WizardTemplate {
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    narrow: bool,
}

pub async fn admin_onboarding_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
) -> Response {
    match state.onboarding.is_wizard_needed() {
        Ok(true) => {}
        Ok(false) => return Redirect::to("/ui").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "is_wizard_needed failed");
            return handlers_common::server_error();
        }
    }

    render(&WizardTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
    })
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/step_app.html")]
struct StepAppTemplate {
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    narrow: bool,
    skip_url: String,
    realm_name: String,
    error: Option<String>,
    form_app_name: String,
    form_redirect_uri: String,
    form_grant_authorization_code: bool,
    form_grant_refresh_token: bool,
    form_grant_client_credentials: bool,
}

pub async fn admin_onboarding_app_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    Query(params): Query<WizardStepParams>,
) -> Response {
    if resolve_realm_by_name(&state, &params.realm).await.is_none() {
        return unknown_realm();
    }
    render(&StepAppTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
        skip_url: params.link_to("invite"),
        realm_name: params.realm,
        error: None,
        form_app_name: String::new(),
        form_redirect_uri: String::new(),
        form_grant_authorization_code: true,
        form_grant_refresh_token: true,
        form_grant_client_credentials: false,
    })
}

#[derive(Debug, Deserialize)]
pub struct AppCreateWizardForm {
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub app_name: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub grant_authorization_code: String,
    #[serde(default)]
    pub grant_refresh_token: String,
    #[serde(default)]
    pub grant_client_credentials: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn render_step_app_error(
    state: &WebState,
    session: &super::auth::UiSession,
    form: &AppCreateWizardForm,
    realm_name: String,
    error: String,
    app_name: String,
    redirect_uri: String,
) -> Response {
    render(&StepAppTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
        skip_url: format!("/ui/admin/onboarding/invite?realm={}", qenc(&realm_name)),
        realm_name,
        error: Some(error),
        form_app_name: app_name,
        form_redirect_uri: redirect_uri,
        form_grant_authorization_code: form.grant_authorization_code == "1",
        form_grant_refresh_token: form.grant_refresh_token == "1",
        form_grant_client_credentials: form.grant_client_credentials == "1",
    })
}

fn wizard_register_client_request(
    form: &AppCreateWizardForm,
    app_name: &str,
    redirect_uri: &str,
) -> crate::identity::oidc::RegisterClientRequest {
    let mut grant_types = Vec::new();
    if form.grant_authorization_code == "1" {
        grant_types.push("authorization_code".to_string());
    }
    if form.grant_refresh_token == "1" {
        grant_types.push("refresh_token".to_string());
    }
    if form.grant_client_credentials == "1" {
        grant_types.push("client_credentials".to_string());
    }
    if grant_types.is_empty() {
        grant_types.push("authorization_code".to_string());
    }

    crate::identity::oidc::RegisterClientRequest {
        client_name: app_name.to_string(),
        redirect_uris: Vec::from_iter(Some(redirect_uri.to_string()).filter(|uri| !uri.is_empty())),
        cors_origins: Vec::new(),
        client_secret: None,
        generated_client_secret: None,
        grant_types,
        require_consent: true,
        client_logo_url: None,
        slug: None,
        trust_level: ClientTrustLevel::ThirdParty,
        declared_scopes: Vec::new(),
        consent_spans_orgs: false,
        access_token_authorization: crate::identity::AccessTokenAuthorization::Embedded,
        jwks: None,
        jwks_uri: None,
        id_token_signed_response_alg: None,
        dpop_bound_access_tokens: false,
        mfa_required: None,
        require_pkce: true,
        ..Default::default()
    }
}

pub async fn admin_onboarding_app_post(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<AppCreateWizardForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_name = form.realm.trim().to_string();
    let app_name = form.app_name.trim().to_string();
    let redirect_uri = form.redirect_uri.trim().to_string();

    if realm_name.is_empty() {
        return Redirect::to("/ui/admin/onboarding").into_response();
    }

    if app_name.is_empty() {
        return render_step_app_error(
            &state,
            &session,
            &form,
            realm_name.clone(),
            "The application needs a name.".to_string(),
            app_name,
            redirect_uri,
        );
    }

    let Some(realm_id) = resolve_realm_by_name(&state, &realm_name).await else {
        return handlers_common::not_found("Realm not found");
    };

    let req = wizard_register_client_request(&form, &app_name, &redirect_uri);

    match state
        .identity_as(&session)
        .register_client(&realm_id, &req)
        .await
    {
        Ok(client) => {
            let client_id = client.client_id().as_uuid().to_string();
            tracing::info!(
                realm = %realm_name,
                client_id = %client_id,
                "onboarding: OAuth client registered"
            );
            Redirect::to(&format!(
                "/ui/admin/onboarding/invite?realm={}&client_id={}&app={}",
                qenc(&realm_name),
                qenc(&client_id),
                qenc(&app_name),
            ))
            .into_response()
        }
        Err(e) => {
            let msg = friendly_identity_error(&e);
            render_step_app_error(
                &state,
                &session,
                &form,
                realm_name,
                msg,
                app_name,
                redirect_uri,
            )
        }
    }
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/step_invite.html")]
struct StepInviteTemplate {
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    narrow: bool,
    carried: WizardStepParams,
    error: Option<String>,
    form_email: String,
    form_role: String,
    available_roles: Vec<String>,
}

pub async fn admin_onboarding_invite_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    Query(params): Query<WizardStepParams>,
) -> Response {
    if resolve_realm_by_name(&state, &params.realm).await.is_none() {
        return unknown_realm();
    }
    render(&StepInviteTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
        carried: params,
        error: None,
        form_email: String::new(),
        form_role: "admin".to_string(),
        available_roles: vec!["admin".to_string(), "member".to_string()],
    })
}

#[derive(Debug, Deserialize)]
pub struct InviteWizardForm {
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn render_step_invite_error(
    state: &WebState,
    session: &super::auth::UiSession,
    carried: WizardStepParams,
    error: String,
    email: String,
    role: String,
) -> Response {
    render(&StepInviteTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
        carried,
        error: Some(error),
        form_email: email,
        form_role: role,
        available_roles: vec!["admin".to_string(), "member".to_string()],
    })
}

fn grant_onboarding_realm_admin(
    state: &WebState,
    session: &super::auth::UiSession,
    realm_id: &RealmId,
    realm_name: &str,
    user: &User,
) -> Result<(), String> {
    if let Err(e) = state.rbac.seed_realm(realm_id) {
        tracing::error!(error = %e, realm = %realm_name, "onboarding: seed_realm failed");
        return Err(format!("Failed to initialise realm roles: {e}"));
    }
    let admin_role = match state.rbac.get_role_by_name(realm_id, "realm.admin") {
        Ok(Some(r)) => r,
        Ok(None) => {
            tracing::error!(realm = %realm_name, "onboarding: realm.admin role not found after seed");
            return Err(
                "Role 'realm.admin' missing after seed — please contact support".to_string(),
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "onboarding: get_role_by_name failed");
            return Err(format!("Failed to look up realm.admin role: {e}"));
        }
    };
    if let Err(e) = state.rbac.assign_role(
        realm_id,
        &AssignRoleRequest {
            subject: Subject::User(user.id().clone()),
            role_id: admin_role.id.clone(),
            scope: RbacScope::Realm,
            assigned_by: None,
        },
    ) {
        tracing::error!(error = %e, "onboarding: assign realm.admin failed");
        return Err(format!("Failed to assign admin role: {e}"));
    }
    super::audit_role_event(
        state,
        session,
        realm_id,
        user.id(),
        true,
        "hearth",
        "admin",
        "admin",
    );
    Ok(())
}

pub async fn admin_onboarding_invite_post(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<InviteWizardForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let realm_name = form.realm.trim().to_string();
    let email = form.email.trim().to_string();
    let role = if form.role.is_empty() {
        "member".to_string()
    } else {
        form.role.clone()
    };

    if realm_name.is_empty() {
        return Redirect::to("/ui/admin/onboarding").into_response();
    }

    let mut step = WizardStepParams {
        realm: realm_name.clone(),
        client_id: form.client_id,
        invited: String::new(),
        app: form.app,
    };

    if email.is_empty() {
        return render_step_invite_error(
            &state,
            &session,
            step,
            "Email address is required.".to_string(),
            email,
            role,
        );
    }

    let Some(realm_id) = resolve_realm_by_name(&state, &realm_name).await else {
        return handlers_common::not_found("Realm not found");
    };

    let user = match state
        .identity_as(&session)
        .create_user(
            &realm_id,
            &crate::identity::CreateUserRequest {
                email: email.clone(),
                display_name: email.clone(),
                ..Default::default()
            },
        )
        .await
    {
        Ok(u) => u,
        Err(e) => {
            let msg = friendly_identity_error(&e);
            return render_step_invite_error(&state, &session, step, msg, email, role);
        }
    };

    if role == "admin" {
        if let Err(msg) =
            grant_onboarding_realm_admin(&state, &session, &realm_id, &realm_name, &user)
        {
            return render_step_invite_error(&state, &session, step, msg, email, role);
        }
    }

    let delivery = super::users::deliver_password_email(&state, &session, &realm_id, user.id());
    let undelivered = delivery.await.err();
    step.invited = email;
    let next = step.link_to("email");
    match undelivered {
        None => Redirect::to(&next).into_response(),
        Some(reason) => super::templates::redirect_with_flash(
            &next,
            &format!("The account was made, but it got no invitation. {reason}"),
            "error",
            state.is_secure_request(&headers),
        ),
    }
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/step_email.html")]
struct StepEmailTemplate {
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    narrow: bool,
    finish_url: String,
    realm_name: String,
    configured_transport: String,
    admin_email: String,
}

pub async fn admin_onboarding_email_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
    Query(params): Query<WizardStepParams>,
) -> Response {
    if resolve_realm_by_name(&state, &params.realm).await.is_none() {
        return unknown_realm();
    }
    let transport = email_transport_name(&state);
    let admin_email = if params.invited.is_empty() {
        session.user_email.clone()
    } else {
        params.invited.clone()
    };
    let page = render(&StepEmailTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: super::templates::take_flash_cookie(&headers),
        narrow: false,
        finish_url: params.link_to("complete"),
        realm_name: params.realm,
        configured_transport: transport,
        admin_email,
    });
    super::templates::drop_shown_flash(page, &headers, state.is_secure_request(&headers))
}

#[derive(Debug, Deserialize)]
pub struct EmailTestForm {
    #[serde(default)]
    pub recipient: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/_email_test_result.html")]
struct EmailTestResultTemplate {
    success: bool,
    message: String,
}

pub async fn admin_onboarding_email_test_post(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    FriendlyForm(form): FriendlyForm<EmailTestForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let recipient = form.recipient.trim().to_string();
    if recipient.is_empty() {
        return render(&EmailTestResultTemplate {
            success: false,
            message: "Recipient email is required.".to_string(),
        });
    }

    let (success, message) = match &state.email {
        None => (
            false,
            "Email service is not configured. Add an email transport to hearth.yaml.".to_string(),
        ),
        Some(email_service) => {
            let to = recipient.clone();
            let base_url = state.public_base_url();
            let url = format!(
                "{}/ui/setup?token=test-email-check",
                base_url.trim_end_matches('/')
            );
            match email_service
                .send_setup_notification_off_thread(to, url)
                .await
            {
                Ok(()) => (
                    true,
                    format!("Test email sent to {recipient}. Check your inbox."),
                ),
                Err(e) => (false, format!("Delivery failed: {e}")),
            }
        }
    };

    render(&EmailTestResultTemplate { success, message })
}

#[derive(Template)]
#[template(path = "ui/admin/onboarding/complete.html")]
struct CompleteTemplate {
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
    csrf: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    narrow: bool,
    realm_name: String,
    app_name: Option<String>,
    app_client_id: Option<String>,
    base_url: String,
    realm_id: String,
    discovery: crate::identity::OidcDiscoveryDocument,
    invited_email: Option<String>,
}

pub async fn admin_onboarding_complete_get(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    Query(params): Query<WizardStepParams>,
) -> Response {
    let Some(realm_id) = resolve_realm_by_name(&state, &params.realm).await else {
        return unknown_realm();
    };
    let discovery = match state.identity.realm_oidc_discovery(&realm_id).await {
        Ok(discovery) => discovery,
        Err(e) => {
            tracing::warn!(error = %e, "the endpoints of the realm could not be read");
            return handlers_common::server_error();
        }
    };
    let base_url = state.public_base_url();

    let app_name = if params.app.is_empty() {
        None
    } else {
        Some(params.app)
    };
    let app_client_id = if params.client_id.is_empty() {
        None
    } else {
        Some(params.client_id)
    };
    let invited_email = if params.invited.is_empty() {
        None
    } else {
        Some(params.invited)
    };

    render(&CompleteTemplate {
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
        csrf: session.csrf.clone(),
        chrome: true,
        active: "onboarding",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: None,
        narrow: false,
        realm_name: params.realm,
        app_name,
        app_client_id,
        base_url,
        realm_id: realm_id.as_uuid().to_string(),
        discovery,
        invited_email,
    })
}

async fn resolve_realm_by_name(state: &WebState, realm_name: &str) -> Option<RealmId> {
    let realm = state.identity.get_realm_by_name(realm_name).await.ok()??;
    Some(realm.id().clone())
}

fn email_transport_name(state: &WebState) -> String {
    if state.email.is_none() {
        return "none".to_string();
    }
    if state.email_is_log_transport {
        return "log".to_string();
    }
    state
        .config
        .as_ref()
        .map_or("log", |c| match c.email.transport {
            crate::config::EmailTransport::Log => "log",
            crate::config::EmailTransport::Smtp => "smtp",
            crate::config::EmailTransport::Sendgrid => "sendgrid",
            crate::config::EmailTransport::Postmark => "postmark",
            crate::config::EmailTransport::Mailgun => "mailgun",
            crate::config::EmailTransport::Mailtrap => "mailtrap",
            crate::config::EmailTransport::Mailcatcher => "mailcatcher",
        })
        .to_string()
}

fn friendly_identity_error(e: &crate::identity::IdentityError) -> String {
    match e {
        crate::identity::IdentityError::DuplicateRealmName => {
            "A realm with that name already exists. Choose a different name.".to_string()
        }
        crate::identity::IdentityError::DuplicateEmail
        | crate::identity::IdentityError::EmailReserved => {
            "A user with that email already exists.".to_string()
        }
        crate::identity::IdentityError::InvalidInput { reason } => reason.clone(),
        _ => {
            tracing::warn!(error = %e, "onboarding identity error");
            "An unexpected error occurred. Please try again.".to_string()
        }
    }
}
