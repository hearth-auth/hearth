use super::*;

#[derive(Debug, Deserialize)]
pub struct TestEmailForm {
    pub csrf: String,
    pub email: String,
}

pub async fn admin_test_email(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
    FriendlyForm(form): FriendlyForm<TestEmailForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let (kind, message) = match send_test_mail(&state, &session, &form.email).await {
        Ok(message) => ("success", message),
        Err((heading, message)) => ("error", format!("{heading}. {message}")),
    };
    let secure = state.is_secure_request(&headers);
    super::templates::redirect_with_flash("/ui/admin/settings", &message, kind, secure)
}

pub(in crate::protocol::web::admin) async fn send_test_mail(
    state: &WebState,
    session: &super::auth::UiSession,
    recipient: &str,
) -> Result<String, (&'static str, String)> {
    let to = recipient.trim();
    if to.is_empty() {
        return Err((
            "The address is missing",
            "Enter an address for the test email.".to_string(),
        ));
    }
    let Some(email_service) = &state.email else {
        return Err((
            "No email transport is configured",
            "Nothing was sent. Set `email.transport` in hearth.yaml.".to_string(),
        ));
    };
    let realm = state.identity.get_realm(&session.realm_id).await;
    let branding = realm
        .ok()
        .flatten()
        .and_then(|realm| realm.config().email_branding.clone());
    let sent = email_service
        .send_test_email_off_thread(to.to_string(), branding)
        .await;
    let masked = crate::identity::email::mask_email_address(to);
    if let Err(e) = sent {
        let reason = crate::protocol::redact::sanitize_log_text(&e.to_string()).clone();
        tracing::warn!(error = %reason, to = %masked, "admin test email failed");
        return Err(("Delivery failed", reason));
    }
    if state.email_is_log_transport {
        return Err((
            "Nothing was delivered",
            "With `transport: log` Hearth only writes a line to the server log. Look there for \
             \"email.send\", and set another `email.transport` to deliver mail."
                .to_string(),
        ));
    }
    tracing::info!(to = %masked, "admin test email sent");
    Ok(format!("Test email sent to {to}. Check the inbox."))
}

#[derive(Template)]
#[template(path = "ui/admin/settings/system.html")]
struct SystemInfoTemplate {
    config: Option<Arc<Config>>,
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

pub async fn admin_system_info(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    headers: axum::http::HeaderMap,
) -> Response {
    let page = render(&SystemInfoTemplate {
        config: state.config.clone(),
        chrome: true,
        active: "settings",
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
