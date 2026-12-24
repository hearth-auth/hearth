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

    let back = |message: &str, kind: &str| {
        let secure = state.is_secure_request(&headers);
        super::templates::redirect_with_flash("/ui/admin/settings", message, kind, secure)
    };
    let email = form.email.trim();
    if email.is_empty() {
        return back("Enter an address for the test email.", "error");
    }

    match &state.email {
        Some(email_service) => {
            let realm_branding = state
                .identity
                .get_realm(&session.realm_id)
                .await
                .ok()
                .flatten()
                .and_then(|t| t.config().email_branding.clone());
            match email_service.send_test_email(email, realm_branding.as_ref()) {
                Ok(()) => {
                    tracing::info!(to = %crate::identity::email::mask_email_address(email), "admin test email sent");
                    back("Test email sent.", "success")
                }
                Err(e) => {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        to = %crate::identity::email::mask_email_address(email),
                        "admin test email failed"
                    );
                    back(
                        "The test email could not be sent. The server log says why.",
                        "error",
                    )
                }
            }
        }
        None => back(
            "No email transport is configured, so nothing was sent.",
            "error",
        ),
    }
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
