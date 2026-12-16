use super::*;

#[derive(Debug, Deserialize)]
pub struct TestEmailForm {
    pub csrf: String,
    pub email: String,
}

pub async fn admin_test_email(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    FriendlyForm(form): FriendlyForm<TestEmailForm>,
) -> Response {
    if let Err(resp) = verify_csrf_form_field(&session, &form.csrf) {
        return resp;
    }

    let email = form.email.trim();
    if email.is_empty() {
        return Redirect::to("/ui/admin/settings?flash=test_email_empty").into_response();
    }

    match &state.email {
        Some(email_service) => {
            let realm_branding = state
                .identity
                .get_realm(target.id())
                .await
                .ok()
                .flatten()
                .and_then(|t| t.config().email_branding.clone());
            match email_service.send_test_email(email, realm_branding.as_ref()) {
                Ok(()) => {
                    tracing::info!(to = %crate::identity::email::mask_email_address(email), "admin test email sent");
                    Redirect::to("/ui/admin/settings?flash=test_email_sent").into_response()
                }
                Err(e) => {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        to = %crate::identity::email::mask_email_address(email),
                        "admin test email failed"
                    );
                    Redirect::to("/ui/admin/settings?flash=test_email_failed").into_response()
                }
            }
        }
        None => Redirect::to("/ui/admin/settings?flash=test_email_no_transport").into_response(),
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
) -> Response {
    render(&SystemInfoTemplate {
        config: state.config.clone(),
        chrome: true,
        active: "settings",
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
