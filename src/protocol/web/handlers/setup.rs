use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::FormSecret;
use crate::identity::onboarding::OnboardingError;
use crate::identity::{CleartextPassword, IdentityError};

use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::realm_resolution::{internal_error_response, not_found_response};

#[derive(Template)]
#[template(path = "ui/setup.html")]
struct SetupTemplate {
    link_binding: String,
    error: Option<String>,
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

impl SetupTemplate {
    fn new(
        link_binding: String,
        error: Option<String>,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            link_binding,
            error,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/setup_sent.html")]
struct SetupSentTemplate {
    show_log_fallback: bool,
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

impl SetupSentTemplate {
    fn new(show_log_fallback: bool, product_name: String, logo_url: String) -> Self {
        Self {
            show_log_fallback,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

pub async fn setup_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let Some(token) = link_token::read(&headers) else {
        return not_found_response("Setup page is not available.");
    };

    match state.onboarding.verify_setup_token(&token) {
        Ok(()) => {}
        Err(OnboardingError::InvalidSetupToken | OnboardingError::AlreadyConfigured) => {
            return link_token::mark_spent(not_found_response("Setup page is not available."));
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to verify setup token");
            return internal_error_response();
        }
    }

    let tmpl = SetupTemplate::new(
        link_token::link_binding(&state.cookie_secret, &token),
        None,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

#[derive(Debug, Deserialize)]
pub struct SetupForm {
    #[serde(default)]
    pub link_binding: String,
    pub admin_email: String,
    pub admin_display_name: String,
    pub admin_password: FormSecret,
}

pub async fn setup_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let Some(token) = link_token::read(&headers) else {
        return not_found_response("Setup page is not available.");
    };
    if !link_token::binding_matches(&state.cookie_secret, &token, &form.link_binding) {
        return not_found_response("Setup page is not available.");
    }
    match state.onboarding.verify_setup_token(&token) {
        Ok(()) => {}
        Err(OnboardingError::InvalidSetupToken | OnboardingError::AlreadyConfigured) => {
            return link_token::mark_spent(not_found_response("Setup page is not available."));
        }
        Err(e) => {
            tracing::error!(error = %e, "failed to verify setup token on submit");
            return internal_error_response();
        }
    }

    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let binding = form.link_binding.clone();
    let setup_err = |msg: String, status: StatusCode| {
        let tmpl = SetupTemplate::new(
            binding.clone(),
            Some(msg),
            product_name.clone(),
            logo_url.clone(),
        );
        render_status(&tmpl, status)
    };

    if let Err(msg) = validate_setup_form(&form) {
        return setup_err(msg, StatusCode::BAD_REQUEST);
    }

    let password = CleartextPassword::new(form.admin_password.as_bytes().to_vec());

    let base_url = state.public_base_url();
    let admin = (
        form.admin_email.trim().to_string(),
        form.admin_display_name.trim().to_string(),
    );
    let set_up = state
        .onboarding
        .complete_setup_off_thread(admin, password, base_url);
    match set_up.await {
        Ok(outcome) => {
            state.set_current_realm(outcome.realm_id.clone());
            link_token::mark_spent(Redirect::to("/ui/setup/sent").into_response())
        }
        Err(OnboardingError::AlreadyConfigured) => {
            link_token::mark_spent(not_found_response("Setup page is not available."))
        }
        Err(OnboardingError::Identity(
            IdentityError::DuplicateEmail | IdentityError::EmailReserved,
        )) => setup_err(
            "An account with that email already exists in this system.".to_string(),
            StatusCode::CONFLICT,
        ),
        Err(OnboardingError::Identity(IdentityError::RealmNotFound)) => setup_err(
            "No realm is configured. Add a realm to hearth.yaml and restart.".to_string(),
            StatusCode::CONFLICT,
        ),
        Err(OnboardingError::Identity(IdentityError::InvalidInput { reason })) => {
            setup_err(format!("Invalid input: {reason}"), StatusCode::BAD_REQUEST)
        }
        Err(OnboardingError::Identity(IdentityError::PasswordCompromised)) => setup_err(
            crate::protocol::web::handlers_common::PASSWORD_LEAKED.to_string(),
            StatusCode::BAD_REQUEST,
        ),
        Err(OnboardingError::Identity(IdentityError::KdfOverloaded { retry_after })) => {
            super::kdf_shed_html_response(&state, retry_after, None)
        }
        Err(OnboardingError::Email(e)) => {
            tracing::error!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "setup: failed to send verification email"
            );
            setup_err(
                "The account was created but the verification email could not be sent. \
                Fix the email settings and submit this form again with the same address."
                    .to_string(),
                StatusCode::BAD_GATEWAY,
            )
        }
        Err(e) => {
            tracing::error!(error = %e, "setup: unexpected failure");
            internal_error_response()
        }
    }
}

pub async fn setup_sent(State(state): State<Arc<WebState>>) -> Response {
    let tmpl = SetupSentTemplate::new(
        state.email_is_log_transport,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render(&tmpl)
}

pub(super) fn validate_setup_form(form: &SetupForm) -> Result<(), String> {
    if form.admin_email.trim().is_empty() {
        return Err("Admin email is required.".to_string());
    }
    if !form.admin_email.contains('@') {
        return Err("Admin email does not look like an email address.".to_string());
    }
    if form.admin_display_name.trim().is_empty() {
        return Err("Display name is required.".to_string());
    }
    if form.admin_password.len() < 12 {
        return Err("Password must be at least 12 characters.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_setup_form_requires_email_at_sign() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "no-at-sign".to_string(),
            admin_display_name: "d".to_string(),
            admin_password: FormSecret::new("longenough1234".to_string()),
        };
        let err = validate_setup_form(&form).expect_err("should reject");
        assert!(err.contains("email"), "got: {err}");
    }

    #[test]
    fn validate_setup_form_requires_password_min_length() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "a@b.com".to_string(),
            admin_display_name: "d".to_string(),
            admin_password: FormSecret::new("short".to_string()),
        };
        let err = validate_setup_form(&form).expect_err("should reject");
        assert!(err.contains("12 characters"), "got: {err}");
    }

    #[test]
    fn validate_setup_form_accepts_valid_input() {
        let form = SetupForm {
            link_binding: String::new(),
            admin_email: "alice@acme.com".to_string(),
            admin_display_name: "Alice".to_string(),
            admin_password: FormSecret::new("super-secret-123".to_string()),
        };
        assert!(validate_setup_form(&form).is_ok());
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    fn assert_redacted(dbg: &str) {
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }

    #[test]
    fn setup_form_password_is_zeroized_and_redacted() {
        let form: SetupForm = serde_urlencoded::from_str(
            "link_binding=b&admin_email=a%40b.test&admin_display_name=A\
             &admin_password=CANARY-pw",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.admin_password);
        assert_eq!(form.admin_password.expose(), "CANARY-pw");
        assert_redacted(&format!("{form:?}"));
    }
}
