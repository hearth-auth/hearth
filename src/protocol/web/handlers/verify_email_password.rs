use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::abuse::runtime::PreAuthVerdict;
use crate::audit::Actor;
use crate::core::{FormSecret, UserId};
use crate::identity::{gate, CleartextPassword, IdentityError, KdfGateError, Realm};
use crate::protocol::audit_log::signing_in;
use crate::protocol::client_info::extract_client_ip;

use super::super::link_token;
use super::super::templates::{render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::password_reset::MIN_BROWSER_PASSWORD_LENGTH;

const NOT_ACCEPTED: &str = "That password was not accepted. Try again later, or choose a new one.";

#[derive(Default, Deserialize)]
pub struct VerifyEmailForm {
    #[serde(default)]
    pub link_binding: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub password: FormSecret,
    #[serde(default)]
    pub new_password: FormSecret,
    #[serde(default)]
    pub new_password_confirm: FormSecret,
}

impl std::fmt::Debug for VerifyEmailForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyEmailForm")
            .field("link_binding", &self.link_binding)
            .field("password", &"<redacted>")
            .field("new_password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Template)]
#[template(path = "ui/verify_email_password.html")]
struct VerifyPasswordTemplate {
    error: Option<String>,
    form_action: String,
    link_binding: String,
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

pub(super) fn password_page(
    state: &WebState,
    headers: &HeaderMap,
    realm: &Realm,
    form_action: String,
    token: &str,
    error: Option<String>,
) -> Response {
    let held = super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string);
    let (csrf, fresh_cookie) = if let Some(csrf) = held {
        (csrf, None)
    } else {
        let (csrf, cookie) = super::auth::fresh_csrf_cookie(state.is_secure_request(headers));
        (csrf, Some(cookie))
    };
    let status = if error.is_some() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::OK
    };
    let page = VerifyPasswordTemplate {
        error,
        form_action,
        link_binding: link_token::link_binding(&state.cookie_secret, token),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf: Some(csrf),
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url_for(realm.id()),
        inline_theme_css: state.inline_theme_css(),
    };
    let mut resp = render_status(&page, status);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

pub(super) enum Refusal {
    Password(String),
    Link(IdentityError),
    Page(Response),
}

impl From<IdentityError> for Refusal {
    fn from(e: IdentityError) -> Self {
        match e {
            IdentityError::RegistrationPasswordRequired => {
                Self::Password("Enter the password, or choose a new one.".to_string())
            }
            IdentityError::InvalidCredential { .. }
            | IdentityError::RateLimited
            | IdentityError::PasswordExpired
            | IdentityError::AuthMethodNotAllowed { .. } => {
                Self::Password(NOT_ACCEPTED.to_string())
            }
            IdentityError::InvalidInput { reason } => {
                Self::Password(format!("This password cannot be used: {reason}."))
            }
            IdentityError::PasswordCompromised => Self::Password(
                "This password is known from a data breach. Choose a different one.".to_string(),
            ),
            e => Self::Link(e),
        }
    }
}

pub(super) async fn verify_with_password(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer: SocketAddr,
    realm: &Realm,
    token: FormSecret,
    form: VerifyEmailForm,
    form_action: &str,
) -> Result<UserId, Refusal> {
    let chooses_new = !form.new_password.is_empty() || !form.new_password_confirm.is_empty();
    if !chooses_new && form.password.is_empty() {
        return Err(IdentityError::RegistrationPasswordRequired.into());
    }
    if chooses_new {
        check_new_password(&form)?;
    }
    let work = {
        let state = Arc::clone(state);
        let realm = realm.clone();
        let ip = extract_client_ip(headers, peer, &state.trusted_proxies);
        async move {
            if chooses_new {
                let chosen = CleartextPassword::new(form.new_password.as_bytes().to_vec());
                return state
                    .identity
                    .verify_email_with_new_password(realm.id(), &token, chosen)
                    .await;
            }
            verify_registered(&state, &realm, &ip, &token, &form.password).await
        }
    };
    match gate().admitted(work).await {
        Ok(verified) => verified.map_err(Refusal::from),
        Err(KdfGateError::Overloaded { retry_after }) => Err(Refusal::Page(
            super::kdf_shed_html_response(state, retry_after, Some(form_action.to_string())),
        )),
        Err(KdfGateError::Join(_)) => Err(Refusal::Page(
            StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        )),
    }
}

fn check_new_password(form: &VerifyEmailForm) -> Result<(), Refusal> {
    if *form.new_password != *form.new_password_confirm {
        return Err(Refusal::Password("Passwords do not match.".to_string()));
    }
    if form.new_password.len() < MIN_BROWSER_PASSWORD_LENGTH {
        return Err(Refusal::Password(format!(
            "Password must be at least {MIN_BROWSER_PASSWORD_LENGTH} characters."
        )));
    }
    Ok(())
}

async fn verify_registered(
    state: &WebState,
    realm: &Realm,
    ip: &str,
    token: &str,
    password: &FormSecret,
) -> Result<UserId, IdentityError> {
    state
        .identity
        .check_ip_login_rate_limit(realm.id(), ip)
        .await?;
    let guard_ip = ip.parse().ok();
    let verdict =
        state
            .abuse_guards
            .pre_auth_login(guard_ip, "", realm.config().cidr_policy.as_ref());
    if !matches!(verdict, PreAuthVerdict::Allow) {
        return Err(IdentityError::RateLimited);
    }
    let verified = state
        .identity
        .acting_as(signing_in(Actor::Anonymous, Some(ip)))
        .verify_email_with_password(
            realm.id(),
            token,
            CleartextPassword::new(password.as_bytes().to_vec()),
        )
        .await;
    match &verified {
        Ok(_) => state.abuse_guards.record_login_success(guard_ip),
        Err(IdentityError::VerificationTokenInvalid | IdentityError::KdfOverloaded { .. }) => {}
        Err(_) => {
            state.identity.record_ip_login_attempt(realm.id(), ip).await;
            state.abuse_guards.record_login_failure(guard_ip);
        }
    }
    verified
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    #[test]
    fn verify_email_form_is_zeroized_and_redacted() {
        let form: VerifyEmailForm = serde_urlencoded::from_str(
            "link_binding=b&password=CANARY-a&new_password=CANARY-b&new_password_confirm=CANARY-c",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.password);
        assert_zeroize_on_drop(&form.new_password);
        assert_zeroize_on_drop(&form.new_password_confirm);
        assert_eq!(form.new_password_confirm.expose(), "CANARY-c");
        let shown = format!("{form:?}");
        assert!(!shown.contains("CANARY"), "Debug leaked a secret: {shown}");
    }
}
