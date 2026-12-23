use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::identity::{IdentityError, VerificationOrigin};

use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::realm_resolution::{
    internal_error_response, resolve_for_source, PreAuthRealm, RealmSource,
};

#[derive(Template)]
#[template(path = "ui/verify_email_ok.html")]
struct VerifyOkTemplate {
    login_url: String,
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

impl VerifyOkTemplate {
    fn new(login_url: String, product_name: String, logo_url: String) -> Self {
        Self {
            login_url,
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
#[template(path = "ui/verify_email_invalid.html")]
struct VerifyInvalidTemplate {
    heading: &'static str,
    message: &'static str,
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

impl VerifyInvalidTemplate {
    fn new(
        heading: &'static str,
        message: &'static str,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            heading,
            message,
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
#[template(path = "ui/link_confirm.html")]
struct LinkConfirmTemplate {
    heading: &'static str,
    message: &'static str,
    button_label: &'static str,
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

#[derive(Clone, Copy, Debug)]
pub(in crate::protocol::web) struct LinkConfirmCopy {
    pub heading: &'static str,
    pub message: &'static str,
    pub button_label: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct LinkConfirmForm {
    #[serde(default)]
    pub link_binding: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub(in crate::protocol::web) fn render_link_confirm(
    state: &WebState,
    headers: &HeaderMap,
    token: &str,
    copy: LinkConfirmCopy,
    form_action: String,
    realm_theme_url: Option<String>,
    issue_csrf: bool,
) -> Response {
    let (csrf, fresh_cookie) = if issue_csrf {
        if let Some(existing) = super::auth::csrf_cookie_value_from_headers(headers) {
            (Some(existing.to_string()), None)
        } else {
            let (value, cookie) = super::auth::fresh_csrf_cookie(state.is_secure_request(headers));
            (Some(value), Some(cookie))
        }
    } else {
        (None, None)
    };
    let mut resp = render(&LinkConfirmTemplate {
        heading: copy.heading,
        message: copy.message,
        button_label: copy.button_label,
        form_action,
        link_binding: link_token::link_binding(&state.cookie_secret, token),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf,
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url,
        inline_theme_css: state.inline_theme_css(),
    });
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

const VERIFY_EMAIL_COPY: LinkConfirmCopy = LinkConfirmCopy {
    heading: "Confirm your email address",
    message: "Confirm that this address is yours to activate your account.",
    button_label: "Verify email",
};

pub async fn verify_email(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Path(None)).await
}

pub async fn verify_email_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_verify_email(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    verify_email_page_impl(&state, &headers, RealmSource::Admin).await
}

pub async fn verify_email_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Path(None)).await
}

pub async fn verify_email_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Path(Some(realm_name))).await
}

pub async fn admin_verify_email_submit(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<LinkConfirmForm>,
) -> Response {
    verify_email_impl(&state, &headers, &form, RealmSource::Admin).await
}

fn verify_link_invalid(state: &WebState) -> Response {
    let tmpl = VerifyInvalidTemplate::new(
        "Invalid link",
        "This verification link is missing or malformed.",
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    render_status(&tmpl, StatusCode::BAD_REQUEST)
}

async fn verify_email_page_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    source: RealmSource,
) -> Response {
    let Some(token) = link_token::read(headers) else {
        return verify_link_invalid(state);
    };
    let (realm, action_prefix) = match resolve_for_source(state, source, false).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    render_link_confirm(
        state,
        headers,
        &token,
        VERIFY_EMAIL_COPY,
        format!("{action_prefix}/verify-email"),
        state.realm_theme_url_for(realm.id()),
        true,
    )
}

async fn verify_email_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    form: &LinkConfirmForm,
    source: RealmSource,
) -> Response {
    let (realm, action_prefix) = match resolve_for_source(state, source, true).await {
        Ok(PreAuthRealm {
            realm,
            action_prefix,
        }) => (realm, action_prefix),
        Err(resp) => return resp,
    };
    let Some(token) =
        link_token::confirmed_token(state, headers, &form.link_binding, &form.csrf, true)
    else {
        return verify_link_invalid(state);
    };
    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let origin = link_token::verification_origin(&state.cookie_secret, headers, &token);

    let federated_return = (origin == VerificationOrigin::FederatedLoginBrowser)
        .then(|| link_token::federated_return_query(headers))
        .flatten();

    link_token::mark_spent(
        match state
            .identity
            .verify_email_token_from(realm.id(), &token, origin)
            .await
        {
            Ok(_) => {
                let mut login_url = format!("{action_prefix}/login");
                if let Some(query) = federated_return {
                    login_url = format!("{login_url}?{query}");
                }
                let mut tmpl = VerifyOkTemplate::new(login_url, product_name, logo_url);
                tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
                tmpl.inline_theme_css = state.inline_theme_css();
                let mut response = render(&tmpl);
                append_cookie(
                    &mut response,
                    &link_token::clear_federated_origin_cookie(state.is_secure_request(headers)),
                );
                response
            }
            Err(IdentityError::VerificationTokenInvalid) => {
                let tmpl = VerifyInvalidTemplate::new(
                "Link expired or already used",
                "This verification link is no longer valid. Request a new verification email from \
                the sign-in page once it becomes available.",
                product_name,
                logo_url,
            );
                render_status(&tmpl, StatusCode::GONE)
            }
            Err(e) => {
                tracing::error!(error = %e, "verify-email: unexpected failure");
                internal_error_response()
            }
        },
    )
}
