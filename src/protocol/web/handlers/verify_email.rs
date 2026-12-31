use std::net::SocketAddr;
use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::core::UserId;
use crate::identity::{IdentityError, Realm, SignInMethod, VerificationOrigin};
use crate::protocol::client_info::PeerAddr;

use super::super::link_token;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::realm_resolution::{
    internal_error_response, resolve_for_source, PreAuthRealm, RealmSource,
};
use super::verify_email_password::{password_page, verify_with_password, Refusal, VerifyEmailForm};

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
    message: String,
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
pub(in crate::protocol::web) struct LinkConfirmCopy<'a> {
    pub heading: &'static str,
    pub message: &'a str,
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
    copy: LinkConfirmCopy<'_>,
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
        message: copy.message.to_string(),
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

const VERIFY_EMAIL_COPY: LinkConfirmCopy<'static> = LinkConfirmCopy {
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
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<VerifyEmailForm>,
) -> Response {
    verify_email_impl(&state, &headers, peer, form, RealmSource::Path(None)).await
}

pub async fn verify_email_submit_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<VerifyEmailForm>,
) -> Response {
    verify_email_impl(
        &state,
        &headers,
        peer,
        form,
        RealmSource::Path(Some(realm_name)),
    )
    .await
}

pub async fn admin_verify_email_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<VerifyEmailForm>,
) -> Response {
    verify_email_impl(&state, &headers, peer, form, RealmSource::Admin).await
}

pub(in crate::protocol::web) fn link_refused(
    state: &WebState,
    heading: &'static str,
    message: &'static str,
    status: StatusCode,
) -> Response {
    let (product_name, logo_url) = (state.product_name.clone(), state.logo_url.clone());
    let page = VerifyInvalidTemplate::new(heading, message, product_name, logo_url);
    render_status(&page, status)
}

fn verify_link_invalid(state: &WebState) -> Response {
    link_refused(
        state,
        "Invalid link",
        "This verification link is missing or malformed.",
        StatusCode::BAD_REQUEST,
    )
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
    let form_action = format!("{action_prefix}/verify-email");
    let elsewhere = link_token::verification_origin(&state.cookie_secret, headers, &token)
        == VerificationOrigin::Elsewhere;
    if elsewhere
        && state
            .identity
            .verification_asks_for_password(realm.id(), &token)
            .await
            .unwrap_or(false)
    {
        return password_page(state, headers, &realm, form_action, &token, None);
    }
    render_link_confirm(
        state,
        headers,
        &token,
        VERIFY_EMAIL_COPY,
        form_action,
        state.realm_theme_url_for(realm.id()),
        true,
    )
}

async fn verify_email_impl(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer: SocketAddr,
    form: VerifyEmailForm,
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
    let form_action = format!("{action_prefix}/verify-email");
    let origin = link_token::verification_origin(&state.cookie_secret, headers, &token);
    let mut verified = state
        .identity
        .verify_email_token_from(realm.id(), &token, origin)
        .await
        .map_err(Refusal::Link);
    if let Err(Refusal::Link(IdentityError::RegistrationPasswordRequired)) = verified {
        verified = verify_with_password(
            state,
            headers,
            peer,
            &realm,
            token.clone(),
            form,
            &form_action,
        )
        .await;
    }
    match verified {
        Ok(user_id) => {
            let kept_return = (origin == VerificationOrigin::SameBrowser)
                .then(|| link_token::return_query(headers))
                .flatten();
            let first_passkey = first_passkey(
                state,
                headers,
                peer,
                &realm,
                &action_prefix,
                user_id,
                kept_return.as_deref(),
            );
            let mut response = match first_passkey.await {
                Some(set_up) => set_up,
                None => verified_page(state, &realm, &action_prefix, kept_return.as_deref()),
            };
            append_cookie(
                &mut response,
                &link_token::clear_origin_cookie(state.is_secure_request(headers)),
            );
            link_token::mark_spent(response)
        }
        Err(Refusal::Password(reason)) => {
            password_page(state, headers, &realm, form_action, &token, Some(reason))
        }
        Err(Refusal::Page(response)) => response,
        Err(Refusal::Link(IdentityError::KdfOverloaded { retry_after })) => {
            super::kdf_shed_html_response(state, retry_after, None)
        }
        Err(Refusal::Link(IdentityError::VerificationTokenInvalid)) => {
            let page = link_refused(
                state,
                "Link expired or already used",
                "This verification link is no longer valid. Request a new verification email from \
                the sign-in page once it becomes available.",
                StatusCode::GONE,
            );
            link_token::mark_spent(page)
        }
        Err(Refusal::Link(e)) => {
            tracing::error!(error = %e, "verify-email: unexpected failure");
            link_token::mark_spent(internal_error_response())
        }
    }
}

fn verified_page(
    state: &WebState,
    realm: &Realm,
    action_prefix: &str,
    kept_return: Option<&str>,
) -> Response {
    let mut login_url = format!("{action_prefix}/login");
    if let Some(query) = kept_return {
        login_url = format!("{login_url}?{query}");
    }
    let mut tmpl = VerifyOkTemplate::new(
        login_url,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.realm_theme_url = state.realm_theme_url_for(realm.id());
    tmpl.inline_theme_css = state.inline_theme_css();
    render(&tmpl)
}

async fn first_passkey(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer: SocketAddr,
    realm: &Realm,
    action_prefix: &str,
    user_id: UserId,
    kept_return: Option<&str>,
) -> Option<Response> {
    let factors = state.identity.second_factors(realm.id(), &user_id).await;
    let linked = state
        .identity
        .list_external_identities_for_user(realm.id(), &user_id)
        .await;
    if !factors.is_ok_and(|held| held.lacks_the_way_in(SignInMethod::Inbox))
        || !linked.is_ok_and(|linked| linked.is_empty())
    {
        return None;
    }
    let return_to = kept_return.and_then(|query| {
        let mut pairs = form_urlencoded::parse(query.as_bytes());
        pairs.next().map(|(_, target)| target.into_owned())
    });
    let next = super::magic_link::first_sign_in(
        state,
        headers,
        peer,
        realm,
        action_prefix,
        &user_id,
        return_to,
    );
    Some(next.await)
}
