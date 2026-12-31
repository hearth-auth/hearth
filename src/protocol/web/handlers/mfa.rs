use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::core::{RealmId, UserId};
use crate::identity::{
    gate, is_totp_code, FactorEnrolment, IdentityError, KdfGateError, MfaProof, RequiredAction,
    SecondFactor, SecondFactors, SessionContext, SignInStep,
};
use crate::protocol::client_info::PeerAddr;

use super::super::auth::{
    clear_mfa_pending_cookie, cookie_value_from_headers, issue_auth_cookies, live_pending_sign_in,
    MFA_PENDING_COOKIE,
};
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login::kdf_shed_html_response;
use super::login_page::with_return_to;
use super::realm_resolution::internal_error_response;

#[derive(Template)]
#[template(path = "ui/mfa_enroll_required.html")]
struct MfaEnrollRequiredTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    passkey_instead: bool,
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

impl MfaEnrollRequiredTemplate {
    fn new(
        error: Option<String>,
        secret_base32: String,
        provisioning_uri: String,
        qr_svg: String,
        recovery_codes: Vec<String>,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            error,
            secret_base32,
            provisioning_uri,
            qr_svg,
            recovery_codes,
            passkey_instead: false,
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
#[template(path = "ui/mfa_challenge.html")]
struct MfaChallengeTemplate {
    recovery: bool,
    withdrawn: bool,
    closed: bool,
    error: Option<String>,
    form_action: String,
    recovery_code_url: String,
    return_to: Option<String>,
    reload_url: Option<String>,
    passkey_instead: bool,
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

impl MfaChallengeTemplate {
    fn new(
        error: Option<String>,
        product_name: String,
        logo_url: String,
        return_to: Option<String>,
    ) -> Self {
        Self {
            recovery: false,
            withdrawn: false,
            closed: false,
            error,
            form_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            return_to,
            reload_url: None,
            passkey_instead: false,
            login_url: "/ui/login".to_string(),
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

#[derive(Debug, Deserialize)]
pub struct MfaChallengeForm {
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn mfa_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    challenge_page(&state, &headers, false).await
}

pub async fn mfa_recovery_form(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    challenge_page(&state, &headers, true).await
}

pub(super) async fn sign_in_again(state: &WebState, headers: &HeaderMap) -> Response {
    Redirect::to(&super::auth::login_page_from(state, headers).await).into_response()
}

async fn challenge_page(state: &Arc<WebState>, headers: &HeaderMap, recovery: bool) -> Response {
    let Some(raw) = cookie_value_from_headers(headers, MFA_PENDING_COOKIE) else {
        return sign_in_again(state, headers).await;
    };
    let Some(pending) = live_pending_sign_in(state, raw) else {
        return sign_in_again(state, headers).await;
    };
    let replacement = match withdrawn_totp_replacement(state, &pending).await {
        Ok(replacement) => replacement,
        Err(response) => return response,
    };
    if replacement == WithdrawnTotp::NothingToSetUp {
        return nothing_to_set_up_page(state, &pending.realm_id).await;
    }
    let token = super::auth::PageToken::of(state, headers);
    let passkey_instead = passkey_instead(state, &pending).await;

    let mut tmpl = MfaChallengeTemplate::new(
        None,
        state.product_name.clone(),
        state.logo_url.clone(),
        pending.return_to,
    );
    tmpl.recovery = recovery;
    tmpl.withdrawn = replacement != WithdrawnTotp::No;
    tmpl.passkey_instead = passkey_instead;
    tmpl.csrf = Some(token.value.clone());
    token.keep(render(&tmpl))
}

async fn passkey_instead(state: &WebState, pending: &super::auth::MfaPending) -> bool {
    let (realm, user, first) = (&pending.realm_id, &pending.user_id, pending.first_factor);
    super::second_factor::passkey_instead(state, realm, user, first).await
}

pub async fn mfa_challenge_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaChallengeForm>,
) -> Response {
    let session_ctx = super::required_action::client_context(&state, &headers, peer_addr);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return mfa_expired_response(&state, &headers).await;
    };
    let Some(pending) = live_pending_sign_in(&state, raw) else {
        return mfa_expired_response(&state, &headers).await;
    };

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        return challenge_csrf_expired_response(&state, &headers, &pending);
    }

    let withdrawn = match withdrawn_totp_replacement(&state, &pending).await {
        Ok(WithdrawnTotp::NothingToSetUp) => {
            return nothing_to_set_up_page(&state, &pending.realm_id).await
        }
        Ok(WithdrawnTotp::SetUp(action)) => Some(action),
        Ok(WithdrawnTotp::No) => None,
        Err(response) => return response,
    };

    let code = form.code.trim();
    let check = CodeCheck {
        realm: &pending.realm_id,
        user: &pending.user_id,
        withdrawn: withdrawn.is_some(),
        return_to: pending.return_to.as_deref(),
        page: "/ui/mfa-challenge",
    };
    let verify_result = match verify_code(&state, &check, code).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    if let Err(e) = verify_result {
        return challenge_failure_response(
            &state,
            &headers,
            pending.return_to.clone(),
            !is_totp_code(code),
            withdrawn.is_some(),
            passkey_instead(&state, &pending).await,
            &e,
        );
    }

    {
        let nonce = &pending.nonce;
        let exp_secs = super::auth::spent_mfa_nonce_until(state.clock.now());
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, nonce, exp_secs)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(&state, &headers).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "mfa-challenge: nonce redemption failed");
                return mfa_expired_response(&state, &headers).await;
            }
        }
    }

    if let Some(action) = withdrawn {
        return start_replacement(&state, &headers, &pending, session_ctx, action).await;
    }
    match finish_mfa_sign_in(&state, &headers, &pending, session_ctx).await {
        Ok(response) => response,
        Err(e) => {
            tracing::error!(error = %e, "mfa-challenge: create_session failed");
            session_refused(&state, &pending.realm_id, &e).await
        }
    }
}

fn challenge_csrf_expired_response(
    state: &WebState,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
) -> Response {
    let secure = state.is_secure_request(headers);
    let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
    let mut tmpl = MfaChallengeTemplate::new(
        Some("Your session has expired. Please reload the page and try again.".to_string()),
        state.product_name.clone(),
        state.logo_url.clone(),
        pending.return_to.clone(),
    );
    tmpl.csrf = Some(csrf_value);
    tmpl.reload_url = Some(tmpl.form_action.clone());
    let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
    append_cookie(&mut resp, &csrf_cookie);
    resp
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WithdrawnTotp {
    No,
    SetUp(RequiredAction),
    NothingToSetUp,
}

async fn withdrawn_totp_replacement(
    state: &Arc<WebState>,
    pending: &super::auth::MfaPending,
) -> Result<WithdrawnTotp, Response> {
    let lookup = async {
        let mfa_required = state
            .identity
            .effective_mfa_requirement(&pending.realm_id, &pending.user_id, None)
            .await?;
        let factors = state
            .identity
            .second_factors(&pending.realm_id, &pending.user_id)
            .await?;
        let first = pending.first_factor;
        let step = factors.next_step(first.sign_in_method(), first.proof(), mfa_required);
        if step != SignInStep::Prove(SecondFactor::WithdrawnTotp) {
            return Ok(WithdrawnTotp::No);
        }
        Ok(match factors.replacement_for_withdrawn_totp(mfa_required) {
            Some(FactorEnrolment::EmailOtp) => WithdrawnTotp::SetUp(RequiredAction::EnrollEmailOtp),
            Some(FactorEnrolment::Totp | FactorEnrolment::Passkey) => {
                WithdrawnTotp::SetUp(RequiredAction::EnrollMfa)
            }
            None => WithdrawnTotp::NothingToSetUp,
        })
    };
    lookup.await.map_err(|e: IdentityError| {
        tracing::warn!(error = %e, "mfa-challenge: factor lookup failed");
        internal_error_response()
    })
}

async fn nothing_to_set_up_page(state: &WebState, realm_id: &RealmId) -> Response {
    let mut tmpl = MfaChallengeTemplate::new(
        Some(
            "Authenticator apps are no longer accepted here, and there is no other method that \
             you can set up. Ask your administrator to allow one."
                .to_string(),
        ),
        state.product_name.clone(),
        state.logo_url.clone(),
        None,
    );
    tmpl.closed = true;
    tmpl.login_url = super::auth::login_page_of(state, realm_id).await;
    render_status(&tmpl, StatusCode::CONFLICT)
}

async fn start_replacement(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
    session_ctx: SessionContext,
    action: RequiredAction,
) -> Response {
    let first = pending.first_factor;
    let started = super::required_action::start_browser_actions(
        state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: first.proof(),
            sign_in: first.sign_in_method(),
            ..session_ctx
        },
        pending.access_generation,
        first,
        headers,
        state.clock.now(),
        &super::required_action::ActionScope {
            set_up: Some(action),
            ..Default::default()
        },
    )
    .await;
    state.set_current_realm(pending.realm_id.clone());
    match started {
        Some(response) => response,
        None => sign_in_again(state, headers).await,
    }
}

pub(in crate::protocol::web) struct CodeCheck<'a> {
    pub realm: &'a RealmId,
    pub user: &'a UserId,
    pub withdrawn: bool,
    pub return_to: Option<&'a str>,
    pub page: &'a str,
}

pub(in crate::protocol::web) async fn verify_code(
    state: &Arc<WebState>,
    check: &CodeCheck<'_>,
    code: &str,
) -> Result<Result<(), IdentityError>, Response> {
    let (realm_id, user_id) = (check.realm, check.user);
    if is_totp_code(code) {
        return Ok(if check.withdrawn {
            state
                .identity
                .verify_withdrawn_totp(realm_id, user_id, code)
                .await
        } else {
            state.identity.verify_totp(realm_id, user_id, code).await
        });
    }
    match gate()
        .admitted(async {
            if check.withdrawn {
                state
                    .identity
                    .verify_withdrawn_totp(realm_id, user_id, code)
                    .await
            } else {
                state
                    .identity
                    .verify_recovery_code(realm_id, user_id, code)
                    .await
            }
        })
        .await
    {
        Ok(result) => Ok(result),
        Err(KdfGateError::Overloaded { retry_after }) => Err(kdf_shed_html_response(
            state,
            retry_after,
            Some(with_return_to(check.page, check.return_to)),
        )),
        Err(KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "mfa-challenge: recovery-code task failed");
            Err(internal_error_response())
        }
    }
}

pub(in crate::protocol::web) fn challenge_error(
    error: &IdentityError,
) -> (&'static str, StatusCode) {
    match error {
        IdentityError::RateLimited => (
            "Too many failed attempts. Please wait a few minutes and try again.",
            StatusCode::TOO_MANY_REQUESTS,
        ),
        IdentityError::InvalidMfaCode | IdentityError::MfaNotEnabled => {
            ("Invalid code. Please try again.", StatusCode::UNAUTHORIZED)
        }
        e => {
            tracing::warn!(error = %e, "mfa-challenge: verification failed");
            ("Invalid code. Please try again.", StatusCode::UNAUTHORIZED)
        }
    }
}

pub(in crate::protocol::web) struct OldCode<'a> {
    pub form_action: &'a str,
    pub recovery_page: &'a str,
    pub recovery: bool,
    pub csrf: Option<String>,
    pub error: Option<(&'a str, StatusCode)>,
}

pub(in crate::protocol::web) fn old_code_page(state: &WebState, page: OldCode<'_>) -> Response {
    let mut tmpl = MfaChallengeTemplate::new(
        page.error.map(|(message, _)| message.to_string()),
        state.product_name.clone(),
        state.logo_url.clone(),
        None,
    );
    tmpl.form_action = page.form_action.to_string();
    tmpl.recovery_code_url = page.recovery_page.to_string();
    tmpl.recovery = page.recovery;
    tmpl.withdrawn = true;
    tmpl.csrf = page.csrf;
    render_status(&tmpl, page.error.map_or(StatusCode::OK, |(_, s)| s))
}

fn challenge_failure_response(
    state: &WebState,
    headers: &HeaderMap,
    return_to: Option<String>,
    recovery: bool,
    withdrawn: bool,
    passkey_instead: bool,
    error: &IdentityError,
) -> Response {
    let (message, status) = challenge_error(error);
    let mut tmpl = MfaChallengeTemplate::new(
        Some(message.to_string()),
        state.product_name.clone(),
        state.logo_url.clone(),
        return_to,
    );
    tmpl.recovery = recovery;
    tmpl.withdrawn = withdrawn;
    tmpl.passkey_instead = passkey_instead;
    tmpl.csrf = super::auth::csrf_cookie_value_from_headers(headers).map(str::to_string);
    render_status(&tmpl, status)
}

pub(super) async fn session_refused(
    state: &WebState,
    realm_id: &RealmId,
    error: &IdentityError,
) -> Response {
    super::handlers_common::limit_page(state, realm_id, error)
        .await
        .unwrap_or_else(internal_error_response)
}

async fn finish_mfa_sign_in(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
    session_ctx: SessionContext,
) -> Result<Response, IdentityError> {
    let mfa_required = state
        .identity
        .effective_mfa_requirement(&pending.realm_id, &pending.user_id, None)
        .await?;
    let sign_in = pending.first_factor.sign_in_method();
    let step = state
        .identity
        .second_factors(&pending.realm_id, &pending.user_id)
        .await?
        .next_step(sign_in, MfaProof::Proved, mfa_required);
    if step == SignInStep::Prove(SecondFactor::Passkey) {
        return Ok(super::second_factor::redirect_to_second_factor(
            state,
            &pending.realm_id,
            &pending.user_id,
            super::second_factor::SecondFactorStep::Passkey,
            pending.first_factor,
            pending.access_generation,
            pending.return_to.as_deref(),
            state.is_secure_request(headers),
        ));
    }

    let now_ra = state.clock.now();
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: MfaProof::Proved,
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.access_generation,
        pending.first_factor,
        headers,
        now_ra,
    )
    .await
    {
        state.set_current_realm(pending.realm_id.clone());
        return Ok(ra_response);
    }

    let session_ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    let session = state
        .identity
        .start_session(
            &pending.realm_id,
            &pending.user_id,
            pending.access_generation,
            &session_ctx,
        )
        .await?;
    let secure = state.is_secure_request(headers);
    let cookies = issue_auth_cookies(
        &state.cookie_secret,
        &pending.realm_id,
        session.id(),
        secure,
    );

    let location = pending.return_to.as_deref().unwrap_or("/ui");
    let mut response = Redirect::to(location).into_response();
    cookies.append_to(&mut response, secure);
    append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
    append_cookie(
        &mut response,
        &super::auth::last_realm_cookie(
            &super::auth::last_realm_value(&state.identity, &pending.realm_id).await,
            secure,
        ),
    );
    Ok(response)
}

pub(super) async fn mfa_expired_response(state: &WebState, headers: &HeaderMap) -> Response {
    let mut tmpl = MfaChallengeTemplate::new(
        Some("Your session has expired. Please sign in again.".to_string()),
        state.product_name.clone(),
        state.logo_url.clone(),
        None,
    );
    tmpl.closed = true;
    tmpl.login_url = super::auth::login_page_from(state, headers).await;
    render_status(&tmpl, StatusCode::UNAUTHORIZED)
}

async fn forced_enrolment_refusal(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
) -> Option<Response> {
    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id).await,
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return Some(sign_in_again(state, headers).await);
    };
    match super::second_factor::second_factor_step(state, &realm, &user, pending.first_factor).await
    {
        Ok(Some(super::second_factor::SecondFactorStep::EnrolTotp)) => None,
        Ok(Some(step)) => Some(Redirect::to(step.path()).into_response()),
        Ok(None) => Some(sign_in_again(state, headers).await),
        Err(e) => {
            tracing::warn!(error = %e, "forced enrolment: factor lookup failed");
            Some(internal_error_response())
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct MfaEnrollRequiredQuery {
    #[serde(default)]
    pub with: Option<String>,
}

async fn start_passkey_set_up(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    peer_addr: std::net::SocketAddr,
    pending: &super::auth::MfaPending,
) -> Response {
    let first = pending.first_factor;
    let started = super::required_action::required_action_check_browser(
        state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: first.proof(),
            sign_in: first.sign_in_method(),
            ..super::required_action::client_context(state, headers, peer_addr)
        },
        pending.access_generation,
        first,
        headers,
        state.clock.now(),
    )
    .await;
    let Some(mut response) = started else {
        return sign_in_again(state, headers).await;
    };
    let location = response.headers().get(header::LOCATION);
    if location.is_some_and(|to| to == "/required-action/enroll-mfa") {
        response.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("/required-action/enroll-mfa?with=passkey"),
        );
    }
    response
}

pub async fn mfa_enroll_required_form(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<MfaEnrollRequiredQuery>,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return sign_in_again(&state, &headers).await;
    };
    let Some(pending) = live_pending_sign_in(&state, raw) else {
        return sign_in_again(&state, &headers).await;
    };
    if let Some(refusal) = forced_enrolment_refusal(&state, &headers, &pending).await {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let identity = state.identity.clone();
    let factors = identity.second_factors(&realm_id, &user_id).await;
    let passkey_instead = factors.is_ok_and(SecondFactors::passkey_instead_of_new_app);
    if passkey_instead && query.with.as_deref() == Some("passkey") {
        return start_passkey_set_up(&state, &headers, peer_addr, &pending).await;
    }
    let enroll_result = identity.enroll_totp(&realm_id, &user_id).await;

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_csrf_cookie) =
        if let Some(existing) = cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
            (existing.to_string(), None)
        } else {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        };

    match enroll_result {
        Ok(enrollment) => {
            use super::account::generate_qr_svg;
            let provisioning_uri = enrollment.provisioning_uri(&state.product_name_for(&realm_id));
            let qr_svg = generate_qr_svg(&provisioning_uri);
            let mut tmpl = MfaEnrollRequiredTemplate::new(
                None,
                enrollment.secret_base32,
                provisioning_uri,
                qr_svg,
                enrollment.recovery_codes.as_slice().to_vec(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.passkey_instead = passkey_instead;
            tmpl.csrf = Some(csrf_value);
            let mut resp = render(&tmpl);
            if let Some(cookie) = fresh_csrf_cookie {
                append_cookie(&mut resp, &cookie);
            }
            resp
        }
        Err(IdentityError::MfaAlreadyEnabled) => Redirect::to("/ui/mfa-challenge").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "forced enroll_totp failed");
            let tmpl = MfaEnrollRequiredTemplate::new(
                Some("Unable to start MFA enrollment. Please try signing in again.".to_string()),
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollRequiredForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn mfa_enroll_required_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaEnrollRequiredForm>,
) -> Response {
    let session_ctx = super::required_action::client_context(&state, &headers, peer_addr);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return sign_in_again(&state, &headers).await;
    };
    let Some(pending) = live_pending_sign_in(&state, raw) else {
        return sign_in_again(&state, &headers).await;
    };

    let csrf_ok = match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        return enrol_error_page(
            &state,
            &headers,
            "Your session has expired. Please try again.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }

    if let Some(refusal) = forced_enrolment_refusal(&state, &headers, &pending).await {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();
    let verify_result = identity
        .verify_totp_enrollment(&realm_id, &user_id, &code)
        .await;
    if let Err(e) = verify_result {
        return enrol_failure_response(&state, &headers, e);
    }
    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        &realm_id,
        &user_id,
        crate::identity::email::SignInChange::Totp,
    )
    .await;

    {
        let exp_secs = super::auth::spent_mfa_nonce_until(state.clock.now());
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(&state, &headers).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "forced enrol: nonce redemption failed");
                return mfa_expired_response(&state, &headers).await;
            }
        }
    }

    match finish_mfa_sign_in(&state, &headers, &pending, session_ctx).await {
        Ok(response) => response,
        Err(e) => {
            tracing::error!(error = %e, "forced enrollment: create_session failed");
            session_refused(&state, &pending.realm_id, &e).await
        }
    }
}

fn enrol_error_page(
    state: &WebState,
    headers: &HeaderMap,
    message: &str,
    status: StatusCode,
) -> Response {
    let token = super::auth::PageToken::of(state, headers);
    let mut tmpl = MfaEnrollRequiredTemplate::new(
        Some(message.to_string()),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.csrf = Some(token.value.clone());
    token.keep(render_status(&tmpl, status))
}

fn enrol_failure_response(state: &WebState, headers: &HeaderMap, error: IdentityError) -> Response {
    match error {
        IdentityError::RateLimited => enrol_error_page(
            state,
            headers,
            "Too many failed attempts. Please wait a few minutes and try again.",
            StatusCode::TOO_MANY_REQUESTS,
        ),
        IdentityError::InvalidMfaCode => enrol_error_page(
            state,
            headers,
            "Invalid code. Please try again.",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        IdentityError::MfaNotEnabled => Redirect::to("/ui/mfa-enroll-required").into_response(),
        e => {
            tracing::warn!(error = %e, "forced verify_totp_enrollment failed");
            enrol_error_page(
                state,
                headers,
                "Unable to activate MFA right now. Please try again.",
                StatusCode::UNPROCESSABLE_ENTITY,
            )
        }
    }
}
