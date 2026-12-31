use std::sync::Arc;

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::audit::Actor;
use crate::core::RealmId;
use crate::identity::{IdentityError, MailedCodeUse, SessionContext};
use crate::protocol::audit_log::signing_in;
use crate::protocol::client_info::PeerAddr;

use super::super::auth::{
    clear_mfa_pending_cookie, cookie_value_from_headers, issue_auth_cookies, live_pending_sign_in,
    MFA_PENDING_COOKIE,
};
use super::super::handlers_common;
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::mfa::{mfa_expired_response, session_refused, sign_in_again};
use super::realm_resolution::internal_error_response;
use super::second_factor::SecondFactorStep;

#[derive(Template)]
#[template(path = "ui/mfa_otp_challenge.html")]
struct MfaOtpChallengeTemplate {
    error: Option<String>,
    prompt: String,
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

impl MfaOtpChallengeTemplate {
    fn new(error: Option<String>, prompt: String, product_name: String, logo_url: String) -> Self {
        Self {
            error,
            prompt,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::protocol::web) enum OtpFactor {
    Email,
}

impl OtpFactor {
    fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email_otp",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "email_otp" => Some(Self::Email),
            _ => None,
        }
    }
}

async fn owed_step(
    state: &Arc<WebState>,
    realm: &crate::identity::Realm,
    user: &crate::identity::User,
    pending: &super::auth::MfaPending,
) -> Result<Option<SecondFactorStep>, Response> {
    super::second_factor::second_factor_step(state, realm, user, pending.first_factor)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "mfa-otp-challenge: factor lookup failed");
            internal_error_response()
        })
}

async fn issue_login_otp(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user: &crate::identity::User,
    factor: OtpFactor,
) -> Result<(String, String), IdentityError> {
    let now_ts = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    match factor {
        OtpFactor::Email => {
            let email_service = state.email.as_ref().ok_or(IdentityError::MfaNotEnabled)?;
            let key = super::required_action::email_otp_hmac_key_bytes(state);
            let nonce = state
                .identity
                .issue_email_otp(
                    realm_id,
                    user.email(),
                    &key,
                    email_service,
                    MailedCodeUse::SecondFactor,
                    now_ts,
                )
                .await?;
            Ok((
                nonce,
                "We sent a 6-digit code to your email address.".to_string(),
            ))
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct MfaOtpChallengeQuery {
    #[serde(default)]
    pub resend: Option<String>,
}

fn otp_sent_prompt(factor: OtpFactor) -> String {
    match factor {
        OtpFactor::Email => "Enter the 6-digit code we sent to your email address.".to_string(),
    }
}

pub async fn mfa_otp_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Query(query): Query<MfaOtpChallengeQuery>,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return sign_in_again(&state, &headers).await;
    };
    let Some(pending) = live_pending_sign_in(&state, raw) else {
        return sign_in_again(&state, &headers).await;
    };

    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id).await,
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return sign_in_again(&state, &headers).await;
    };
    let factor = match owed_step(&state, &realm, &user, &pending).await {
        Ok(Some(SecondFactorStep::Otp(factor))) => factor,
        Ok(Some(step)) => return Redirect::to(step.path()).into_response(),
        Ok(None) => return sign_in_again(&state, &headers).await,
        Err(response) => return response,
    };

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) =
        if let Some(existing) = cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
            (existing.to_string(), None)
        } else {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        };

    let outstanding = query.resend.is_none()
        && cookie_value_from_headers(&headers, super::auth::MFA_OTP_COOKIE)
            .and_then(|raw| super::auth::parse_mfa_otp_cookie(&state.cookie_secret, &pending, raw))
            .is_some_and(|c| OtpFactor::parse(&c.factor) == Some(factor));
    if outstanding {
        let mut tmpl = MfaOtpChallengeTemplate::new(
            None,
            otp_sent_prompt(factor),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        let mut resp = render(&tmpl);
        if let Some(cookie) = fresh_cookie {
            append_cookie(&mut resp, &cookie);
        }
        return resp;
    }

    let issued = {
        let state = Arc::clone(&state);
        let realm_id = pending.realm_id.clone();
        let user = user.clone();
        issue_login_otp(&state, &realm_id, &user, factor).await
    };
    let (nonce, prompt) = match issued {
        Ok(v) => v,
        Err(e) => {
            return otp_issue_failure_response(
                &state,
                factor,
                csrf_value,
                fresh_cookie,
                secure,
                &e,
            );
        }
    };

    let mut tmpl = MfaOtpChallengeTemplate::new(
        None,
        prompt,
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.csrf = Some(csrf_value);
    let mut resp = render(&tmpl);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    append_code_cookies(&state, &mut resp, &realm, &pending, factor, &nonce, secure);
    resp
}

fn append_code_cookies(
    state: &WebState,
    resp: &mut Response,
    realm: &crate::identity::Realm,
    pending: &super::auth::MfaPending,
    factor: OtpFactor,
    nonce: &str,
    secure: bool,
) {
    let secret = &state.cookie_secret;
    let ttl = super::auth::mfa_pending_ttl_for_code(realm.config().email_code_ttl_secs());
    let now = state.clock.now();
    for cookie in [
        super::auth::issue_mfa_otp_cookie(secret, pending, factor.as_str(), nonce, ttl, secure),
        super::auth::mfa_pending_cookie(secret, pending, ttl, secure, now),
    ] {
        append_cookie(resp, &cookie);
    }
}

fn otp_issue_failure_response(
    state: &WebState,
    factor: OtpFactor,
    csrf_value: String,
    fresh_cookie: Option<String>,
    secure: bool,
    error: &IdentityError,
) -> Response {
    if matches!(error, IdentityError::RateLimited) {
        let mut tmpl = MfaOtpChallengeTemplate::new(
            Some(
                "Too many codes were requested. Wait a few minutes, then ask for a new one."
                    .to_string(),
            ),
            String::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        let mut resp = render_status(&tmpl, StatusCode::TOO_MANY_REQUESTS);
        if let Some(cookie) = fresh_cookie {
            append_cookie(&mut resp, &cookie);
        }
        return resp;
    }
    tracing::warn!(
        error = %crate::protocol::redact::sanitize_log_text(&error.to_string()),
        factor = factor.as_str(),
        "mfa-otp-challenge: issue failed"
    );
    let mut tmpl = MfaOtpChallengeTemplate::new(
        Some("We could not send a code right now. Please try again.".to_string()),
        String::new(),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.csrf = Some(csrf_value);
    let mut resp = render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    append_cookie(&mut resp, &super::auth::clear_mfa_otp_cookie(secure));
    resp
}

#[derive(Debug, Deserialize)]
pub struct MfaOtpChallengeForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn mfa_otp_challenge_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaOtpChallengeForm>,
) -> Response {
    let session_ctx = super::required_action::client_context(&state, &headers, peer_addr);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return mfa_expired_response(&state, &headers).await;
    };
    let Some(pending) = live_pending_sign_in(&state, raw) else {
        return mfa_expired_response(&state, &headers).await;
    };

    let Some(challenge) = cookie_value_from_headers(&headers, super::auth::MFA_OTP_COOKIE)
        .and_then(|raw| super::auth::parse_mfa_otp_cookie(&state.cookie_secret, &pending, raw))
    else {
        return Redirect::to("/ui/mfa-otp-challenge").into_response();
    };
    let Some(factor) = OtpFactor::parse(&challenge.factor) else {
        return Redirect::to("/ui/mfa-otp-challenge").into_response();
    };

    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id).await,
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return mfa_expired_response(&state, &headers).await;
    };
    match owed_step(&state, &realm, &user, &pending).await {
        Ok(Some(SecondFactorStep::Otp(owed))) if owed == factor => {}
        Ok(_) => return Redirect::to("/ui/mfa-otp-challenge").into_response(),
        Err(response) => return response,
    }

    let csrf_ok = match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        return otp_error_page(
            &state,
            &headers,
            "Your session has expired. Please reload the page and try again.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }

    if let Err(response) = verify_otp_attempt(
        &state,
        &headers,
        &pending,
        &user,
        factor,
        &challenge.otp_nonce,
        form.code.trim(),
        session_ctx.limit_address.as_deref(),
    )
    .await
    {
        return response;
    }

    let exp_secs = super::auth::spent_mfa_nonce_until(state.clock.now());
    match state
        .identity
        .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
        .await
    {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            return mfa_expired_response(&state, &headers).await;
        }
    }

    let now_ra = state.clock.now();
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: pending.first_factor.proof_after_email_otp(),
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.access_generation,
        pending.first_factor,
        &headers,
        now_ra,
    )
    .await
    {
        state.set_current_realm(pending.realm_id.clone());
        let mut ra_response = ra_response;
        append_cookie(
            &mut ra_response,
            &super::auth::clear_mfa_otp_cookie(state.is_secure_request(&headers)),
        );
        return ra_response;
    }

    finish_otp_login(&state, &headers, &pending, session_ctx).await
}

fn otp_error_page(
    state: &WebState,
    headers: &HeaderMap,
    message: &str,
    status: StatusCode,
) -> Response {
    let token = super::auth::PageToken::of(state, headers);
    let mut tmpl = MfaOtpChallengeTemplate::new(
        Some(message.to_string()),
        String::new(),
        state.product_name.clone(),
        state.logo_url.clone(),
    );
    tmpl.csrf = Some(token.value.clone());
    token.keep(render_status(&tmpl, status))
}

async fn verify_otp_attempt(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
    user: &crate::identity::User,
    factor: OtpFactor,
    otp_nonce: &str,
    code: &str,
    client_ip: Option<&str>,
) -> Result<(), Response> {
    if state
        .identity
        .claim_second_factor_guess(&pending.realm_id, &pending.user_id)
        .await
        .is_err()
    {
        return Err(otp_error_page(
            state,
            headers,
            "Too many failed attempts. Please wait a few minutes and try again.",
            StatusCode::TOO_MANY_REQUESTS,
        ));
    }

    let now_ts = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    let verified = verify_login_otp(
        state,
        &pending.realm_id,
        user,
        factor,
        otp_nonce,
        code,
        now_ts,
    )
    .await;
    if let Err(e) = verified {
        tracing::debug!(error = %e, "mfa-otp-challenge: verification failed");
        state
            .identity
            .acting_as(signing_in(Actor::User(pending.user_id.clone()), client_ip))
            .record_second_factor_failure(&pending.realm_id, &pending.user_id)
            .await;
        return Err(otp_error_page(
            state,
            headers,
            match e {
                IdentityError::EmailOtpSpent => handlers_common::EMAIL_CODE_SPENT,
                _ => "Invalid code. Please try again.",
            },
            StatusCode::UNAUTHORIZED,
        ));
    }
    state
        .identity
        .clear_second_factor_failures(&pending.realm_id, &pending.user_id)
        .await;
    Ok(())
}

async fn verify_login_otp(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user: &crate::identity::User,
    factor: OtpFactor,
    otp_nonce: &str,
    code: &str,
    now_ts: u64,
) -> Result<(), IdentityError> {
    match factor {
        OtpFactor::Email => {
            state
                .identity
                .verify_email_otp(
                    realm_id,
                    otp_nonce,
                    user.email(),
                    code,
                    &super::required_action::email_otp_hmac_key_bytes(state),
                    now_ts,
                )
                .await
        }
    }
}

async fn finish_otp_login(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    pending: &super::auth::MfaPending,
    session_ctx: SessionContext,
) -> Response {
    let session_ctx = SessionContext {
        mfa_proof: pending.first_factor.proof_after_email_otp(),
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .start_session(
            &pending.realm_id,
            &pending.user_id,
            pending.access_generation,
            &session_ctx,
        )
        .await
    {
        Ok(session) => {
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
            append_cookie(&mut response, &super::auth::clear_mfa_otp_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, &pending.realm_id).await,
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "mfa-otp-challenge: create_session failed");
            session_refused(state, &pending.realm_id, &e).await
        }
    }
}
