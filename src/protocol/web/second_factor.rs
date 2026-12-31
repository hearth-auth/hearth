use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;

use crate::audit::Actor;
use crate::core::{ClientId, RealmId, UserId};
use crate::identity::{
    AuthenticationOptions, CompleteAuthenticationParams, FactorEnrolment, IdentityError, MfaProof,
    Realm, RequiredAction, SecondFactor, SessionContext, SignInMethod, SignInStep, User,
};
use crate::protocol::audit_log::signing_in;
use crate::protocol::client_info::PeerAddr;
use crate::protocol::step_up::needs_mailed_code;

use super::auth::{
    clear_mfa_pending_cookie, cookie_value_from_headers, issue_auth_cookies,
    issue_mfa_pending_cookie_after, live_pending_sign_in, FirstFactor, MfaPending,
    MFA_PENDING_COOKIE,
};
use super::handlers::{append_cookie, OtpFactor, PasskeyLoginCompleteBody};
use super::templates::{render, Flash};
use super::WebState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecondFactorStep {
    Totp,
    WithdrawnTotp,
    Otp(OtpFactor),
    Passkey,
    EnrolTotp,
}

impl SecondFactorStep {
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::Totp | Self::WithdrawnTotp => "/ui/mfa-challenge",
            Self::Otp(_) => "/ui/mfa-otp-challenge",
            Self::Passkey => "/ui/mfa-passkey-challenge",
            Self::EnrolTotp => "/ui/mfa-enroll-required",
        }
    }
}

async fn factor_beside_a_verified_passkey(
    state: &Arc<WebState>,
    realm: &Realm,
    user: &User,
) -> Result<Option<SecondFactorStep>, IdentityError> {
    let factors = state.identity.second_factors(realm.id(), user.id()).await?;
    Ok(if factors.totp() {
        Some(SecondFactorStep::Totp)
    } else {
        factors
            .email_otp()
            .then_some(SecondFactorStep::Otp(OtpFactor::Email))
    })
}

pub(super) async fn sign_in_step(
    state: &Arc<WebState>,
    realm: &Realm,
    user: &User,
    first: FirstFactor,
) -> Result<SignInStep, IdentityError> {
    let mfa_required = state
        .identity
        .effective_mfa_requirement(realm.id(), user.id(), None)
        .await?;
    let factors = state.identity.second_factors(realm.id(), user.id()).await?;
    Ok(factors.next_step(first.sign_in_method(), first.proof(), mfa_required))
}

pub(super) async fn second_factor_step(
    state: &Arc<WebState>,
    realm: &Realm,
    user: &User,
    first: FirstFactor,
) -> Result<Option<SecondFactorStep>, IdentityError> {
    if first == FirstFactor::VerifiedPasskey {
        return factor_beside_a_verified_passkey(state, realm, user).await;
    }
    let holds_email_otp = state
        .identity
        .second_factors(realm.id(), user.id())
        .await?
        .email_otp();
    let address_comes_first = user
        .required_actions()
        .contains(&RequiredAction::VerifyEmail)
        || needs_mailed_code(
            &state.identity,
            state.email.as_ref(),
            realm.id(),
            user.id(),
            first.sign_in_method(),
            first.proof(),
        )
        .await?;
    Ok(match sign_in_step(state, realm, user, first).await? {
        SignInStep::Prove(SecondFactor::Totp) => Some(SecondFactorStep::Totp),
        SignInStep::Prove(SecondFactor::WithdrawnTotp) => Some(SecondFactorStep::WithdrawnTotp),
        SignInStep::Prove(SecondFactor::EmailOtp) => Some(SecondFactorStep::Otp(OtpFactor::Email)),
        SignInStep::Prove(SecondFactor::Passkey) => Some(SecondFactorStep::Passkey),
        SignInStep::Enrol(FactorEnrolment::Totp) if !holds_email_otp && !address_comes_first => {
            Some(SecondFactorStep::EnrolTotp)
        }
        SignInStep::VerifyPasskeyUser if realm.config().webauthn_required.unwrap_or(false) => {
            Some(SecondFactorStep::Passkey)
        }
        SignInStep::Enrol(_)
        | SignInStep::Prove(SecondFactor::WithdrawnPasskey)
        | SignInStep::VerifyPasskeyUser
        | SignInStep::NothingOffered
        | SignInStep::Done => None,
    })
}

pub(super) async fn passkey_instead(
    state: &WebState,
    realm: &RealmId,
    user: &UserId,
    first: FirstFactor,
) -> bool {
    let factors = state.identity.second_factors(realm, user).await;
    factors.is_ok_and(|f| f.passkey_instead_of_code(first.sign_in_method()))
}

pub(super) async fn step_for_app(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id: Option<&ClientId>,
    sign_in: SignInMethod,
    proof: MfaProof,
) -> Result<SignInStep, IdentityError> {
    let at_sign_in = state
        .identity
        .effective_mfa_requirement(realm, user_id, None)
        .await?;
    let for_app = !at_sign_in
        && client_id.is_some()
        && state
            .identity
            .effective_mfa_requirement(realm, user_id, client_id)
            .await?;
    let factors = state.identity.second_factors(realm, user_id).await?;
    if client_id.is_none() && factors.lacks_the_way_in(sign_in) {
        return Ok(factors.next_step(sign_in, proof, at_sign_in));
    }
    Ok(factors.next_step_for_app(sign_in, proof, at_sign_in, for_app))
}

pub(super) async fn must_sign_in_again(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id: &ClientId,
    sign_in: SignInMethod,
    proof: MfaProof,
) -> Result<bool, IdentityError> {
    match step_for_app(state, realm, user_id, Some(client_id), sign_in, proof).await? {
        SignInStep::Prove(SecondFactor::WithdrawnTotp | SecondFactor::WithdrawnPasskey) => {
            Ok(false)
        }
        SignInStep::Prove(_) => Ok(true),
        SignInStep::VerifyPasskeyUser => {
            state.identity.has_password_credential(realm, user_id).await
        }
        SignInStep::Done | SignInStep::Enrol(_) | SignInStep::NothingOffered => Ok(false),
    }
}

pub(super) fn redirect_to_second_factor(
    state: &Arc<WebState>,
    realm_id: &RealmId,
    user_id: &UserId,
    step: SecondFactorStep,
    first: FirstFactor,
    access_generation: uuid::Uuid,
    return_to: Option<&str>,
    secure: bool,
) -> Response {
    let cookie = issue_mfa_pending_cookie_after(
        &state.cookie_secret,
        realm_id,
        user_id,
        return_to,
        first,
        access_generation,
        secure,
        state.clock.now(),
    );
    state.set_current_realm(realm_id.clone());
    tracing::debug!(
        step = step.path(),
        "login: routing to the user's second factor"
    );
    let mut response = Redirect::to(step.path()).into_response();
    append_cookie(&mut response, &cookie);
    response
}

async fn pending_passkey_login(
    state: &Arc<WebState>,
    pending: &MfaPending,
) -> Result<(Realm, User), Response> {
    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id).await,
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "Your sign-in has expired.",
        ));
    };
    let first = pending.first_factor;
    match second_factor_step(state, &realm, &user, first).await {
        Ok(Some(SecondFactorStep::Passkey)) => Ok((realm, user)),
        Ok(Some(SecondFactorStep::Totp))
            if passkey_instead(state, realm.id(), user.id(), first).await =>
        {
            Ok((realm, user))
        }
        Ok(_) => Err(json_error(
            StatusCode::FORBIDDEN,
            "A passkey cannot complete this sign-in.",
        )),
        Err(e) => {
            tracing::warn!(error = %e, "mfa-passkey-challenge: factor lookup failed");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in is unavailable right now.",
            ))
        }
    }
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

fn pending_from_headers(
    state: &Arc<WebState>,
    headers: &HeaderMap,
) -> Result<MfaPending, Response> {
    cookie_value_from_headers(headers, MFA_PENDING_COOKIE)
        .and_then(|raw| live_pending_sign_in(state, raw))
        .ok_or_else(|| json_error(StatusCode::UNAUTHORIZED, "Your sign-in has expired."))
}

fn csrf_ok(state: &Arc<WebState>, headers: &HeaderMap) -> bool {
    let submitted = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    match super::auth::csrf_cookie_value_from_headers(headers) {
        Some(cookie) => super::auth::csrf_token_eq(cookie, submitted),
        None => state.dev_mode,
    }
}

fn rp_id_for(origin: &str) -> String {
    origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string()
}

#[derive(Template)]
#[template(path = "ui/mfa_passkey_challenge.html")]
struct MfaPasskeyChallengeTemplate {
    withdrawn: bool,
    code_instead: bool,
    login_url: String,
    error: Option<String>,
    begin_url: &'static str,
    complete_url: &'static str,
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

fn passkey_challenge(
    state: &WebState,
    begin_url: &'static str,
    complete_url: &'static str,
    csrf: Option<String>,
) -> MfaPasskeyChallengeTemplate {
    MfaPasskeyChallengeTemplate {
        withdrawn: false,
        code_instead: false,
        login_url: "/ui/login".to_string(),
        error: None,
        begin_url,
        complete_url,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        flash: None,
        csrf,
        narrow: true,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    }
}

pub(super) fn old_passkey_page(
    state: &WebState,
    begin_url: &'static str,
    complete_url: &'static str,
    csrf: Option<String>,
) -> Response {
    render(&MfaPasskeyChallengeTemplate {
        withdrawn: true,
        ..passkey_challenge(state, begin_url, complete_url, csrf)
    })
}

pub async fn mfa_passkey_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(pending) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE)
        .and_then(|raw| live_pending_sign_in(&state, raw))
    else {
        return Redirect::to(&super::auth::login_page_from(&state, &headers).await).into_response();
    };
    let first = pending.first_factor;
    let token = super::auth::PageToken::of(&state, &headers);
    let page = render(&MfaPasskeyChallengeTemplate {
        code_instead: passkey_instead(&state, &pending.realm_id, &pending.user_id, first).await,
        login_url: super::auth::login_page_of(&state, &pending.realm_id).await,
        realm_theme_url: state.realm_theme_url_for(&pending.realm_id),
        ..passkey_challenge(
            &state,
            "/ui/mfa-passkey-challenge/begin",
            "/ui/mfa-passkey-challenge/complete",
            Some(token.value.clone()),
        )
    });
    token.keep(page)
}

pub async fn mfa_passkey_challenge_begin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let pending = match pending_from_headers(&state, &headers) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if !csrf_ok(&state, &headers) {
        return json_error(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let (realm, user) = match pending_passkey_login(&state, &pending).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    passkey_request_options(&state, &headers, &realm, user.id()).await
}

pub(super) async fn passkey_request_options(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    realm: &Realm,
    user_id: &UserId,
) -> Response {
    use base64::Engine as _;

    let rp_id = rp_id_for(&state.public_origin_str(headers));
    let challenge = match state
        .identity
        .start_webauthn_authentication(
            realm.id(),
            Some(user_id),
            &AuthenticationOptions {
                rp_id: rp_id.clone(),
            },
        )
        .await
    {
        Ok(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c),
        Err(e) => {
            tracing::warn!(error = %e, "mfa-passkey-challenge: begin failed");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not start the passkey check.",
            );
        }
    };
    let allow_credentials: Vec<serde_json::Value> = match state
        .identity
        .list_webauthn_credentials(realm.id(), user_id)
        .await
    {
        Ok(creds) => creds
            .iter()
            .map(|c| serde_json::json!({ "type": "public-key", "id": c.credential_id_b64url() }))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "mfa-passkey-challenge: credential listing failed");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not start the passkey check.",
            );
        }
    };
    let user_verification = if realm.config().webauthn_required.unwrap_or(false) {
        "required".to_string()
    } else {
        realm
            .config()
            .webauthn_user_verification
            .clone()
            .unwrap_or_else(|| "preferred".to_string())
    };
    Json(serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "allowCredentials": allow_credentials,
        "userVerification": user_verification,
        "timeout": 300_000,
    }))
    .into_response()
}

pub(super) fn redirect_as_json(redirect: &Response) -> Response {
    let location = redirect
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/ui/login")
        .to_string();
    let mut response = Json(serde_json::json!({ "redirect": location })).into_response();
    for cookie in redirect
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        append_cookie(&mut response, cookie);
    }
    response
}

fn sets_cookie(response: &Response, name: &str) -> bool {
    response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|line| {
            line.split_once('=')
                .is_some_and(|(cookie_name, _)| cookie_name.trim() == name)
        })
}

pub async fn mfa_passkey_challenge_complete(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<PasskeyLoginCompleteBody>,
) -> Response {
    let pending = match pending_from_headers(&state, &headers) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if !csrf_ok(&state, &headers) {
        return json_error(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let (realm, user) = match pending_passkey_login(&state, &pending).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let client = super::required_action::client_context(&state, &headers, peer_addr);
    let ip = client.limit_address.as_deref();
    let result =
        match verify_passkey_assertion(&state, &headers, ip, realm.id(), user.id(), &body).await {
            Ok(r) => r,
            Err(resp) => return resp,
        };
    if pending.first_factor == FirstFactor::Passkey && !result.user_verified() {
        return json_error(
            StatusCode::FORBIDDEN,
            "This sign-in needs your passkey to verify you with a PIN or biometric.",
        );
    }

    let exp_secs = super::auth::spent_mfa_nonce_until(state.clock.now());
    match state
        .identity
        .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
        .await
    {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            return json_error(StatusCode::UNAUTHORIZED, "Your sign-in has expired.");
        }
    }

    let secure = state.is_secure_request(&headers);
    let now = state.clock.now();
    let session_ctx = SessionContext {
        mfa_proof: if result.user_verified() {
            MfaProof::ProvedWebAuthn
        } else {
            MfaProof::Proved
        },
        sign_in: pending.first_factor.sign_in_method(),
        ..client
    };
    if let Some(ra) = super::required_action::required_action_check_browser(
        &state,
        realm.id(),
        user.id(),
        pending.return_to.as_deref(),
        &session_ctx,
        pending.access_generation,
        pending.first_factor,
        &headers,
        now,
    )
    .await
    {
        state.set_current_realm(realm.id().clone());
        let mut response = redirect_as_json(&ra);
        if !sets_cookie(&ra, MFA_PENDING_COOKIE) {
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
        }
        return response;
    }

    start_passkey_mfa_session(&state, &realm, &user, &pending, &session_ctx, secure).await
}

pub(super) async fn verify_passkey_assertion(
    state: &WebState,
    headers: &HeaderMap,
    client_ip: Option<&str>,
    realm_id: &RealmId,
    user_id: &UserId,
    body: &PasskeyLoginCompleteBody,
) -> Result<crate::identity::WebAuthnAuthResult, Response> {
    use base64::Engine as _;

    let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (Ok(credential_id), Ok(client_data_json), Ok(authenticator_data), Ok(signature)) = (
        b64.decode(&body.credential_id),
        b64.decode(&body.client_data_json),
        b64.decode(&body.authenticator_data),
        b64.decode(&body.signature),
    ) else {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "Malformed passkey response.",
        ));
    };
    let user_handle = body.user_handle.as_deref().and_then(|h| b64.decode(h).ok());
    let origin = state.public_origin_str(headers);
    let params = CompleteAuthenticationParams {
        credential_id: &credential_id,
        client_data_json: &client_data_json,
        authenticator_data: &authenticator_data,
        signature: &signature,
        user_handle: user_handle.as_deref(),
        origin: &origin,
    };
    state
        .identity
        .acting_as(signing_in(Actor::User(user_id.clone()), client_ip))
        .complete_webauthn_second_factor(realm_id, user_id, params)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "mfa-passkey-challenge: assertion rejected");
            json_error(StatusCode::UNAUTHORIZED, "Passkey check failed.")
        })
}

async fn start_passkey_mfa_session(
    state: &WebState,
    realm: &Realm,
    user: &User,
    pending: &MfaPending,
    session_ctx: &SessionContext,
    secure: bool,
) -> Response {
    match state
        .identity
        .start_session(
            realm.id(),
            user.id(),
            pending.access_generation,
            session_ctx,
        )
        .await
    {
        Ok(session) => {
            let cookies =
                issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);
            state.set_current_realm(realm.id().clone());
            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Json(serde_json::json!({ "redirect": location })).into_response();
            cookies.append_to(&mut response, secure);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, realm.id()).await,
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::warn!(error = %e, "mfa-passkey-challenge: create_session failed");
            match super::handlers_common::limit_reached(&e) {
                Some(message) => json_error(StatusCode::TOO_MANY_REQUESTS, message),
                None => json_error(StatusCode::UNAUTHORIZED, "Sign-in failed."),
            }
        }
    }
}
