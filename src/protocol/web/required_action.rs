mod complete_profile;
mod email_otp;
mod enroll_email_otp;
mod enroll_mfa;
mod fresh_sign_in;
mod mailed_code;
mod old_factor;
mod passkey;
mod update_password;
mod verify_email;

pub use complete_profile::{complete_profile_page, complete_profile_submit};
pub use mailed_code::{mailed_code_page, mailed_code_send, mailed_code_verify};
pub use old_factor::{
    old_code_form, old_code_submit, old_passkey_begin, old_passkey_complete, old_passkey_form,
    old_recovery_code_form, OldCodeForm,
};
pub use passkey::{passkey_begin, passkey_complete, PasskeyRegistrationBody};

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{ClientId, FormSecret, RealmId, SessionId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token::{self, OidcParams};
use crate::identity::{
    MfaProof, SessionContext, SignInMethod, SignInStep, SignedIn, UpdateUserRequest, User,
};
use crate::identity::{RequiredAction, SecondFactor};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::web::auth::{issue_auth_cookies, FirstFactor};

use super::authorize_gate::{
    mfa_use_gate, refuse_if_silent, run_authorize_gates, AuthorizeParams, Gate,
};
use super::handlers::append_cookie;
use super::handlers_common;
use super::templates::render;
use super::WebState;

use super::{account, templates};
pub use enroll_email_otp::{
    enroll_email_otp_page, enroll_email_otp_send, enroll_email_otp_verify_submit,
};
pub use enroll_mfa::{enroll_mfa_page, enroll_mfa_submit, EnrollMfaForm};
use enroll_mfa::{enroll_mfa_status, EnrollMfaStatus};
use verify_email::LinkRealm;

#[derive(Template)]
#[template(path = "ui/required_action/update_password.html")]
struct UpdatePasswordPageTemplate {
    error: Option<String>,
    has_password: bool,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePasswordForm {
    #[serde(default)]
    pub current_password: FormSecret,
    #[serde(default)]
    pub new_password: FormSecret,
    #[serde(default)]
    pub confirm_password: FormSecret,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub(super) async fn required_action_intercept(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    secure: bool,
    now: Timestamp,
) -> Option<Response> {
    let pending = pending_required_actions(
        state,
        realm,
        user_id,
        &ActionScope {
            client_id: Some(&params.client_id),
            ..ActionScope::default()
        },
        params.sign_in,
        params.mfa_proof,
    )
    .await;
    let mut actions = match pending {
        Ok(Some(actions)) => actions,
        Ok(None) => return None,
        Err(resp) => return Some(resp),
    };
    if actions.is_empty() {
        return None;
    }
    if let Some(refusal) = refuse_if_silent(
        state,
        realm,
        user_id,
        params,
        "interaction_required",
        "user interaction required",
    )
    .await
    {
        return Some(refusal);
    }
    if let Some(sign_in) =
        fresh_sign_in::before_app(state, realm, user_id, params, &actions, now).await
    {
        return Some(sign_in);
    }

    actions.sort_by_key(|a| a.priority());
    let first = actions[0];

    let access_generation =
        match generation_of_open_session(state, realm, user_id, params.session_id.as_ref()).await {
            Ok(generation) => generation,
            Err(resp) => return Some(resp),
        };
    let token = match state
        .identity
        .generate_ra_token(
            realm,
            user_id,
            actions,
            params.to_oidc_params(),
            access_generation,
            None,
            now,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "required_action_intercept: generate_ra_token failed");
            return Some(handlers_common::server_error());
        }
    };

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", first.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    Some(response)
}

pub async fn generation_of_open_session(
    state: &WebState,
    realm: &RealmId,
    user_id: &UserId,
    session_id: Option<&SessionId>,
) -> Result<uuid::Uuid, Response> {
    let generation = state.identity.access_generation(realm, user_id);
    let open = session_id.map_or(Ok(true), |id| {
        let session = state.identity.get_session(realm, id)?;
        Ok(session.is_some_and(|s| s.user_id() == user_id))
    });
    match (generation, open) {
        (Ok(generation), Ok(true)) => Ok(generation),
        (Ok(_), Ok(false)) => {
            Err(Redirect::to(&super::auth::login_page_of(state, realm).await).into_response())
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!(error = %e, "required actions: session lookup failed; refusing");
            Err(handlers_common::server_error())
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct ActionScope<'a> {
    pub client_id: Option<&'a ClientId>,
    pub set_up: Option<RequiredAction>,
    pub open_session: Option<(SignedIn, &'a str)>,
}

async fn pending_required_actions(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    scope: &ActionScope<'_>,
    sign_in: SignInMethod,
    proof: MfaProof,
) -> Result<Option<Vec<RequiredAction>>, Response> {
    let user = match state.identity.get_user(realm, user_id) {
        Ok(Some(u)) if u.status() == crate::identity::UserStatus::Active => u,
        Ok(_) => return Ok(None),
        Err(e) => {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "required actions: user lookup failed; refusing"
            );
            return Err(handlers_common::server_error());
        }
    };
    let realm_config = match state.identity.get_realm(realm).await {
        Ok(r) => r.map(|r| r.config().clone()),
        Err(e) => {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "required actions: realm lookup failed; refusing"
            );
            return Err(handlers_common::server_error());
        }
    };

    let mut actions: Vec<RequiredAction> = user.required_actions().to_vec();
    if sign_in == SignInMethod::Password && !actions.contains(&RequiredAction::UpdatePassword) {
        match state.identity.password_has_expired(realm, user_id).await {
            Ok(true) => actions.push(RequiredAction::UpdatePassword),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "required actions: password age unknown; refusing");
                return Err(handlers_common::server_error());
            }
        }
    }
    if let Some(action) = scope.set_up {
        if !actions.contains(&action) {
            actions.push(action);
        }
    }
    if sign_in != SignInMethod::Inbox {
        inject_enroll_email_otp_if_needed(
            state,
            realm,
            user_id,
            &user,
            realm_config.as_ref(),
            &mut actions,
        )
        .await;
    }
    inject_enroll_mfa_if_needed(
        state,
        realm,
        user_id,
        scope.client_id,
        sign_in,
        proof,
        &mut actions,
    )
    .await
    .map_err(|()| handlers_common::server_error())?;
    if let Some(open_session) = scope.open_session {
        fresh_sign_in::before_page(state, realm, user_id, &actions, open_session).await?;
    }
    Ok(Some(actions))
}

pub async fn required_action_check_browser(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    ctx: &SessionContext,
    access_generation: uuid::Uuid,
    first_factor: FirstFactor,
    headers: &HeaderMap,
    now: Timestamp,
) -> Option<Response> {
    start_browser_actions(
        state,
        realm,
        user_id,
        return_to,
        ctx,
        access_generation,
        first_factor,
        headers,
        now,
        &ActionScope::default(),
    )
    .await
}

pub(super) async fn start_browser_actions(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    ctx: &SessionContext,
    access_generation: uuid::Uuid,
    first_factor: FirstFactor,
    headers: &HeaderMap,
    now: Timestamp,
    scope: &ActionScope<'_>,
) -> Option<Response> {
    let inbox_first_factor = !first_factor.allows_email_otp();
    let sign_in = first_factor.sign_in_method();
    let pending =
        pending_required_actions(state, realm, user_id, scope, sign_in, ctx.mfa_proof).await;
    let mut actions = match pending {
        Ok(Some(actions)) => actions,
        Ok(None) => return None,
        Err(resp) => return Some(resp),
    };

    if actions.is_empty() {
        return None;
    }

    let secure = state.is_secure_request(headers);
    let mfa_proof = ctx.mfa_proof;
    let realm_config = match state.identity.get_realm(realm).await {
        Ok(r) => r.map(|r| r.config().clone()),
        Err(e) => {
            tracing::warn!(error = %e, "required_action_check_browser: realm lookup failed");
            return Some(handlers_common::server_error());
        }
    };
    if let Some(config) = realm_config.as_ref() {
        let reachable = best_reachable_proof(mfa_proof, &actions, config);
        let Ok(mfa_required) = mfa_requirement_for(state, realm, user_id, None).await else {
            return Some(handlers_common::server_error());
        };
        if !realm_policy_admits(config, mfa_required, reachable) {
            tracing::info!(
                realm_id = %realm.as_uuid(),
                "required actions: this login cannot meet the realm's second-factor policy; \
                 not starting the flow"
            );
            return Some(
                owed_factor_or_refusal(state, realm, user_id, first_factor, return_to, secure)
                    .await,
            );
        }
    }

    actions.sort_by_key(|a| a.priority());
    let first = actions[0];

    let token = match state
        .identity
        .generate_browser_ra_token(
            realm,
            user_id,
            actions,
            return_to.map(str::to_string),
            mfa_proof,
            inbox_first_factor,
            ctx.sign_in,
            access_generation,
            scope.set_up.is_some(),
            ctx.replaces.clone(),
            None,
            now,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "required_action_check_browser: generate_browser_ra_token failed");
            return Some(handlers_common::server_error());
        }
    };

    if !matches!(state.identity.access_generation(realm, user_id), Ok(now) if now == access_generation)
    {
        return Some(Redirect::to(&super::auth::login_page_of(state, realm).await).into_response());
    }

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", first.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    Some(response)
}

fn best_reachable_proof(
    proof: MfaProof,
    actions: &[RequiredAction],
    config: &crate::identity::RealmConfig,
) -> MfaProof {
    let offers_passkeys = config
        .mfa_methods
        .as_ref()
        .is_none_or(|m| m.iter().any(|x| x == "webauthn"));
    if offers_passkeys && actions.contains(&RequiredAction::EnrollMfa) {
        return MfaProof::ProvedWebAuthn;
    }
    if actions.contains(&RequiredAction::EnrollMfa) {
        return proof.with_proved_second_factor();
    }
    if actions.contains(&RequiredAction::EnrollEmailOtp) && proof == MfaProof::None {
        return MfaProof::EmailOtp;
    }
    proof
}

fn realm_policy_admits(
    config: &crate::identity::RealmConfig,
    mfa_required: bool,
    proof: MfaProof,
) -> bool {
    let mfa_ok = !mfa_required || proof.satisfies_mfa_required();
    let webauthn_ok =
        !config.webauthn_required.unwrap_or(false) || proof.satisfies_webauthn_required();
    mfa_ok && webauthn_ok
}

async fn owed_factor_or_refusal(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    first: FirstFactor,
    return_to: Option<&str>,
    secure: bool,
) -> Response {
    let (Ok(Some(realm_record)), Ok(Some(user))) = (
        state.identity.get_realm(realm).await,
        state.identity.get_user(realm, user_id),
    ) else {
        return handlers_common::server_error();
    };
    let Ok(access_generation) = state.identity.access_generation(realm, user_id) else {
        return handlers_common::server_error();
    };
    match super::second_factor::second_factor_step(state, &realm_record, &user, first).await {
        Ok(Some(step @ super::second_factor::SecondFactorStep::Passkey)) => {
            super::second_factor::redirect_to_second_factor(
                state,
                realm,
                user_id,
                step,
                first,
                access_generation,
                return_to,
                secure,
            )
        }
        Ok(_) => forbidden_page(),
        Err(e) => {
            tracing::warn!(error = %e, "required actions: second-factor lookup failed");
            handlers_common::server_error()
        }
    }
}

pub(super) fn client_context(
    state: &WebState,
    headers: &HeaderMap,
    peer_addr: std::net::SocketAddr,
) -> SessionContext {
    SessionContext {
        replaces: super::auth::session_in_cookie(headers, &state.cookie_secret),
        ..crate::protocol::client_info::build_session_context(
            headers,
            peer_addr,
            &state.trusted_proxies,
        )
    }
}

pub(super) fn forbidden_page() -> Response {
    let mut page = handlers_common::ForbiddenTemplate::new(None);
    page.chrome = false;
    super::templates::render_status(&page, StatusCode::FORBIDDEN)
}

async fn sign_in_again(state: &WebState, realm: &RealmId, clear_cookie: &str) -> Response {
    let mut response =
        Redirect::to(&super::auth::login_page_of(state, realm).await).into_response();
    append_cookie(&mut response, clear_cookie);
    response
}

pub async fn resume_browser_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_sub: &str,
    return_to: Option<String>,
    mfa_proof: MfaProof,
    sign_in: SignInMethod,
    access_generation: uuid::Uuid,
    client: &SessionContext,
    secure: bool,
) -> Response {
    let clear_cookie = ra_token::clear_ra_session_cookie(secure);

    let Ok(user_uuid) = uuid::Uuid::parse_str(user_sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let ctx = SessionContext {
        mfa_proof,
        sign_in,
        ..client.clone()
    };
    let session = match state
        .identity
        .start_session(realm, &user_id, access_generation, &ctx)
        .await
    {
        Ok(s) => s,
        Err(IdentityError::Unauthorized) => {
            return sign_in_again(state, realm, &clear_cookie).await
        }
        Err(IdentityError::MfaRequired) => {
            let mut response = owed_factor_or_refusal(
                state,
                realm,
                &user_id,
                FirstFactor::of_sign_in(sign_in),
                return_to.as_deref(),
                secure,
            )
            .await;
            append_cookie(&mut response, &clear_cookie);
            return response;
        }
        Err(e) => {
            tracing::warn!(error = %e, "resume_browser_flow: create_session failed");
            return handlers_common::limit_page(state, realm, &e)
                .await
                .unwrap_or_else(handlers_common::server_error);
        }
    };

    let cookies = issue_auth_cookies(state, realm, &session, secure);

    let last_realm_cookie = super::auth::last_realm_cookie(
        &super::auth::last_realm_value(&state.identity, realm).await,
        secure,
    );

    let location = return_to
        .as_deref()
        .and_then(super::auth::sanitize_return_to)
        .unwrap_or_else(|| "/ui".to_string());

    let mut response = Redirect::to(&location).into_response();
    append_cookie(&mut response, &clear_cookie);
    cookies.append_to(&mut response, secure);
    append_cookie(&mut response, &last_realm_cookie);
    response
}

pub async fn resume_oidc_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_sub: &str,
    oidc_params: OidcParams,
    access_generation: uuid::Uuid,
    client: &SessionContext,
    secure: bool,
) -> Response {
    let clear_cookie = ra_token::clear_ra_session_cookie(secure);

    let Ok(user_uuid) = uuid::Uuid::parse_str(user_sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let Some(mut params) = AuthorizeParams::from_oidc_params(&oidc_params) else {
        tracing::warn!("resume_oidc_flow: RA session carries unparseable OIDC params");
        return handlers_common::server_error();
    };

    params.browser_address.clone_from(&client.ip_address);

    if let Some(mut refusal) = mfa_use_gate(state, realm, &user_id, &params).await {
        append_cookie(&mut refusal, &clear_cookie);
        return refusal;
    }

    let new_session_cookies = if oidc_params.browser_session_revoked || oidc_params.proof_added {
        let ctx = SessionContext {
            mfa_proof: oidc_params.mfa_proof,
            sign_in: oidc_params.sign_in,
            replaces: params.session_id.clone().map(|old| (old, realm.clone())),
            ..client.clone()
        };
        match state
            .identity
            .start_session(realm, &user_id, access_generation, &ctx)
            .await
        {
            Ok(session) => {
                params.session_id = Some(session.id().clone());
                Some(issue_auth_cookies(state, realm, &session, secure))
            }
            Err(IdentityError::Unauthorized) => {
                return sign_in_again(state, realm, &clear_cookie).await
            }
            Err(e) => {
                tracing::warn!(error = %e, "resume_oidc_flow: create_session failed");
                let mut response = handlers_common::server_error();
                append_cookie(&mut response, &clear_cookie);
                return response;
            }
        }
    } else {
        None
    };

    let mut response = run_authorize_gates(
        state,
        realm,
        &user_id,
        &params,
        Gate::Consent,
        params.amr_values(),
        secure,
        state.clock.now(),
    )
    .await;
    append_cookie(&mut response, &clear_cookie);
    if let Some(cookies) = new_session_cookies {
        cookies.append_to(&mut response, secure);
    }
    response
}

async fn next_required_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    mut claims: ra_token::RaClaims,
    secure: bool,
    now: Timestamp,
) -> Response {
    claims.pending_actions.sort_by_key(|a| a.priority());
    let next = claims.pending_actions[0];

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let token = if let Some(oidc) = claims.oidc_params {
        match state
            .identity
            .generate_ra_token(
                realm,
                &user_id,
                claims.pending_actions,
                oidc,
                claims.access_generation,
                Some(&claims.flow),
                now,
            )
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "next_required_action: generate_ra_token failed");
                return handlers_common::server_error();
            }
        }
    } else {
        match state
            .identity
            .generate_browser_ra_token(
                realm,
                &user_id,
                claims.pending_actions,
                claims.browser_return_to,
                claims.mfa_proof,
                claims.inbox_first_factor,
                claims.sign_in,
                claims.access_generation,
                claims.old_factor_proved,
                claims.replaces,
                Some(&claims.flow),
                now,
            )
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "next_required_action: generate_browser_ra_token failed");
                return handlers_common::server_error();
            }
        }
    };

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", next.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    response
}

async fn inject_enroll_email_otp_if_needed(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    user: &crate::identity::User,
    realm_config: Option<&crate::identity::RealmConfig>,
    actions: &mut Vec<RequiredAction>,
) {
    if user.email_otp_enabled() {
        return;
    }
    if actions.contains(&RequiredAction::EnrollEmailOtp) {
        return;
    }
    let email_otp_required = realm_config
        .and_then(|c| c.mfa_methods.as_ref())
        .is_some_and(|methods| methods.iter().any(|m| m == "email_otp"));

    if !email_otp_required {
        return;
    }

    actions.push(RequiredAction::EnrollEmailOtp);

    if !user
        .required_actions()
        .contains(&RequiredAction::EnrollEmailOtp)
    {
        if let Err(e) = state
            .identity
            .update_user(
                realm,
                user_id,
                &UpdateUserRequest {
                    add_required_actions: vec![RequiredAction::EnrollEmailOtp],
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "inject_enroll_email_otp_if_needed: failed to persist ENROLL_EMAIL_OTP"
            );
        }
    }
}

async fn inject_enroll_mfa_if_needed(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id: Option<&ClientId>,
    sign_in: SignInMethod,
    proof: MfaProof,
    actions: &mut Vec<RequiredAction>,
) -> Result<(), ()> {
    if actions.contains(&RequiredAction::EnrollMfa) {
        return Ok(());
    }
    let step = super::second_factor::step_for_app(state, realm, user_id, client_id, sign_in, proof)
        .await
        .map_err(|e| {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "required actions: second-factor lookup failed; refusing"
            );
        })?;
    let set_up = match step {
        SignInStep::Enrol(_)
        | SignInStep::NothingOffered
        | SignInStep::Prove(SecondFactor::WithdrawnTotp | SecondFactor::WithdrawnPasskey) => true,
        SignInStep::VerifyPasskeyUser => client_id.is_some(),
        SignInStep::Done | SignInStep::Prove(_) => false,
    };
    if set_up {
        actions.push(RequiredAction::EnrollMfa);
    }
    Ok(())
}

pub(super) async fn mfa_requirement_for(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id_str: Option<&str>,
) -> Result<bool, ()> {
    let client_id = client_id_str
        .and_then(|cid| uuid::Uuid::parse_str(cid).ok())
        .map(ClientId::new);
    state
        .identity
        .effective_mfa_requirement(realm, user_id, client_id.as_ref())
        .await
        .map_err(|e| {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "MFA-requirement lookup failed; refusing"
            );
        })
}

#[derive(Template)]
#[template(path = "ui/required_action/verify_email_expired.html")]
struct VerifyEmailExpiredTemplate {
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub async fn verify_email_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let now = state.clock.now();
    let (realm, claims, _) = match validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::VerifyEmail) {
        return next;
    }
    let secure = state.is_secure_request(&headers);

    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };

    if user.email_verified() {
        verify_email::auto_clear_verified_email(&state, &realm, &user_id).await;
        return advance_flow(
            &state,
            &realm,
            claims,
            RequiredAction::VerifyEmail,
            &client_context(&state, &headers, peer_addr),
            secure,
            now,
        )
        .await;
    }

    if let Err(e) = verify_email::send_verification_link(&state, &realm, &user, false).await {
        tracing::warn!(error = %e, "verify_email_page: no mail sent");
    }
    verify_email::render_verify_email_page(&state, &headers, &user, None)
}

pub async fn verify_email_send_again(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RaFormToken>,
) -> Response {
    let (realm, claims, _) =
        match validated_ra_session_at(&state, &headers, state.clock.now()).await {
            Ok(session) => session,
            Err(response) => return response,
        };
    if !ra_form_ok(&state, &headers, &form.csrf) {
        return forbidden_page();
    }
    if let Some(next) = unless_pending(&claims, RequiredAction::VerifyEmail) {
        return next;
    }
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };
    if user.email_verified() {
        return Redirect::to("/required-action/VERIFY_EMAIL").into_response();
    }
    let notice = match verify_email::send_verification_link(&state, &realm, &user, true).await {
        Ok(()) => "We sent a new link. The earlier ones still work.",
        Err(IdentityError::RateLimited) => {
            "You asked for several mails in a short time. Use the latest one, or try again in an hour."
        }
        Err(e) => {
            tracing::warn!(error = %e, "verify_email_send_again: no mail sent");
            return handlers_common::server_error();
        }
    };
    verify_email::render_verify_email_page(&state, &headers, &user, Some(notice))
}

pub async fn verify_email_confirm(
    State(state): State<Arc<WebState>>,
    Query(link): Query<LinkRealm>,
    headers: HeaderMap,
) -> Response {
    let session = validated_ra_session_at(&state, &headers, state.clock.now()).await;
    let Some(token) = super::link_token::read(&headers) else {
        return match session {
            Ok((_, claims, _)) => unless_pending(&claims, RequiredAction::VerifyEmail),
            Err(_) => None,
        }
        .unwrap_or_else(|| render_verify_email_expired(&state));
    };
    match session {
        Ok((_, claims, _)) => {
            if let Some(next) = unless_pending(&claims, RequiredAction::VerifyEmail) {
                return next;
            }
        }
        Err(refused) => {
            return verify_email::page_for_any_browser(&state, &headers, &link)
                .await
                .unwrap_or(refused);
        }
    }
    super::handlers::render_link_confirm(
        &state,
        &headers,
        &token,
        super::handlers::LinkConfirmCopy {
            heading: "Confirm your email address",
            message: "Confirm that this address is yours to continue signing in.",
            button_label: "Verify email",
        },
        "/required-action/VERIFY_EMAIL/confirm".to_string(),
        state.realm_theme_url(),
        false,
    )
}

pub async fn verify_email_confirm_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<super::handlers::LinkConfirmForm>,
) -> Response {
    let now = state.clock.now();
    let (realm, claims, _) = match validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::VerifyEmail) {
        return next;
    }
    let secure = state.is_secure_request(&headers);

    let Some(verify_token) =
        super::link_token::confirmed_token(&state, &headers, &form.link_binding, "", false)
    else {
        return render_verify_email_expired(&state);
    };

    super::link_token::mark_spent(
        match state
            .identity
            .verify_email_token(&realm, &verify_token)
            .await
        {
            Ok(verified_user_id) => {
                if verified_user_id != user_id {
                    return handlers_common::bad_request(
                        "Verification token does not match session",
                    );
                }
                verify_email::record_email_verified(&state, &realm, &user_id).await;
                let mut claims = claims;
                let for_account_page =
                    claims.oidc_params.is_none() && claims.sign_in == SignInMethod::Password;
                if for_account_page || claims.pending_actions.contains(&RequiredAction::EnrollMfa) {
                    claims.record_enrolled_email_otp();
                }
                advance_flow(
                    &state,
                    &realm,
                    claims,
                    RequiredAction::VerifyEmail,
                    &client_context(&state, &headers, peer_addr),
                    secure,
                    now,
                )
                .await
            }
            Err(IdentityError::VerificationTokenInvalid) => render_verify_email_expired(&state),
            Err(e) => {
                tracing::warn!(error = %e, "verify_email_confirm: unexpected error");
                handlers_common::server_error()
            }
        },
    )
}

async fn advance_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    mut claims: ra_token::RaClaims,
    done: RequiredAction,
    client: &SessionContext,
    secure: bool,
    now: Timestamp,
) -> Response {
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(answer) => return answer,
    };
    match state.identity.get_user(realm, &user_id) {
        Ok(user) => {
            let asked = user.iter().flat_map(User::required_actions);
            claims.pending_actions.extend(asked);
        }
        Err(e) => {
            tracing::warn!(error = %e, "required actions: user lookup failed; refusing");
            return handlers_common::server_error();
        }
    }
    claims.pending_actions.retain(|a| *a != done);
    claims.pending_actions.sort_by_key(|a| a.priority());
    claims.pending_actions.dedup();
    if !claims.pending_actions.is_empty() {
        return next_required_action(state, realm, claims, secure, now).await;
    }
    if let Err(e) = state
        .identity
        .consume_required_action_flow(realm, &claims)
        .await
    {
        tracing::info!(error = %e, "required actions: this flow has already ended");
        return sign_in_again(state, realm, &ra_token::clear_ra_session_cookie(secure)).await;
    }
    let client = &SessionContext {
        replaces: claims.replaces,
        ..client.clone()
    };
    if claims.browser_return_to.is_some() {
        resume_browser_flow(
            state,
            realm,
            &claims.sub,
            claims.browser_return_to,
            claims.mfa_proof,
            claims.sign_in,
            claims.access_generation,
            client,
            secure,
        )
        .await
    } else if let Some(oidc_params) = claims.oidc_params {
        resume_oidc_flow(
            state,
            realm,
            &claims.sub,
            oidc_params,
            claims.access_generation,
            client,
            secure,
        )
        .await
    } else {
        resume_browser_flow(
            state,
            realm,
            &claims.sub,
            None,
            claims.mfa_proof,
            claims.sign_in,
            claims.access_generation,
            client,
            secure,
        )
        .await
    }
}

async fn clear_persisted_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    action: RequiredAction,
) -> bool {
    let Ok(Some(user)) = state.identity.get_user(realm, user_id) else {
        tracing::warn!("clear_persisted_action: user lookup failed");
        return false;
    };
    if !user.required_actions().contains(&action) {
        return true;
    }
    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                remove_required_actions: vec![action],
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(error = %e, "clear_persisted_action: update_user failed");
        return false;
    }
    true
}

async fn skip_satisfied_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: ra_token::RaClaims,
    action: RequiredAction,
    reason: &'static str,
    client: &SessionContext,
    secure: bool,
    now: Timestamp,
) -> Response {
    if clear_persisted_action(state, realm, user_id, action).await {
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm.clone(),
                actor: user_id.as_uuid().to_string(),
                action: AuditAction::RequiredActionAutoCleared,
                resource_type: "user".to_string(),
                resource_id: user_id.as_uuid().to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                    "action_type": crate::protocol::convert::identity::required_action_to_wire(action),
                    "reason": reason,
                }))),
            },
        );
    }
    advance_flow(state, realm, claims, action, client, secure, now).await
}

fn render_verify_email_expired(state: &Arc<WebState>) -> Response {
    let tmpl = VerifyEmailExpiredTemplate {
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: None,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

pub async fn update_password_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let claims = match validated_ra_session(&state, &headers).await {
        Ok((_, claims)) => claims,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::UpdatePassword) {
        return next;
    }
    let has_password = update_password::asks_for_the_current_password(&state, &headers).await;
    render_update_password_form(&state, None, has_password, ra_form_token(&state, &headers))
}

pub async fn update_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<UpdatePasswordForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return update_password_csrf_failure(&state, &headers).await;
    }
    let secure = state.is_secure_request(&headers);

    let now = state.clock.now();
    let (realm, claims, token) = match validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::UpdatePassword) {
        return next;
    }
    let csrf_echo = ra_form_token(&state, &headers);
    let has_password = update_password::asks_for_the_current_password(&state, &headers).await;

    if *form.new_password != *form.confirm_password {
        return render_update_password_form(
            &state,
            Some("New password and confirmation do not match."),
            has_password,
            csrf_echo,
        );
    }

    let access_generation = match update_password::change_required_password(
        &state,
        &realm,
        &user_id,
        &token,
        &claims,
        &form,
        has_password,
        csrf_echo,
    )
    .await
    {
        Ok(generation) => generation,
        Err(response) => return response,
    };

    update_password::record_password_updated(&state, &realm, &user_id).await;

    let mut claims = claims;
    claims.access_generation = access_generation;
    if let Some(oidc) = claims.oidc_params.as_mut() {
        oidc.browser_session_revoked = true;
    }

    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::UpdatePassword,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await
}

fn update_password_template(
    state: &Arc<WebState>,
    error: Option<&str>,
    has_password: bool,
    csrf: Option<String>,
) -> UpdatePasswordPageTemplate {
    UpdatePasswordPageTemplate {
        error: error.map(str::to_string),
        has_password,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    }
}

fn render_update_password_form(
    state: &Arc<WebState>,
    error: Option<&str>,
    has_password: bool,
    csrf: Option<String>,
) -> Response {
    render(&update_password_template(state, error, has_password, csrf))
}

async fn update_password_csrf_failure(state: &Arc<WebState>, headers: &HeaderMap) -> Response {
    let tmpl = update_password_template(
        state,
        Some("Your session expired. Please try again."),
        update_password::asks_for_the_current_password(state, headers).await,
        ra_form_token(state, headers),
    );
    super::templates::render_status(&tmpl, StatusCode::FORBIDDEN)
}

async fn validated_ra_session(
    state: &Arc<WebState>,
    headers: &HeaderMap,
) -> Result<(RealmId, ra_token::RaClaims), Response> {
    let now = state.clock.now();
    let (realm, claims, _) = validated_ra_session_at(state, headers, now).await?;
    Ok((realm, claims))
}

async fn validated_ra_session_at(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    now: Timestamp,
) -> Result<(RealmId, ra_token::RaClaims, String), Response> {
    let Some(token) = read_ra_cookie(headers) else {
        return Err(no_open_sign_in());
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return Err(handlers_common::bad_request("Malformed RA session token"));
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return Err(handlers_common::bad_request(
            "Malformed realm in RA session token",
        ));
    };
    let realm = RealmId::new(realm_uuid);
    match state.identity.validate_ra_token(&realm, &token, now).await {
        Ok(claims) => {
            state.set_current_realm(realm.clone());
            Ok((realm, claims, token))
        }
        Err(ra_token::RaTokenError::Expired | ra_token::RaTokenError::Revoked) => {
            let login_page = super::auth::login_page_of(state, &realm).await;
            Err(Redirect::to(&login_page).into_response())
        }
        Err(_) => Err(handlers_common::bad_request(
            "Invalid required-action session token",
        )),
    }
}

fn ra_claims_user_id(claims: &ra_token::RaClaims) -> Result<UserId, Response> {
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return Err(handlers_common::server_error());
    };
    Ok(UserId::new(user_uuid))
}

fn no_open_sign_in() -> Response {
    handlers_common::bad_request(
        "No sign-in is waiting in this browser. Open this page in the browser where you signed in, \
         or start the sign-in again.",
    )
}

fn unless_pending(claims: &ra_token::RaClaims, action: RequiredAction) -> Option<Response> {
    if claims.pending_actions.contains(&action) {
        return None;
    }
    let next = claims.pending_actions.iter().min_by_key(|a| a.priority());
    Some(next.map_or_else(no_open_sign_in, |next| {
        Redirect::to(&format!("/required-action/{}", next.as_path_segment())).into_response()
    }))
}

const RA_FORM_PURPOSE: &str = "hearth-ra-form";

fn ra_form_token(state: &WebState, headers: &HeaderMap) -> Option<String> {
    read_ra_cookie(headers).map(|token| ra_form_token_for(&state.cookie_secret, &token))
}

#[must_use]
pub fn ra_form_token_for(secret: &super::auth::CookieSecret, ra_session_token: &str) -> String {
    super::link_token::keyed_binding(secret, RA_FORM_PURPOSE, ra_session_token)
}

fn ra_form_ok(state: &WebState, headers: &HeaderMap, submitted: &str) -> bool {
    ra_form_token(state, headers)
        .is_some_and(|expected| crate::core::ct_eq_secret_str(&expected, submitted))
}

fn ra_form_refused() -> Response {
    (
        StatusCode::FORBIDDEN,
        "This form has expired. Go back, reload the page and try again.",
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RaFormToken {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn read_ra_cookie(headers: &HeaderMap) -> Option<String> {
    super::auth::cookie_value_from_headers(headers, ra_token::RA_SESSION_COOKIE).map(str::to_string)
}

pub(super) fn email_otp_hmac_key_bytes(state: &Arc<WebState>) -> Vec<u8> {
    derive_email_otp_hmac_key(super::auth::cookie_secret_bytes(&state.cookie_secret))
}

const EMAIL_OTP_KEY_LABEL: &[u8] = b"hearth/email-otp-hmac-key/v1";

fn derive_email_otp_hmac_key(cookie_secret: &[u8]) -> Vec<u8> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, cookie_secret);
    aws_lc_rs::hmac::sign(&key, EMAIL_OTP_KEY_LABEL)
        .as_ref()
        .to_vec()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod email_otp_key_tests;

#[cfg(test)]
mod secret_field_tests;
