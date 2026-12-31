use std::sync::Arc;

use axum::response::{IntoResponse, Redirect, Response};

use crate::core::{ClientId, RealmId, SessionId, Timestamp, UserId};
use crate::identity::ra_token::OidcParams;
use crate::identity::{
    canonicalize_scopes, ApplicationStatus, AuthorizationRequest, CodeChallengeMethod,
    ConsentState, IdentityError, MfaProof, OAuthClient, PendingAuthorizationRequest, ResponseMode,
    SignInMethod,
};

use super::handlers::append_cookie;
use super::handlers_common;
use super::oauth_consent::{
    authorization_error_redirect, build_authorization_redirect, issue_ticket_cookie,
    require_redirect_uri, ErrorReturn, CONSENT_TICKET_TTL_SECS,
};
use super::WebState;

pub(super) const ORGANIZATION_DENIED: &str = "the organization is not available";

#[derive(Debug, Clone)]
pub(super) struct AuthorizeParams {
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub scope: String,
    pub state: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub nonce: Option<String>,
    pub dpop_jkt: Option<String>,
    pub prompt: String,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub response_mode: Option<ResponseMode>,
    pub resource: Option<String>,
    pub organization: Option<String>,
    pub mfa_proof: MfaProof,
    pub sign_in: SignInMethod,
    pub session_id: Option<SessionId>,
    pub resume: Option<String>,
    pub browser_address: Option<String>,
}

impl AuthorizeParams {
    pub(super) fn to_oidc_params(&self) -> OidcParams {
        OidcParams {
            dpop_jkt: self.dpop_jkt.clone(),
            client_id: self.client_id.as_uuid().to_string(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self.scope.clone(),
            code_challenge: self.code_challenge.clone().unwrap_or_default(),
            code_challenge_method: method_wire(self.code_challenge_method.as_ref()),
            nonce: self.nonce.clone(),
            state: Some(self.state.clone()).filter(|s| !s.is_empty()),
            response_type: "code".to_string(),
            response_mode: self.response_mode.as_ref().map(|m| m.as_str().to_string()),
            prompt: self.prompt.clone(),
            session_id: self.session_id.clone(),
            mfa_proof: self.mfa_proof,
            sign_in: self.sign_in,
            browser_session_revoked: false,
            proof_added: false,
            old_factor_proved: false,
            resource: self.resource.clone(),
            organization: self.organization.clone(),
        }
    }

    pub(super) fn from_oidc_params(p: &OidcParams) -> Option<Self> {
        Some(Self {
            client_id: ClientId::new(uuid::Uuid::parse_str(&p.client_id).ok()?),
            redirect_uri: p.redirect_uri.clone(),
            scope: p.scope.clone(),
            state: p.state.clone().unwrap_or_default(),
            code_challenge: Some(p.code_challenge.clone()).filter(|c| !c.is_empty()),
            code_challenge_method: parse_method(&p.code_challenge_method)?,
            nonce: p.nonce.clone(),
            dpop_jkt: p.dpop_jkt.clone(),
            prompt: p.prompt.clone(),
            id_token_hint: None,
            login_hint: None,
            response_mode: parse_response_mode(p.response_mode.as_deref())?,
            resource: p.resource.clone(),
            organization: p.organization.clone(),
            mfa_proof: p.mfa_proof,
            sign_in: p.sign_in,
            session_id: p.session_id.clone(),
            resume: None,
            browser_address: None,
        })
    }

    pub(super) fn amr_values(&self) -> Vec<String> {
        self.sign_in.amr_values(self.mfa_proof)
    }
}

pub(super) fn method_wire(method: Option<&CodeChallengeMethod>) -> String {
    match method {
        Some(CodeChallengeMethod::S256) => "S256".to_string(),
        None => String::new(),
    }
}

pub(super) fn parse_method(wire: &str) -> Option<Option<CodeChallengeMethod>> {
    match wire {
        "" => Some(None),
        "S256" => Some(Some(CodeChallengeMethod::S256)),
        _ => None,
    }
}

pub(super) fn parse_response_mode(wire: Option<&str>) -> Option<Option<ResponseMode>> {
    match wire.filter(|m| !m.is_empty()) {
        None => Some(None),
        Some(m) => m.parse::<ResponseMode>().ok().map(Some),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Gate {
    RequiredActions,
    Consent,
}

pub(super) async fn active_client(
    state: &WebState,
    realm: &RealmId,
    client_id: &ClientId,
) -> Result<Option<OAuthClient>, IdentityError> {
    let client = state.identity.get_client(realm, client_id).await?;
    Ok(client.filter(|c| c.status() == ApplicationStatus::Active))
}

pub(super) async fn run_authorize_gates(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    from: Gate,
    amr_values: Vec<String>,
    secure: bool,
    now: Timestamp,
) -> Response {
    if from <= Gate::RequiredActions {
        if let Some(resp) = super::required_action::required_action_intercept(
            state, realm, user_id, params, secure, now,
        )
        .await
        {
            return resp;
        }
    }
    consent_gate(state, realm, user_id, params, amr_values, secure, now).await
}

pub(super) async fn mfa_use_gate(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
) -> Option<Response> {
    match super::second_factor::must_sign_in_again(
        state,
        realm,
        user_id,
        &params.client_id,
        params.sign_in,
        params.mfa_proof,
    )
    .await
    {
        Ok(false) => return None,
        Ok(true) => {}
        Err(e) => {
            tracing::warn!(error = %e, "authorize: factor lookup failed at the MFA-use gate");
            return Some(handlers_common::lookup_failed(&e));
        }
    }

    if let Some(refusal) = refuse_if_silent(
        state,
        realm,
        user_id,
        params,
        "login_required",
        "this application requires a second factor",
    )
    .await
    {
        return Some(refusal);
    }
    Some(
        send_app_back_to_sign_in(
            state,
            realm,
            params,
            "this application requires a second factor; sign in again",
        )
        .await,
    )
}

pub(super) async fn send_app_back_to_sign_in(
    state: &Arc<WebState>,
    realm: &RealmId,
    params: &AuthorizeParams,
    why: &str,
) -> Response {
    match active_client(state, realm, &params.client_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return handlers_common::bad_request("unknown client"),
        Err(e) => {
            tracing::warn!(error = %e, "authorize: get_client failed before a new sign-in");
            return handlers_common::lookup_failed(&e);
        }
    }
    if let Some(session_id) = params.session_id.as_ref() {
        if let Err(e) = state.identity.require_new_sign_in(realm, session_id).await {
            tracing::warn!(error = %e, "authorize: revoking an unproved session failed");
            return handlers_common::lookup_failed(&e);
        }
    }
    let error_return = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };
    authorization_error_redirect(state, realm, &error_return, "login_required", why).await
}

pub(super) async fn refuse_if_silent(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    error: &str,
    description: &str,
) -> Option<Response> {
    if params.prompt != "none" {
        return None;
    }
    match active_client(state, realm, &params.client_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return Some(handlers_common::bad_request("unknown client")),
        Err(e) => {
            tracing::warn!(error = %e, "authorize: get_client failed refusing a silent request");
            return Some(handlers_common::lookup_failed(&e));
        }
    }
    let error_return = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };
    let client_id_str = params.client_id.to_string();
    if let Err(crate::identity::IdentityError::SilentAuthRateLimited) = state
        .identity
        .check_silent_auth_probe(realm, user_id, &client_id_str, error)
        .await
    {
        return Some(
            authorization_error_redirect(
                state,
                realm,
                &error_return,
                "login_required",
                "silent auth rate limit exceeded",
            )
            .await,
        );
    }
    Some(authorization_error_redirect(state, realm, &error_return, error, description).await)
}

async fn consent_gate(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    amr_values: Vec<String>,
    secure: bool,
    now: Timestamp,
) -> Response {
    match active_client(state, realm, &params.client_id).await {
        Ok(Some(client)) => {
            if let Err(refusal) = require_redirect_uri(&client, &params.redirect_uri) {
                return refusal;
            }
        }
        Ok(None) => return handlers_common::bad_request("unknown client"),
        Err(e) => {
            tracing::warn!(error = %e, "authorize: get_client failed at the consent gate");
            return handlers_common::lookup_failed(&e);
        }
    }
    let client_id_str = params.client_id.to_string();
    let error_return = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };

    let granted = match resolve_granted_scopes(state, realm, user_id, params, &error_return).await {
        Ok(granted) => granted,
        Err(response) => return response,
    };
    let asked_scope = canonicalize_scopes(
        params
            .scope
            .split_whitespace()
            .map(str::to_string)
            .collect(),
    )
    .join(" ");
    let mut granted_params = params.clone();
    granted_params.organization = granted.org_id.as_ref().map(|o| o.as_uuid().to_string());
    let params = &granted_params;

    let consent_required = granted.consent != ConsentState::NotRequired;
    let covered = granted.consent == ConsentState::Held;

    let force_prompt = params.prompt.split_whitespace().any(|p| p == "consent");
    let silent_only = params.prompt == "none";

    if silent_only {
        let outcome = if !consent_required || covered {
            "code_issued"
        } else {
            "consent_required"
        };
        if let Some(response) = silent_probe_limit_redirect(
            state,
            realm,
            user_id,
            &client_id_str,
            outcome,
            &error_return,
        )
        .await
        {
            return response;
        }
    }

    let bypass = !force_prompt && (!consent_required || covered);
    if bypass {
        return issue_code(
            state,
            realm,
            user_id,
            params,
            &asked_scope,
            false,
            amr_values,
        )
        .await;
    }

    if silent_only {
        return authorization_error_redirect(
            state,
            realm,
            &error_return,
            "consent_required",
            "user consent required",
        )
        .await;
    }

    let pending = pending_consent_request(realm, user_id, params, granted, amr_values, now);
    let ticket = match state
        .identity
        .put_pending_authorization(realm, &pending)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "put_pending_authorization failed");
            return handlers_common::lookup_failed(&e);
        }
    };
    let cookie = issue_ticket_cookie(&state.cookie_secret, user_id, &ticket, secure);
    let mut response = Redirect::to("/ui/oauth/consent").into_response();
    append_cookie(&mut response, &cookie);
    response
}

async fn resolve_granted_scopes(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    error_return: &ErrorReturn<'_>,
) -> Result<crate::identity::AuthorizationScopes, Response> {
    match state
        .identity
        .authorization_scopes(
            realm,
            user_id,
            &params.client_id,
            &params.scope,
            params.resource.as_deref(),
            params.organization.as_deref(),
        )
        .await
    {
        Ok(granted) => Ok(granted),
        Err(crate::identity::IdentityError::OrganizationAccessDenied) => {
            Err(authorization_error_redirect(
                state,
                realm,
                error_return,
                "access_denied",
                ORGANIZATION_DENIED,
            )
            .await)
        }
        Err(crate::identity::IdentityError::InvalidScope { .. }) => {
            Err(authorization_error_redirect(
                state,
                realm,
                error_return,
                "invalid_scope",
                if params.scope.trim().is_empty() {
                    "the scope parameter is required"
                } else {
                    "a requested scope is not available"
                },
            )
            .await)
        }
        Err(crate::identity::IdentityError::InvalidTarget { .. }) => {
            Err(handlers_common::bad_request(
                "invalid_target: resource is not a registered protected resource",
            ))
        }
        Err(e) => {
            tracing::warn!(error = %e, "authorize: scope resolution failed");
            Err(handlers_common::lookup_failed(&e))
        }
    }
}

async fn silent_probe_limit_redirect(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id_str: &str,
    outcome: &str,
    error_return: &ErrorReturn<'_>,
) -> Option<Response> {
    if let Err(crate::identity::IdentityError::SilentAuthRateLimited) = state
        .identity
        .check_silent_auth_probe(realm, user_id, client_id_str, outcome)
        .await
    {
        return Some(
            authorization_error_redirect(
                state,
                realm,
                error_return,
                "login_required",
                "silent auth rate limit exceeded",
            )
            .await,
        );
    }
    None
}

fn pending_consent_request(
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    granted: crate::identity::AuthorizationScopes,
    amr_values: Vec<String>,
    now: Timestamp,
) -> PendingAuthorizationRequest {
    PendingAuthorizationRequest {
        dpop_jkt: params.dpop_jkt.clone(),
        realm_id: realm.clone(),
        user_id: user_id.clone(),
        client_id: params.client_id.clone(),
        redirect_uri: params.redirect_uri.clone(),
        requested_scopes: canonicalize_scopes(granted.scopes),
        scope_narrowed: granted.scope_narrowed,
        state: params.state.clone(),
        response_type: "code".to_string(),
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: Some(method_wire(params.code_challenge_method.as_ref()))
            .filter(|m| !m.is_empty()),
        nonce: params.nonce.clone(),
        response_mode: params
            .response_mode
            .as_ref()
            .map(|m| m.as_str().to_string()),
        resource: params.resource.clone(),
        organization: params.organization.clone(),
        amr_values,
        created_at: now,
        expires_at: now.add_micros(CONSENT_TICKET_TTL_SECS * 1_000_000),
    }
}

pub(super) async fn issue_code(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    scope: &str,
    scope_narrowed: bool,
    amr_values: Vec<String>,
) -> Response {
    let request = AuthorizationRequest {
        dpop_jkt: params.dpop_jkt.clone(),
        organization: params.organization.clone(),
        client_id: params.client_id.clone(),
        redirect_uri: params.redirect_uri.clone(),
        scope: scope.to_string(),
        state: params.state.clone(),
        resource: params.resource.clone(),
        response_type: "code".to_string(),
        user_id: user_id.clone(),
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: params.code_challenge_method.clone(),
        nonce: params.nonce.clone(),
        amr_values,
        response_mode: params.response_mode.clone(),
        request: None,
    };
    match state
        .identity
        .authorize_from_session(
            realm,
            &request,
            params.mfa_proof,
            params.session_id.as_ref(),
            params.browser_address.as_deref(),
            scope_narrowed,
        )
        .await
    {
        Ok(resp) => {
            let location = build_authorization_redirect(resp.redirect_uri(), &resp);
            Redirect::to(&location).into_response()
        }
        Err(crate::identity::IdentityError::InvalidTarget { .. }) => handlers_common::bad_request(
            "invalid_target: resource is not a registered protected resource",
        ),
        Err(
            crate::identity::IdentityError::InvalidGrant { reason }
            | crate::identity::IdentityError::InvalidInput { reason },
        ) => refused_at_the_app(state, realm, params, "invalid_request", &reason).await,
        Err(crate::identity::IdentityError::UnsupportedGrantType) => {
            let reason = "the client may not use the authorization_code grant";
            refused_at_the_app(state, realm, params, "unauthorized_client", reason).await
        }
        Err(e) => {
            tracing::warn!(error = %e, "authorize: code issuance failed");
            handlers_common::lookup_failed(&e)
        }
    }
}

async fn refused_at_the_app(
    state: &Arc<WebState>,
    realm: &RealmId,
    params: &AuthorizeParams,
    error: &str,
    reason: &str,
) -> Response {
    tracing::info!(
        error,
        reason,
        "authorize: the request was refused at code issuance"
    );
    let to = ErrorReturn {
        redirect_uri: &params.redirect_uri,
        state: &params.state,
        response_mode: params.response_mode.as_ref(),
    };
    authorization_error_redirect(state, realm, &to, error, reason).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AuthorizeParams {
        AuthorizeParams {
            dpop_jkt: Some("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I".to_string()),
            organization: None,
            client_id: ClientId::new(uuid::Uuid::new_v4()),
            redirect_uri: "https://app.example.com/cb".to_string(),
            scope: "openid profile".to_string(),
            state: "st".to_string(),
            code_challenge: Some("challenge".to_string()),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: Some("n".to_string()),
            prompt: "consent".to_string(),
            id_token_hint: None,
            login_hint: None,
            response_mode: Some(ResponseMode::Fragment),
            resource: Some("https://api.example.com".to_string()),
            mfa_proof: MfaProof::Proved,
            sign_in: SignInMethod::Password,
            session_id: None,
            resume: None,
            browser_address: None,
        }
    }

    #[test]
    fn oidc_params_round_trip_keeps_every_value() {
        let p = sample();
        let back = AuthorizeParams::from_oidc_params(&p.to_oidc_params()).expect("round trip");
        assert_eq!(back.client_id, p.client_id);
        assert_eq!(back.redirect_uri, p.redirect_uri);
        assert_eq!(back.scope, p.scope);
        assert_eq!(back.state, p.state);
        assert_eq!(back.code_challenge, p.code_challenge);
        assert_eq!(back.code_challenge_method, p.code_challenge_method);
        assert_eq!(back.nonce, p.nonce);
        assert_eq!(back.dpop_jkt, p.dpop_jkt);
        assert_eq!(back.prompt, p.prompt);
        assert_eq!(back.response_mode, p.response_mode);
        assert_eq!(back.resource, p.resource);
        assert_eq!(back.mfa_proof, p.mfa_proof);
        assert_eq!(back.sign_in, p.sign_in);
    }

    #[test]
    fn a_malformed_stored_value_is_refused_not_defaulted() {
        let mut o = sample().to_oidc_params();
        o.response_mode = Some("form_post".to_string());
        assert!(AuthorizeParams::from_oidc_params(&o).is_none());
        let mut o = sample().to_oidc_params();
        o.code_challenge_method = "plain".to_string();
        assert!(AuthorizeParams::from_oidc_params(&o).is_none());
        let mut o = sample().to_oidc_params();
        o.client_id = "not-a-uuid".to_string();
        assert!(AuthorizeParams::from_oidc_params(&o).is_none());
    }
}
