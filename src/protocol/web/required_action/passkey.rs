use std::sync::Arc;

use crate::protocol::client_info::PeerAddr;

use askama::Template;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use serde::Deserialize;

use super::super::handlers_common;
use super::super::link_token::keyed_binding;
use super::super::templates::render;
use super::super::WebState;
use super::{
    advance_flow, clear_persisted_action, client_context, enroll_mfa_status, no_open_sign_in,
    ra_form_token, read_ra_cookie, validated_ra_session, EnrollMfaStatus,
};
use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::UserId;
use crate::identity::{RegistrationOptions, RequiredAction};

const BEGIN_URL: &str = "/required-action/enroll-mfa/passkey/begin";
const COMPLETE_URL: &str = "/required-action/enroll-mfa/passkey/complete";
const BINDING_COOKIE: &str = "hearth_ra_webauthn";
const BINDING_PATH: &str = "/required-action/enroll-mfa/passkey";
const BINDING_PURPOSE: &str = "hearth-ra-webauthn";
const BINDING_TTL_SECS: u32 = 300;

#[derive(Template)]
#[template(path = "ui/required_action/enroll_passkey.html")]
struct EnrollPasskeyTemplate {
    code_instead: bool,
    begin_url: &'static str,
    complete_url: &'static str,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub(super) fn render_enroll_passkey_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    code_instead: bool,
) -> Response {
    render(&EnrollPasskeyTemplate {
        code_instead,
        begin_url: BEGIN_URL,
        complete_url: COMPLETE_URL,
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

pub(super) fn header_token_ok(state: &WebState, headers: &HeaderMap) -> bool {
    let submitted = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    ra_form_token(state, headers)
        .is_some_and(|expected| crate::core::ct_eq_secret_str(&expected, submitted))
}

fn origin_and_rp_id(state: &WebState, headers: &HeaderMap) -> (String, String) {
    let origin = state.public_origin_str(headers);
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();
    (origin, rp_id)
}

fn binding_for(state: &WebState, ra_token: &str, challenge_b64: &str) -> String {
    keyed_binding(
        &state.cookie_secret,
        BINDING_PURPOSE,
        &format!("{ra_token}|{challenge_b64}"),
    )
}

fn binding_cookie(value: &str, max_age: u32, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{BINDING_COOKIE}={value}; HttpOnly; Path={BINDING_PATH}; SameSite=Strict; \
         Max-Age={max_age}{secure_attr}"
    )
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        "This page has expired. Reload it and try again.",
    )
        .into_response()
}

fn nothing_to_register() -> Response {
    (
        StatusCode::CONFLICT,
        "No passkey registration is pending for this sign-in.",
    )
        .into_response()
}

async fn pending_passkey_user(
    state: &Arc<WebState>,
    headers: &HeaderMap,
) -> Result<
    (
        crate::core::RealmId,
        crate::identity::ra_token::RaClaims,
        UserId,
    ),
    Response,
> {
    if read_ra_cookie(headers).is_none() {
        return Err(no_open_sign_in());
    }
    if !header_token_ok(state, headers) {
        return Err(forbidden());
    }
    let (realm, claims) = validated_ra_session(state, headers)
        .await
        .map_err(|_| forbidden())?;
    if !claims.pending_actions.contains(&RequiredAction::EnrollMfa) {
        return Err(nothing_to_register());
    }
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return Err(handlers_common::server_error());
    };
    let user_id = UserId::new(user_uuid);
    match enroll_mfa_status(state, &realm, &user_id, &claims).await {
        Ok(EnrollMfaStatus::NeedsPasskey | EnrollMfaStatus::NeedsTotp { or_passkey: true }) => {
            Ok((realm, claims, user_id))
        }
        Ok(_) => Err(nothing_to_register()),
        Err(()) => Err(handlers_common::server_error()),
    }
}

pub async fn passkey_begin(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let (realm, claims, user_id) = match pending_passkey_user(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (_origin, rp_id) = origin_and_rp_id(&state, &headers);
    let resident_key = state
        .identity
        .get_realm(&realm)
        .await
        .ok()
        .flatten()
        .and_then(|r| {
            if r.config().asks_everyone_for_a_passkey() {
                return Some("required".to_string());
            }
            r.config().webauthn_resident_key.clone()
        })
        .unwrap_or_else(|| "preferred".to_string());
    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };
    let options = RegistrationOptions {
        rp_id: rp_id.clone(),
        discoverable: resident_key != "discouraged",
    };
    let challenge = match state
        .identity
        .start_webauthn_registration_under(&realm, &user_id, claims.access_generation, &options)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            if let Some(refused) = handlers_common::passkey_registration_refused(&e) {
                return refused;
            }
            tracing::warn!(error = %e, "ra passkey_begin: start_webauthn_registration failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Registration unavailable",
            )
                .into_response();
        }
    };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let challenge_b64 = b64.encode(&challenge);
    let mut body = serde_json::json!({
        "challenge": challenge_b64,
        "rp": { "id": rp_id, "name": state.product_name },
        "user": {
            "id": b64.encode(user_id.as_uuid().as_bytes()),
            "name": user.email(),
            "displayName": user.email(),
        },
        "pubKeyCredParams": handlers_common::passkey_algorithms(),
        "authenticatorSelection": {
            "residentKey": resident_key,
            "userVerification": "required",
        },
    });
    handlers_common::apply_registration_policy(&state, &realm, &mut body).await;
    // INVARIANT: `pending_passkey_user` proved the RA cookie is present.
    let ra_token = read_ra_cookie(&headers).unwrap_or_default();
    let secure = state.is_secure_request(&headers);
    let mut resp = Json(body).into_response();
    append(
        &mut resp,
        &binding_cookie(
            &binding_for(&state, &ra_token, &challenge_b64),
            BINDING_TTL_SECS,
            secure,
        ),
    );
    resp
}

#[derive(Debug, Deserialize)]
pub struct PasskeyRegistrationBody {
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub client_extension_results: crate::identity::ClientExtensionResults,
}

pub async fn passkey_complete(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<PasskeyRegistrationBody>,
) -> Response {
    let (realm, mut claims, user_id) = match pending_passkey_user(&state, &headers).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (Ok(client_data_json), Ok(attestation_object)) = (
        b64.decode(&body.client_data_json),
        b64.decode(&body.attestation_object),
    ) else {
        return (StatusCode::BAD_REQUEST, "Malformed registration").into_response();
    };
    let Some(challenge_b64) = serde_json::from_slice::<serde_json::Value>(&client_data_json)
        .ok()
        .and_then(|v| {
            v.get("challenge")
                .and_then(|c| c.as_str())
                .map(str::to_string)
        })
    else {
        return (StatusCode::BAD_REQUEST, "Malformed registration").into_response();
    };

    let ra_token = read_ra_cookie(&headers).unwrap_or_default();
    let bound = super::super::auth::cookie_value_from_headers(&headers, BINDING_COOKIE)
        .is_some_and(|v| {
            crate::core::ct_eq_secret_str(v, &binding_for(&state, &ra_token, &challenge_b64))
        });
    if !bound {
        return forbidden();
    }

    let (origin, _rp_id) = origin_and_rp_id(&state, &headers);
    if let Err(e) = state
        .identity
        .complete_webauthn_registration_user_verified(
            &realm,
            &user_id,
            &client_data_json,
            &attestation_object,
            &origin,
            true,
            &body.client_extension_results,
        )
        .await
    {
        tracing::warn!(error = %e, "ra passkey_complete: registration refused");
        return (StatusCode::BAD_REQUEST, "Registration failed").into_response();
    }

    crate::protocol::sign_in_change_mail::notify_sign_in_change(
        &state.identity,
        state.email.as_ref(),
        &state.audit,
        &realm,
        &user_id,
        crate::identity::email::SignInChange::Passkey,
    )
    .await;
    if clear_persisted_action(&state, &realm, &user_id, RequiredAction::EnrollMfa).await {
        crate::protocol::audit_log::record(
            state.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm.clone(),
                actor: user_id.as_uuid().to_string(),
                action: AuditAction::RequiredActionCompleted,
                resource_type: "user".to_string(),
                resource_id: user_id.as_uuid().to_string(),
                metadata: Some(crate::audit::AuditMetadata::of(
                    &serde_json::json!({ "action_type": "ENROLL_MFA", "factor": "passkey" }),
                )),
            },
        );
    }

    let secure = state.is_secure_request(&headers);
    claims.record_verified_passkey();
    let now = state.clock.now();
    let next = advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::EnrollMfa,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await;
    as_json_continuation(&next, secure)
}

fn as_json_continuation(next: &Response, secure: bool) -> Response {
    let Some(location) = next
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
    else {
        if next.status() == StatusCode::TOO_MANY_REQUESTS {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                handlers_common::SESSION_LIMIT,
            )
                .into_response();
        }
        tracing::warn!(status = %next.status(), "ra passkey_complete: continuation did not redirect");
        return handlers_common::server_error();
    };
    let mut resp = Json(serde_json::json!({ "next": location })).into_response();
    for cookie in next.headers().get_all(header::SET_COOKIE) {
        resp.headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    append(&mut resp, &binding_cookie("", 0, secure));
    resp
}

fn append(resp: &mut Response, set_cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(set_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}
