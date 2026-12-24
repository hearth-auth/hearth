use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::core::FormSecret;
use crate::core::UserId;
use crate::identity::verify_step_up;
use crate::identity::{ClientExtensionResults, RegistrationExtensionInputs};
use crate::protocol::abuse_challenge::{gate_api_sign_in, ChallengedAttempt, Surface};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::step_up::{step_up_error_response, StepUpAssertionBody, StepUpProofBody};

use super::{
    extract_realm_id, identity_error_to_response, make_ip_rate_limit_response,
    resolve_realm_by_name, AppState,
};

pub(super) fn webauthn_routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::{delete, get, post};
    axum::Router::new()
        .route("/webauthn/register/begin", post(webauthn_register_begin))
        .route(
            "/webauthn/register/complete",
            post(webauthn_register_complete),
        )
        .route("/webauthn/auth/begin", post(webauthn_auth_begin))
        .route("/webauthn/auth/complete", post(webauthn_auth_complete))
        .route("/webauthn/credentials", get(webauthn_list_credentials))
        .route(
            "/webauthn/credentials/{credential_id}",
            delete(webauthn_delete_credential),
        )
}

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::post;
    webauthn_routes().route(
        "/v1/{realm}/auth/magic-link",
        post(magic_link_request).route_layer(axum::extract::DefaultBodyLimit::max(
            super::BODY_LIMIT_SMALL,
        )),
    )
}

fn b64_decode(s: &str) -> Result<Vec<u8>, (StatusCode, Json<serde_json::Value>)> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("invalid base64url: {e}")})),
        )
    })
}

fn b64_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

async fn pinned_origin_and_rp_id(state: &AppState) -> Result<(String, String), Response> {
    let issuer = super::auth::issuer(&state.identity).await?;
    let origin = match issuer.find("://") {
        Some(sep) => {
            let after_scheme = sep + 3;
            let authority_end = issuer[after_scheme..]
                .find('/')
                .map_or(issuer.len(), |i| i + after_scheme);
            issuer[..authority_end].to_string()
        }
        None => issuer.clone(),
    };
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();
    Ok((origin, rp_id))
}

#[derive(Deserialize)]
struct CredentialPath {
    credential_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WbrBeginReq {
    #[allow(dead_code)]
    rp_id: Option<String>,
    discoverable: Option<bool>,
    #[serde(default)]
    password: Option<FormSecret>,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    assertion: Option<StepUpAssertionBody>,
}

impl WbrBeginReq {
    fn step_up(self) -> StepUpProofBody {
        StepUpProofBody {
            password: self.password,
            totp_code: self.totp_code,
            assertion: self.assertion,
        }
    }
}

#[derive(Debug, Serialize)]
struct WbrBeginRes {
    challenge: String,
    rp_id: String,
    rp_name: String,
    user_id: String,
    user_name: String,
    user_display_name: String,
    attestation: String,
    timeout: u64,
    #[serde(skip_serializing_if = "RegistrationExtensionInputs::is_empty")]
    extensions: RegistrationExtensionInputs,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WbrCompleteReq {
    client_data_json: String,
    attestation_object: String,
    #[allow(dead_code)]
    origin: String,
    discoverable: Option<bool>,
    #[serde(default)]
    client_extension_results: ClientExtensionResults,
}

#[derive(Debug, Serialize)]
struct WbrCompleteRes {
    credential_id: String,
    algorithm: i64,
    discoverable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WbaBeginReq {
    #[allow(dead_code)]
    rp_id: Option<String>,
    user_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct WbaBeginRes {
    challenge: String,
    rp_id: String,
    allow_credentials: Vec<WbaAllowCred>,
    user_verification: String,
    timeout: u64,
}

#[derive(Debug, Serialize)]
struct WbaAllowCred {
    id: String,
    #[serde(rename = "type")]
    ty: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WbaCompleteReq {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    user_handle: Option<String>,
    #[allow(dead_code)]
    origin: String,
    #[serde(default)]
    captcha_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct WbaCompleteRes {
    credential_id: String,
    user_id: String,
    sign_count: u32,
}

#[derive(Debug, Serialize)]
struct WbCredsRes {
    credentials: Vec<WbCredEntry>,
}

#[derive(Debug, Serialize)]
struct WbCredEntry {
    credential_id: String,
    algorithm: i64,
    discoverable: bool,
}

async fn webauthn_register_begin(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Json(body): Json<WbrBeginReq>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let (user_id, signed_in, access_generation) =
        match super::auth::extract_first_party_user_sign_in(
            &headers,
            &state,
            &realm_id,
            method.as_str(),
            &htu,
        )
        .await
        {
            Ok(u) => u,
            Err(e) => return e.into_response(),
        };
    let (origin, rp_id) = match pinned_origin_and_rp_id(&state).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let discoverable = body.discoverable.unwrap_or(true);
    if let Err(e) = verify_step_up(
        &state.identity,
        &realm_id,
        &user_id,
        signed_in,
        state.clock.now(),
        body.step_up().into_proof(&origin),
    )
    .await
    {
        return step_up_error_response(&e);
    }
    let options = crate::identity::webauthn::RegistrationOptions {
        rp_id,
        discoverable,
    };
    match state
        .identity
        .start_webauthn_registration_under(&realm_id, &user_id, access_generation, &options)
        .await
    {
        Ok(challenge) => (
            StatusCode::OK,
            Json(WbrBeginRes {
                challenge: b64_encode(&challenge),
                rp_id: options.rp_id,
                rp_name: "Hearth".to_string(),
                user_id: user_id.to_string(),
                user_name: user_id.to_string(),
                user_display_name: user_id.to_string(),
                attestation: "none".to_string(),
                timeout: 60,
                extensions: RegistrationExtensionInputs::for_policy(
                    state
                        .identity
                        .get_realm(&realm_id)
                        .await
                        .ok()
                        .flatten()
                        .and_then(|r| r.config().webauthn_attestation.clone())
                        .as_ref(),
                ),
            }),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn webauthn_register_complete(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Json(body): Json<WbrCompleteReq>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let user_id = match super::auth::extract_first_party_user_auth(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let client_data_json = match b64_decode(&body.client_data_json) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let attestation_object = match b64_decode(&body.attestation_object) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (origin, _rp_id) = match pinned_origin_and_rp_id(&state).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    match state
        .identity
        .complete_webauthn_registration(
            &realm_id,
            &user_id,
            &client_data_json,
            &attestation_object,
            &origin,
            body.discoverable.unwrap_or(false),
            &body.client_extension_results,
        )
        .await
    {
        Ok(info) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &realm_id,
                &user_id,
                crate::identity::email::SignInChange::Passkey,
            )
            .await;
            (
                StatusCode::OK,
                Json(WbrCompleteRes {
                    credential_id: b64_encode(info.credential_id()),
                    algorithm: info.algorithm(),
                    discoverable: info.discoverable(),
                }),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn refuse_denied_network(
    state: &AppState,
    realm_id: &crate::core::RealmId,
    headers: &HeaderMap,
    peer: std::net::SocketAddr,
) -> Result<(), Response> {
    let address =
        crate::protocol::client_info::readable_client_ip(headers, peer, &state.trusted_proxies);
    state
        .identity
        .check_realm_network_policy(realm_id, address.as_deref())
        .await
        .map_err(|e| identity_error_to_response(&e).into_response())
}

async fn webauthn_auth_begin(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<WbaBeginReq>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if let Err(refusal) = refuse_denied_network(&state, &realm_id, &headers, peer_addr).await {
        return refusal;
    }
    let user_id: Option<UserId> = match body.user_id.as_deref().map(uuid::Uuid::parse_str) {
        Some(Ok(u)) => Some(UserId::new(u)),
        Some(Err(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "invalid user_id"})),
            )
                .into_response()
        }
        None => None,
    };
    let (_origin, rp_id) = match pinned_origin_and_rp_id(&state).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let options = crate::identity::webauthn::AuthenticationOptions { rp_id };
    match state
        .identity
        .start_webauthn_authentication(&realm_id, user_id.as_ref(), &options)
        .await
    {
        Ok(challenge) => {
            let allow_credentials = match user_id.as_ref() {
                Some(uid) => match state
                    .identity
                    .list_webauthn_credentials(&realm_id, uid)
                    .await
                {
                    Ok(creds) => creds
                        .into_iter()
                        .map(|c| WbaAllowCred {
                            id: b64_encode(c.credential_id()),
                            ty: "public-key".to_string(),
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                },
                None => Vec::new(),
            };
            let user_verification = state
                .identity
                .get_realm(&realm_id)
                .await
                .ok()
                .flatten()
                .and_then(|r| r.config().webauthn_user_verification.clone())
                .unwrap_or_else(|| "preferred".to_string());
            (
                StatusCode::OK,
                Json(WbaBeginRes {
                    challenge: b64_encode(&challenge),
                    rp_id: options.rp_id,
                    allow_credentials,
                    user_verification,
                    timeout: 60,
                }),
            )
                .into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn webauthn_auth_complete(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Json(body): Json<WbaCompleteReq>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    if let Err(refusal) = refuse_denied_network(&state, &realm_id, &headers, peer_addr).await {
        return refusal;
    }
    let guard_ip = crate::protocol::client_info::extract_client_ip(
        &headers,
        peer_addr,
        &state.trusted_proxies,
    )
    .parse::<std::net::IpAddr>()
    .ok();
    if let Err(response) = gate_api_sign_in(
        &state.abuse_guards,
        state.audit.as_ref(),
        &ChallengedAttempt {
            realm_id: &realm_id,
            ip: guard_ip,
            username: None,
            surface: Surface::Api,
        },
        state.abuse_guards.pre_auth_passkey(guard_ip),
        body.captcha_token.as_deref(),
    )
    .await
    {
        return response;
    }
    let credential_id = match b64_decode(&body.credential_id) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let client_data_json = match b64_decode(&body.client_data_json) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let authenticator_data = match b64_decode(&body.authenticator_data) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let signature = match b64_decode(&body.signature) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let uh_vec = match body.user_handle.as_deref().map(b64_decode).transpose() {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (origin, _rp_id) = match pinned_origin_and_rp_id(&state).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    let params = crate::identity::webauthn::CompleteAuthenticationParams {
        credential_id: &credential_id,
        client_data_json: &client_data_json,
        authenticator_data: &authenticator_data,
        signature: &signature,
        user_handle: uh_vec.as_deref(),
        origin: &origin,
    };
    match state
        .identity
        .acting_as(crate::protocol::audit_log::signing_in(
            crate::audit::Actor::Anonymous,
            guard_ip.map(|ip| ip.to_string()).as_deref(),
        ))
        .sign_in_with_passkey(&realm_id, params)
        .await
    {
        Ok(result) => {
            state.abuse_guards.record_login_success(guard_ip);
            (
                StatusCode::OK,
                Json(WbaCompleteRes {
                    credential_id: b64_encode(result.credential_id()),
                    user_id: result.user_id().to_string(),
                    sign_count: result.sign_count(),
                }),
            )
                .into_response()
        }
        Err(e) => {
            state.abuse_guards.record_login_failure(guard_ip);
            identity_error_to_response(&e).into_response()
        }
    }
}

async fn webauthn_list_credentials(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let user_id = match super::auth::extract_first_party_user_auth(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    match state
        .identity
        .list_webauthn_credentials(&realm_id, &user_id)
        .await
    {
        Ok(creds) => (
            StatusCode::OK,
            Json(WbCredsRes {
                credentials: creds
                    .into_iter()
                    .map(|c| WbCredEntry {
                        credential_id: b64_encode(c.credential_id()),
                        algorithm: c.algorithm(),
                        discoverable: c.discoverable(),
                    })
                    .collect(),
            }),
        )
            .into_response(),
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

async fn webauthn_delete_credential(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Path(CredentialPath {
        credential_id: credential_id_b64,
    }): Path<CredentialPath>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let htu = match super::auth::issuer(&state.identity).await {
        Ok(issuer) => format!("{issuer}{}", uri.path()),
        Err(response) => return response,
    };
    let (user_id, signed_in, _) = match super::auth::extract_first_party_user_sign_in(
        &headers,
        &state,
        &realm_id,
        method.as_str(),
        &htu,
    )
    .await
    {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let credential_id = match b64_decode(&credential_id_b64) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let step_up: StepUpProofBody = if body.iter().all(u8::is_ascii_whitespace) {
        StepUpProofBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "the body must be a JSON step-up proof"
                    })),
                )
                    .into_response()
            }
        }
    };
    let (origin, _) = match pinned_origin_and_rp_id(&state).await {
        Ok(pinned) => pinned,
        Err(response) => return response,
    };
    if let Err(e) = verify_step_up(
        &state.identity,
        &realm_id,
        &user_id,
        signed_in,
        state.clock.now(),
        step_up.into_proof(&origin),
    )
    .await
    {
        return step_up_error_response(&e);
    }
    match state
        .identity
        .remove_own_passkey(&realm_id, &user_id, &credential_id)
        .await
    {
        Ok(()) => {
            crate::protocol::sign_in_change_mail::notify_sign_in_change(
                &state.identity,
                state.email.as_ref(),
                &state.audit,
                &realm_id,
                &user_id,
                crate::identity::email::SignInChange::PasskeyRemoved,
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => identity_error_to_response(&e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MagicLinkRequestBody {
    email: String,
    #[serde(default)]
    captcha_token: Option<String>,
}

async fn deliver_magic_link(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    realm_name: &str,
    email: &str,
    token: &str,
) {
    let Some(email_service) = state.email.clone() else {
        tracing::warn!("magic_link: no email transport configured; the link cannot be delivered");
        return;
    };

    let realm = state.identity.get_realm(realm_id).await.ok().flatten();
    let branding = realm
        .as_ref()
        .and_then(|r| r.config().email_branding.clone());
    let stored = realm
        .as_ref()
        .and_then(|r| r.config().email_templates.get("magic_link").cloned());

    let url = format!(
        "{}/ui/realms/{}/magic-link?token={}",
        state.public_base_url,
        form_urlencoded::byte_serialize(realm_name.as_bytes()).collect::<String>(),
        form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>(),
    );
    email_service.send_magic_link_off_request_path(
        crate::identity::email::OutboundCheck {
            guards: Arc::clone(&state.abuse_guards),
            audit: Arc::clone(&state.audit),
            realm_id: realm_id.clone(),
        },
        crate::identity::email::LinkEmail {
            recipient: email.to_string(),
            url,
            branding,
            stored,
        },
    );
}

async fn magic_link_can_sign_in(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    email: &str,
) -> bool {
    match state.identity.get_user_by_email(realm_id, email) {
        Ok(Some(_)) => return true,
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(error = %e, "magic_link: account lookup failed; nothing sent");
            return false;
        }
    }
    let Ok(Some(realm)) = state.identity.get_realm(realm_id).await else {
        return false;
    };
    match realm
        .config()
        .registration_policy
        .clone()
        .unwrap_or_default()
    {
        crate::identity::RegistrationPolicy::Open => true,
        crate::identity::RegistrationPolicy::DomainRestricted(allowed) => email
            .rsplit_once('@')
            .is_some_and(|(_, domain)| allowed.iter().any(|d| d.eq_ignore_ascii_case(domain))),
        _ => false,
    }
}

async fn realm_name_of(
    state: &AppState,
    name_or_id: String,
) -> Result<String, crate::identity::IdentityError> {
    let Ok(id) = uuid::Uuid::parse_str(&name_or_id) else {
        return Ok(name_or_id);
    };
    if state
        .identity
        .get_realm_by_name(&name_or_id)
        .await?
        .is_some()
    {
        return Ok(name_or_id);
    }
    let realm = state
        .identity
        .get_realm(&crate::core::RealmId::new(id))
        .await?;
    Ok(realm.map_or(name_or_id, |realm| realm.name().to_string()))
}

async fn magic_link_request(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<MagicLinkRequestBody>,
) -> impl IntoResponse {
    let realm_name = match realm_name_of(&state, realm).await {
        Ok(name) => name,
        Err(e) => return identity_error_to_response(&e).into_response(),
    };
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(refusal) = refuse_denied_network(&state, &realm_id, &headers, peer_addr).await {
        return refusal;
    }

    let client_ip = crate::protocol::client_info::extract_client_ip(
        &headers,
        peer_addr,
        &state.trusted_proxies,
    );
    if state
        .identity
        .check_ip_login_rate_limit(&realm_id, &client_ip)
        .await
        .is_err()
    {
        return match state
            .identity
            .ip_login_retry_after_secs(&realm_id, &client_ip)
            .await
        {
            Ok(retry_after) => {
                make_ip_rate_limit_response(u32::try_from(retry_after).unwrap_or(u32::MAX))
            }
            Err(e) => identity_error_to_response(&e).into_response(),
        };
    }

    state
        .identity
        .record_ip_login_attempt(&realm_id, &client_ip)
        .await;

    let guard_ip = client_ip.parse::<std::net::IpAddr>().ok();
    if let Err(response) = gate_api_sign_in(
        &state.abuse_guards,
        state.audit.as_ref(),
        &ChallengedAttempt {
            realm_id: &realm_id,
            ip: guard_ip,
            username: Some(&body.email),
            surface: Surface::Api,
        },
        state
            .abuse_guards
            .pre_auth_login(guard_ip, &body.email, None),
        body.captcha_token.as_deref(),
    )
    .await
    {
        return response;
    }

    if !magic_link_can_sign_in(&state, &realm_id, &body.email).await {
        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "message": "If an account exists, a magic link has been sent"
            })),
        )
            .into_response();
    }

    if let Ok(response) = state
        .identity
        .request_magic_link(&realm_id, &body.email)
        .await
    {
        deliver_magic_link(
            &state,
            &realm_id,
            &realm_name,
            &body.email,
            response.token(),
        )
        .await;
    }

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "message": "If an account exists, a magic link has been sent"
        })),
    )
        .into_response()
}
