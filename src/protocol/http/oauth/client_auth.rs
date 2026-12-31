use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{ClientId, RealmId};
use crate::identity::client_metadata::parse_client_id;
use crate::protocol::admin_auth::TokenRateLimiter;

use super::super::{
    credential_unavailable_response, identity_error_response, identity_error_to_response,
    kdf_shed_json_response, token_rate_limit_outcome, AppState,
};

use super::{
    invalid_request, AssertionCheck, ClientAssertion, HttpIntrospectionBody, HttpRevocationBody,
};

pub(super) fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded_str.split_once(':')?;
    Some((form_urldecode_lenient(id), form_urldecode_lenient(secret)))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn form_urldecode_lenient(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

pub(super) fn body_secret_agrees(body_secret: Option<&str>, basic_secret: &str) -> bool {
    body_secret.is_none_or(|b| crate::core::ct_eq_secret_str(b, basic_secret))
}

fn basic_body_mismatch_response() -> Response {
    invalid_request("client credentials in Authorization header and request body disagree")
}

pub(super) fn resolve_client_credentials(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<(Option<String>, Option<String>), Response> {
    let body_client_id = body_client_id.and_then(non_empty_credential);
    let body_client_secret = body_client_secret.and_then(non_empty_credential);

    if let Some((id, sec)) = parse_basic_auth(headers) {
        let sec = non_empty_credential(&sec).map(str::to_string);
        let agrees = match (&sec, body_client_secret) {
            (Some(basic), body) => body_secret_agrees(body, basic),
            (None, body) => body.is_none(),
        };
        if body_client_id.is_some_and(|b| b != id) || !agrees {
            return Err(basic_body_mismatch_response());
        }
        return Ok((Some(id), sec));
    }
    Ok((
        body_client_id.map(str::to_string),
        body_client_secret.map(str::to_string),
    ))
}

async fn verify_endpoint_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<ClientId, Response> {
    let (Some(raw_id), secret) =
        resolve_client_credentials(headers, body_client_id, body_client_secret)?
    else {
        return Err(invalid_client_response());
    };

    let client_id = parse_client_id(&raw_id).ok_or_else(invalid_client_response)?;

    crate::identity::client_auth::authenticate_client(
        &state.identity,
        realm_id,
        &client_id,
        secret.as_deref(),
    )
    .await
    .map(|()| client_id)
    .map_err(|e| client_auth_refusal(&e))
}

pub(super) fn client_auth_refusal(err: &crate::identity::IdentityError) -> Response {
    match err {
        crate::identity::IdentityError::KdfOverloaded { retry_after } => {
            kdf_shed_json_response(*retry_after)
        }
        _ => credential_unavailable_response(err)
            .map_or_else(invalid_client_response, IntoResponse::into_response),
    }
}

pub(super) fn claimed_client(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Option<ClientId> {
    let mut claimed = body_client_id.unwrap_or_default().to_string();
    backfill_client_id(headers, &mut claimed, assertion_type, assertion);
    parse_client_id(&claimed)
}

pub(super) struct RequestBudget<'a> {
    limiter: &'a TokenRateLimiter,
    realm_id: &'a RealmId,
    client: Option<String>,
    source: String,
}

impl<'a> RequestBudget<'a> {
    pub(super) async fn open(
        state: &AppState,
        limiter: &'a TokenRateLimiter,
        realm_id: &'a RealmId,
        claimed: Option<ClientId>,
        client_ip: &str,
    ) -> Result<Self, Response> {
        let now = state.clock.now().as_micros();
        let source = TokenRateLimiter::anonymous_ip_bucket(client_ip);
        token_rate_limit_outcome(&limiter.check_bucket(realm_id, &source, now))?;
        let mut budget = Self {
            limiter,
            realm_id,
            client: None,
            source,
        };
        let Some(claimed) = claimed else {
            return Ok(budget);
        };
        let client = state.identity.get_client(realm_id, &claimed).await;
        if matches!(client, Ok(Some(client)) if !client.is_public()) {
            let outcome = limiter.check(realm_id, &claimed, now);
            budget.client = Some(claimed.as_uuid().to_string());
            if let Err(refusal) = token_rate_limit_outcome(&outcome) {
                limiter.give_back(realm_id, &budget.source);
                return Err(refusal);
            }
        }
        Ok(budget)
    }

    pub(super) fn settle(mut self, status: StatusCode) {
        if status.is_success() && self.client.take().is_some() {
            self.limiter.give_back(self.realm_id, &self.source);
        }
    }
}

impl Drop for RequestBudget<'_> {
    fn drop(&mut self) {
        if let Some(client) = &self.client {
            self.limiter.give_back(self.realm_id, client);
        }
    }
}

pub(super) async fn verify_endpoint_client_or_assertion(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Result<ClientId, Response> {
    let assertion_type = assertion_type.and_then(non_empty_credential);
    let assertion = assertion.and_then(non_empty_credential);
    if assertion_type.is_some() || assertion.is_some() {
        return verify_assertion_client(
            state,
            realm_id,
            headers,
            body_client_id,
            body_client_secret,
            assertion_type,
            assertion,
        )
        .await;
    }
    verify_endpoint_client(state, realm_id, headers, body_client_id, body_client_secret).await
}

const BASIC_CHALLENGE: (&str, &str) = ("www-authenticate", "Basic realm=\"hearth\"");

pub(super) fn invalid_client_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [BASIC_CHALLENGE],
        Json(serde_json::json!({
            "error": "invalid_client",
            "error_code": crate::protocol::error_codes::INVALID_CLIENT,
        })),
    )
        .into_response()
}

pub(super) async fn verify_introspection_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpIntrospectionBody,
) -> Result<ClientId, Response> {
    let assertion_type = body
        .client_assertion_type
        .as_deref()
        .and_then(non_empty_credential);
    let assertion = body
        .client_assertion
        .as_deref()
        .and_then(non_empty_credential);

    if assertion_type.is_none() && assertion.is_none() {
        let (Some(raw_id), secret) = resolve_client_credentials(
            headers,
            body.client_id.as_deref(),
            body.client_secret.as_deref(),
        )?
        else {
            return Err(invalid_client_response());
        };
        let client_id = raw_id
            .parse::<uuid::Uuid>()
            .map(ClientId::new)
            .map_err(|_| invalid_client_response())?;
        return crate::identity::client_auth::authenticate_confidential_client(
            &state.identity,
            realm_id,
            &client_id,
            secret.as_deref(),
        )
        .await
        .map(|()| client_id)
        .map_err(|e| client_auth_refusal(&e));
    }
    verify_assertion_client(
        state,
        realm_id,
        headers,
        body.client_id.as_deref(),
        body.client_secret.as_deref(),
        assertion_type,
        assertion,
    )
    .await
}

pub(super) async fn verify_revocation_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpRevocationBody,
) -> Result<ClientId, Response> {
    let assertion_type = body
        .client_assertion_type
        .as_deref()
        .and_then(non_empty_credential);
    let assertion = body
        .client_assertion
        .as_deref()
        .and_then(non_empty_credential);
    if assertion_type.is_some() || assertion.is_some() {
        return verify_assertion_client(
            state,
            realm_id,
            headers,
            body.client_id.as_deref(),
            body.client_secret.as_deref(),
            assertion_type,
            assertion,
        )
        .await;
    }

    let client_id = verify_endpoint_client(
        state,
        realm_id,
        headers,
        body.client_id.as_deref(),
        body.client_secret.as_deref(),
    )
    .await?;
    match state.identity.get_client(realm_id, &client_id).await {
        Ok(Some(client)) if client.requires_client_assertion() => Err(invalid_client_response()),
        Ok(_) => Ok(client_id),
        Err(e) => Err(identity_error_to_response(&e).into_response()),
    }
}

fn multiple_auth_methods_response() -> Response {
    invalid_request("more than one client authentication method was used")
}

pub(in crate::protocol::http) async fn response_not_cached(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        axum::http::header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    resp
}

fn basic_challenge(err: &crate::identity::IdentityError, mut resp: Response) -> Response {
    use crate::identity::IdentityError;
    if matches!(
        err,
        IdentityError::InvalidClient
            | IdentityError::InvalidClientSecret
            | IdentityError::InvalidClientAssertion { .. }
    ) {
        let (name, value) = BASIC_CHALLENGE;
        resp.headers_mut()
            .insert(name, axum::http::HeaderValue::from_static(value));
    }
    resp
}

pub(super) fn token_error_response(err: &crate::identity::IdentityError) -> Response {
    use crate::identity::IdentityError;
    let resp = match err {
        IdentityError::KdfOverloaded { .. } | IdentityError::AgentNotReady { .. } => {
            identity_error_response(err)
        }
        _ => token_error_to_response(err).into_response(),
    };
    basic_challenge(err, resp)
}

fn token_error_to_response(
    err: &crate::identity::IdentityError,
) -> (StatusCode, Json<serde_json::Value>) {
    use crate::identity::IdentityError;
    let (status, Json(mut body)) = identity_error_to_response(err);
    if matches!(err, IdentityError::InvalidRedirectUri) {
        body["error_description"] = body["error"].take();
        body["error"] = "invalid_request".into();
    }
    if matches!(
        err,
        IdentityError::MagicLinkTokenInvalid | IdentityError::MfaRequired
    ) {
        body["error_description"] = body["error"].take();
        body["error"] = "invalid_grant".into();
    }
    let body = Json(body);
    match err {
        IdentityError::InvalidDPopProof { .. }
        | IdentityError::DPopProofReplay
        | IdentityError::DPopNonceInvalid
        | IdentityError::MagicLinkTokenInvalid
        | IdentityError::MfaRequired => (StatusCode::BAD_REQUEST, body),
        _ => (status, body),
    }
}

pub(super) fn refresh_error_to_response(err: &crate::identity::IdentityError) -> Response {
    use crate::identity::IdentityError;
    match err {
        IdentityError::InvalidToken | IdentityError::TokenExpired | IdentityError::TokenRevoked => {
            let (_, Json(mut body)) = token_error_to_response(err);
            body["error"] = serde_json::Value::from("invalid_grant");
            (StatusCode::BAD_REQUEST, Json(body)).into_response()
        }
        _ => token_error_response(err),
    }
}

pub(super) const GRANTS_CHECKING_DPOP_BINDING: [&str; 2] = [
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

pub(super) const GRANTS_AUTHENTICATING_CLIENT: [&str; 6] = [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    super::MAGIC_LINK_GRANT_TYPE,
];

pub(super) fn screen_presented_assertion<'a>(
    headers: &HeaderMap,
    body_client_secret: Option<&str>,
    assertion_type: Option<&'a str>,
    assertion: Option<&'a str>,
) -> Result<Option<&'a str>, Response> {
    let presented =
        crate::identity::client_auth::presented_client_assertion(assertion_type, assertion);
    if matches!(presented, Ok(None)) {
        return Ok(None);
    }
    if parse_basic_auth(headers).is_some()
        || body_client_secret.and_then(non_empty_credential).is_some()
    {
        return Err(multiple_auth_methods_response());
    }
    presented.map_err(|_| invalid_client_response())
}

pub(super) async fn verify_assertion_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Result<ClientId, Response> {
    let Some(assertion) =
        screen_presented_assertion(headers, body_client_secret, assertion_type, assertion)?
    else {
        return Err(invalid_client_response());
    };
    let client_id = match body_client_id.and_then(non_empty_credential) {
        Some(raw) => parse_client_id(raw),
        None => crate::identity::client_auth::assertion_named_client(
            Some(crate::identity::client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER),
            Some(assertion),
        ),
    }
    .ok_or_else(invalid_client_response)?;
    state
        .identity
        .verify_client_assertion(realm_id, &client_id, assertion)
        .await
        .map(|()| client_id)
        .map_err(|e| client_auth_refusal(&e))
}

pub(super) fn backfill_client_id(
    headers: &HeaderMap,
    client_id: &mut String,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) {
    if !client_id.trim().is_empty() {
        return;
    }
    if let Some((basic_id, _)) = parse_basic_auth(headers) {
        *client_id = basic_id;
    } else if let Some(named) =
        crate::identity::client_auth::assertion_named_client(assertion_type, assertion)
    {
        *client_id = named.as_uuid().to_string();
    }
}

pub(super) fn non_empty_credential(field: &str) -> Option<&str> {
    let trimmed = field.trim();
    (!trimmed.is_empty()).then_some(field)
}

pub(crate) async fn enforce_confidential_client_auth(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body_client_id: &str,
    body_client_secret: Option<&str>,
    assertion: ClientAssertion<'_>,
) -> Result<(), Response> {
    let body_client_secret = body_client_secret.and_then(non_empty_credential);

    if screen_presented_assertion(
        headers,
        body_client_secret,
        assertion.assertion_type,
        assertion.assertion,
    )?
    .is_some()
    {
        return match assertion.check {
            AssertionCheck::ByEngine => Ok(()),
            AssertionCheck::Here => verify_assertion_client(
                state,
                realm_id,
                headers,
                Some(body_client_id),
                body_client_secret,
                assertion.assertion_type,
                assertion.assertion,
            )
            .await
            .map(|_| ()),
        };
    }

    let basic = parse_basic_auth(headers)
        .map(|(id, secret)| (id, non_empty_credential(&secret).map(str::to_string)));
    if let Some((basic_id, basic_secret)) = &basic {
        let secrets_agree = match basic_secret {
            Some(basic_secret) => body_secret_agrees(body_client_secret, basic_secret),
            None => body_client_secret.is_none(),
        };
        if non_empty_credential(body_client_id).is_some_and(|b| basic_id != b) || !secrets_agree {
            return Err(basic_body_mismatch_response());
        }
    }
    let Some(client_id) = parse_client_id(body_client_id) else {
        return Ok(());
    };
    let client = match state.identity.get_client(realm_id, &client_id).await {
        Ok(c) => c,
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };
    let secret = basic
        .and_then(|(_, s)| s)
        .or_else(|| body_client_secret.map(str::to_string));

    let verified = match secret.as_deref() {
        Some(s) => Some(
            crate::identity::client_auth::authenticate_client(
                &state.identity,
                realm_id,
                &client_id,
                Some(s),
            )
            .await,
        ),
        None => None,
    };

    if let Some(Err(
        e @ (crate::identity::IdentityError::KdfOverloaded { .. }
        | crate::identity::IdentityError::Storage(_)),
    )) = &verified
    {
        return Err(client_auth_refusal(e));
    }
    let Some(client) = client else {
        return Ok(());
    };
    match verified {
        Some(Ok(())) => Ok(()),
        None if client.is_public() => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            [BASIC_CHALLENGE],
            Json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "client authentication failed",
                "error_code": crate::protocol::error_codes::INVALID_CLIENT,
            })),
        )
            .into_response()),
    }
}
