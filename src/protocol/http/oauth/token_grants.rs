use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::core::{ClientId, RealmId};
use crate::identity::client_metadata::parse_client_id;
use crate::identity::{ClientTrustLevel, JwtBearerRequest};
use crate::protocol::client_info::{extract_client_ip, readable_client_ip, PeerAddr};
use crate::protocol::convert::oauth::{
    proto_client_creds_to_domain, proto_token_exchange_to_domain,
};
use crate::protocol::proto::identity::v1 as pb;

use super::{
    apply_cors_to_response, backfill_client_id, client_auth::client_auth_refusal,
    enforce_confidential_client_auth, exchange_magic_link, extract_realm_id,
    identity_error_response, invalid_client_response, invalid_request, parse_basic_auth,
    refresh_error_to_response, resolve_client_credentials, screen_presented_assertion,
    token_error_response, verify_assertion_client, verify_endpoint_client_or_assertion, AppState,
    AssertionCheck, ClientAssertion, HttpTokenRequest, JsonOrForm, MagicLinkRedemption,
    RequestBudget, GRANTS_AUTHENTICATING_CLIENT, GRANTS_CHECKING_DPOP_BINDING,
    MAGIC_LINK_GRANT_TYPE,
};

type GrantOutcome = Result<Response, Response>;

struct GrantContext<'a> {
    state: &'a Arc<AppState>,
    realm_id: &'a RealmId,
    headers: &'a HeaderMap,
    sign_in_address: Option<&'a str>,
    assertion_presented: bool,
    dpop_jkt: Option<String>,
    dpop_jti: Option<String>,
}

pub(super) async fn token_exchange(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    JsonOrForm(mut body): JsonOrForm<HttpTokenRequest>,
) -> Response {
    let now_secs = state.clock.now().as_secs();
    let realm_id = match extract_realm_id(&headers) {
        Ok(id) => id,
        Err(e) => return with_dpop_nonce(e.into_response(), &state.dpop.current_nonce(now_secs)),
    };
    backfill_client_id(
        &headers,
        &mut body.client_id,
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    );
    let client_id = parse_client_id(&body.client_id);

    let source = extract_client_ip(&headers, peer_addr, &state.trusted_proxies);
    let limiter = &state.token_rate_limiter;
    let mut resp =
        match RequestBudget::open(&state, limiter, &realm_id, client_id.clone(), &source).await {
            Ok(budget) => {
                let address = readable_client_ip(&headers, peer_addr, &state.trusted_proxies);
                let (Ok(resp) | Err(resp)) = run_grant(
                    &state,
                    &realm_id,
                    uri.path(),
                    &headers,
                    body,
                    address.as_deref(),
                )
                .await;
                budget.settle(resp.status());
                resp
            }
            Err(resp) => resp,
        };

    if let Some(client_id) = client_id {
        apply_cors_to_response(&mut resp, &state, &realm_id, &client_id, &headers).await;
    }
    let nonce = current_token_dpop_nonce(&state, &realm_id, now_secs).await;
    with_dpop_nonce(resp, &nonce)
}

pub(super) fn with_dpop_nonce(mut resp: Response, nonce: &str) -> Response {
    if let Ok(val) = axum::http::HeaderValue::from_str(nonce) {
        resp.headers_mut().insert("DPoP-Nonce", val);
    }
    resp
}

async fn run_grant(
    state: &Arc<AppState>,
    realm_id: &RealmId,
    path: &str,
    headers: &HeaderMap,
    body: HttpTokenRequest,
    sign_in_address: Option<&str>,
) -> GrantOutcome {
    let assertion_presented = screen_token_client(state, realm_id, headers, &body).await?;
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    let now_secs = state.clock.now().as_secs();
    let (dpop_jkt, dpop_jti) =
        token_endpoint_dpop(state, realm_id, path, headers, grant_type, now_secs)
            .await?
            .map_or((None, None), |(jkt, jti)| (Some(jkt), jti));

    let ctx = GrantContext {
        state,
        realm_id,
        headers,
        sign_in_address,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
    };
    match grant_type {
        "authorization_code" => authorization_code_grant(ctx, body).await,
        "refresh_token" => refresh_token_grant(ctx, body).await,
        "client_credentials" => client_credentials_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:device_code" => device_code_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => jwt_bearer_grant(ctx, body).await,
        "urn:ietf:params:oauth:grant-type:token-exchange" => token_exchange_grant(ctx, body).await,
        MAGIC_LINK_GRANT_TYPE => magic_link_grant(ctx, body).await,
        _ => Ok(unsupported_grant_type_response()),
    }
}

async fn screen_token_client(
    state: &AppState,
    realm_id: &RealmId,
    headers: &HeaderMap,
    body: &HttpTokenRequest,
) -> Result<bool, Response> {
    let assertion_presented = match screen_presented_assertion(
        headers,
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    ) {
        Ok(presented) => presented.is_some(),
        Err(resp) => return Err(resp),
    };
    let grant_type = body.grant_type.as_deref().unwrap_or("authorization_code");

    if assertion_presented && !GRANTS_AUTHENTICATING_CLIENT.contains(&grant_type) {
        verify_assertion_client(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await?;
    }
    Ok(assertion_presented)
}

pub(super) async fn proven_dpop_key(
    state: &AppState,
    realm_id: &RealmId,
    path: &str,
    headers: &HeaderMap,
    now_secs: i64,
) -> Result<Option<crate::identity::dpop::ValidatedDPopProof>, Response> {
    let refuse = |e| token_error_response(&e);
    let Some(proof) = super::super::auth::dpop_proof(headers).map_err(refuse)? else {
        return Ok(None);
    };
    let issuer = super::super::auth::issuer(&state.identity).await?;
    let htu = format!("{issuer}{path}");
    let validated =
        crate::identity::dpop::validate_dpop_proof(proof, "POST", &htu, now_secs, None, None)
            .map_err(refuse)?;
    if !dpop_nonce_is_valid(state, realm_id, validated.nonce.as_deref(), now_secs).await {
        return Err(refuse(
            crate::identity::error::IdentityError::DPopNonceInvalid,
        ));
    }
    Ok(Some(validated))
}

async fn token_endpoint_dpop(
    state: &AppState,
    realm_id: &RealmId,
    path: &str,
    headers: &HeaderMap,
    grant_type: &str,
    now_secs: i64,
) -> Result<Option<(String, Option<String>)>, Response> {
    let Some(validated) = proven_dpop_key(state, realm_id, path, headers, now_secs).await? else {
        return Ok(None);
    };
    let engine_jti = dpop_engine_jti(state, realm_id, grant_type, validated.jti, now_secs).await?;
    Ok(Some((validated.jkt, engine_jti)))
}

async fn dpop_nonce_is_valid(
    state: &AppState,
    realm_id: &RealmId,
    nonce: Option<&str>,
    now_secs: i64,
) -> bool {
    match nonce {
        None => false,
        Some(n) => state
            .identity
            .get_realm_dpop_nonce_secret(realm_id)
            .await
            .ok()
            .map_or_else(
                || state.dpop.is_valid_nonce(n, now_secs),
                |s| crate::identity::dpop::is_valid_dpop_nonce(&s, n, now_secs),
            ),
    }
}

async fn dpop_engine_jti(
    state: &AppState,
    realm_id: &RealmId,
    grant_type: &str,
    jti: String,
    now_secs: i64,
) -> Result<Option<String>, Response> {
    if GRANTS_CHECKING_DPOP_BINDING.contains(&grant_type) {
        return Ok(Some(jti));
    }
    if let Err(e) = state
        .identity
        .check_and_record_dpop_jti(realm_id, &jti, now_secs)
        .await
    {
        return Err(token_error_response(&e));
    }
    Ok(None)
}

pub(super) async fn current_token_dpop_nonce(
    state: &AppState,
    realm_id: &RealmId,
    now_secs: i64,
) -> String {
    state
        .identity
        .get_realm_dpop_nonce_secret(realm_id)
        .await
        .ok()
        .map_or_else(
            || state.dpop.current_nonce(now_secs),
            |s| crate::identity::dpop::current_dpop_nonce(&s, now_secs),
        )
}

fn unsupported_grant_type_response() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "unsupported_grant_type",
            "error_code": crate::protocol::error_codes::UNSUPPORTED_GRANT_TYPE,
        })),
    )
        .into_response()
}

async fn authorization_code_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::ByEngine,
        },
    )
    .await?;

    let (Some(code), Some(redirect_uri)) = (body.code, body.redirect_uri) else {
        return Err(invalid_request(
            "code and redirect_uri required for authorization_code grant",
        ));
    };

    let proto_req = pb::TokenExchangeRequest {
        client_id: body.client_id,
        code: code.expose().to_string(),
        redirect_uri,
        code_verifier: body.code_verifier.as_deref().map(str::to_string),
    };

    let Ok(mut request) = proto_token_exchange_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt = dpop_jkt.clone();
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

    Ok(
        match state
            .identity
            .exchange_authorization_code(realm_id, &request)
            .await
        {
            Ok(response) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[
                        realm_id.as_uuid().to_string().as_str(),
                        "authorization_code",
                    ])
                    .inc();
                TokenResponse::answer(
                    response.access_token(),
                    response.id_token(),
                    response.refresh_token(),
                )
            }
            Err(e) => token_error_response(&e),
        },
    )
}

async fn refresh_token_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        assertion_presented,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let Some(refresh_token) = body.refresh_token else {
        return Err(invalid_request(
            "refresh_token required for refresh_token grant",
        ));
    };

    let authenticated_client_id = if parse_basic_auth(headers).is_some()
        || !body.client_id.trim().is_empty()
        || assertion_presented
    {
        match verify_endpoint_client_or_assertion(
            state,
            realm_id,
            headers,
            Some(body.client_id.as_str()),
            body.client_secret.as_deref(),
            body.client_assertion_type.as_deref(),
            body.client_assertion.as_deref(),
        )
        .await
        {
            Ok(cid) => Some(cid),
            Err(resp) => return Err(resp),
        }
    } else {
        None
    };

    let refresh_bind = crate::identity::RefreshBindContext {
        authenticated_client_id,
        dpop_jti,
    };

    Ok(
        match state
            .identity
            .refresh_tokens_for_resource(
                realm_id,
                &refresh_token,
                dpop_jkt.as_deref(),
                Some(&refresh_bind),
                body.resource.as_deref(),
                body.scope.as_deref(),
            )
            .await
        {
            Ok(tokens) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "refresh_token"])
                    .inc();
                TokenResponse::answer(tokens.access_token(), "", tokens.refresh_token())
            }
            Err(e) => refresh_error_to_response(&e),
        },
    )
}

#[derive(serde::Serialize)]
struct TokenResponse<'a> {
    access_token: &'a str,
    token_type: &'static str,
    expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "str::is_empty")]
    id_token: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    refresh_token: &'a str,
}

impl TokenResponse<'_> {
    fn answer(access_token: &str, id_token: &str, refresh_token: &str) -> Response {
        let claims = match crate::identity::tokens::decode_claims_unverified(access_token) {
            Ok(claims) => claims,
            Err(e) => return identity_error_response(&e),
        };
        let body = TokenResponse {
            access_token,
            token_type: if claims.cnf.is_some() {
                "DPoP"
            } else {
                "Bearer"
            },
            expires_in: claims.exp - claims.iat,
            scope: claims.scope.filter(|scope| !scope.is_empty()),
            id_token,
            refresh_token,
        };
        (StatusCode::OK, Json(body)).into_response()
    }
}

async fn client_credentials_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    let (cc_client_id, cc_client_secret) = match resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(resp) => return Err(resp),
    };
    let proto_req = pb::ClientCredentialsRequest {
        client_id: cc_client_id.unwrap_or_default(),
        client_secret: cc_client_secret.unwrap_or_default(),
        scope: body.scope,
    };

    let Ok(mut request) = proto_client_creds_to_domain(&proto_req) else {
        return Err(invalid_client_response());
    };
    request.resource.clone_from(&body.resource);
    request.dpop_jkt.clone_from(&dpop_jkt);
    request.client_assertion_type = body.client_assertion_type;
    request.client_assertion = body.client_assertion.as_deref().map(str::to_string);

    let realm_str = realm_id.as_uuid().to_string();
    Ok(
        match crate::identity::client_auth::client_credentials_token(
            &state.identity,
            realm_id,
            request,
        )
        .await
        {
            Ok(response) => {
                crate::metrics::metrics().count_sign_in(realm_id, "success");
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_str.as_str(), "client_credentials"])
                    .inc();
                TokenResponse::answer(response.access_token(), "", "")
            }
            Err(e) => {
                crate::metrics::metrics().count_sign_in(realm_id, "failure");
                token_error_response(&e)
            }
        },
    )
}

async fn device_code_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    enforce_confidential_client_auth(
        state,
        realm_id,
        headers,
        &body.client_id,
        body.client_secret.as_deref(),
        ClientAssertion {
            assertion_type: body.client_assertion_type.as_deref(),
            assertion: body.client_assertion.as_deref(),
            check: AssertionCheck::Here,
        },
    )
    .await?;

    let Some(device_code) = body.device_code else {
        return Err(invalid_request(
            "device_code required for device_code grant",
        ));
    };

    let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return Err(invalid_client_response()),
    };

    Ok(
        match state
            .identity
            .poll_device_token(
                realm_id,
                &device_code,
                &oauth_client_id,
                dpop_jkt.as_deref(),
                body.resource.as_deref(),
            )
            .await
        {
            Ok(response) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[
                        realm_id.as_uuid().to_string().as_str(),
                        "urn:ietf:params:oauth:grant-type:device_code",
                    ])
                    .inc();
                TokenResponse::answer(
                    response.access_token(),
                    response.id_token(),
                    response.refresh_token(),
                )
            }
            Err(e) => token_error_response(&e),
        },
    )
}

async fn jwt_bearer_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        ..
    } = ctx;
    let Some(assertion) = body.assertion else {
        return Err(invalid_request("assertion required for jwt-bearer grant"));
    };
    let oauth_client_id = match body.client_id.parse::<uuid::Uuid>() {
        Ok(u) => ClientId::new(u),
        Err(_) => return Err(invalid_client_response()),
    };
    let (_, presented) = resolve_client_credentials(
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
    )?;
    if presented.is_some() {
        crate::identity::client_auth::authenticate_client(
            &state.identity,
            realm_id,
            &oauth_client_id,
            presented.as_deref(),
        )
        .await
        .map_err(|e| client_auth_refusal(&e))?;
    }
    let request = JwtBearerRequest {
        client_id: oauth_client_id,
        assertion: assertion.expose().to_string(),
        scope: body.scope,
        resource: body.resource,
        dpop_jkt: dpop_jkt.clone(),
    };
    Ok(
        match state.identity.jwt_bearer_token(realm_id, &request).await {
            Ok(response) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "jwt_bearer"])
                    .inc();
                TokenResponse::answer(response.access_token(), "", "")
            }
            Err(e) => token_error_response(&e),
        },
    )
}

async fn token_exchange_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    let GrantContext {
        state,
        realm_id,
        headers,
        dpop_jkt,
        dpop_jti,
        ..
    } = ctx;
    let authenticated_client_id = match verify_endpoint_client_or_assertion(
        state,
        realm_id,
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    )
    .await
    {
        Ok(id) => id,
        Err(resp) => return Err(resp),
    };

    let Some(subject_token) = body.subject_token else {
        return Err(invalid_request(
            "subject_token is required for token-exchange grant",
        ));
    };
    let Some(subject_token_type) = body.subject_token_type else {
        return Err(invalid_request(
            "subject_token_type is required for token-exchange grant",
        ));
    };
    let request = crate::identity::Rfc8693Request {
        client_id: authenticated_client_id,
        subject_token: subject_token.expose().to_string(),
        subject_token_type,
        actor_token: body.actor_token.as_deref().map(str::to_string),
        actor_token_type: body.actor_token_type,
        requested_token_type: body.requested_token_type,
        scope: body.scope,
        resource: body.resource,
        audience: body.audience,
        dpop_jkt: dpop_jkt.clone(),
        dpop_jti,
    };
    Ok(
        match state
            .identity
            .rfc8693_token_exchange(realm_id, &request)
            .await
        {
            Ok(resp) => {
                crate::metrics::metrics()
                    .tokens_issued_total
                    .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "token_exchange"])
                    .inc();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": resp.access_token,
                        "issued_token_type": resp.issued_token_type,
                        "token_type": resp.token_type,
                        "expires_in": resp.expires_in,
                        "scope": resp.scope,
                    })),
                )
                    .into_response()
            }
            Err(e) => token_error_response(&e),
        },
    )
}

async fn magic_link_grant(ctx: GrantContext<'_>, body: HttpTokenRequest) -> GrantOutcome {
    use crate::identity::IdentityError;
    let GrantContext {
        state,
        realm_id,
        headers,
        sign_in_address,
        dpop_jkt,
        ..
    } = ctx;
    let client_id = verify_endpoint_client_or_assertion(
        state,
        realm_id,
        headers,
        Some(body.client_id.as_str()),
        body.client_secret.as_deref(),
        body.client_assertion_type.as_deref(),
        body.client_assertion.as_deref(),
    )
    .await?;
    let client = state
        .identity
        .get_client(realm_id, &client_id)
        .await
        .map_err(|e| token_error_response(&e))?
        .ok_or_else(invalid_client_response)?;
    if client.trust_level() == ClientTrustLevel::ThirdParty || client.is_agent() {
        return Err(token_error_response(&IdentityError::UnsupportedGrantType));
    }
    if client.dpop_bound_access_tokens() && dpop_jkt.is_none() {
        return Err(token_error_response(&IdentityError::InvalidDPopProof {
            reason: "this client requires DPoP-bound tokens; send a DPoP proof".to_string(),
        }));
    }
    let Some(link_token) = body.token.as_deref() else {
        return Err(invalid_request(
            "token is required for the magic-link grant",
        ));
    };
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let link = MagicLinkRedemption {
        token: link_token,
        client_id,
        scope: body.scope.as_deref().unwrap_or_default(),
        dpop_jkt,
    };
    exchange_magic_link(state, realm_id, link, sign_in_address, user_agent)
        .await
        .map(|tokens| {
            let refresh_token = if client.allows_refresh_token() {
                tokens.refresh_token()
            } else {
                ""
            };
            TokenResponse::answer(tokens.access_token(), "", refresh_token)
        })
        .map_err(|e| token_error_response(&e))
}
