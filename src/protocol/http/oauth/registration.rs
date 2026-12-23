use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::audit::CreateAuditEvent;
use crate::core::RealmId;
use crate::protocol::proto::identity::v1 as pb;

use super::super::{
    extract_bearer_token, extract_realm_id, identity_error_to_response, proto_to_rest_json,
    resolve_realm_by_name, validate_user_token_with_dpop, AppState,
};

#[derive(Default)]
struct RegistrationExtras {
    jwks: Option<String>,
    jwks_uri: Option<String>,
    dpop_bound_access_tokens: bool,
    token_endpoint_auth_method: Option<String>,
}

fn split_registration_body(
    raw: serde_json::Value,
) -> Result<(pb::RegisterClientRequest, RegistrationExtras), String> {
    let serde_json::Value::Object(mut map) = raw else {
        return Err("the registration body must be a JSON object".to_string());
    };
    let optional_string = |value: Option<serde_json::Value>, field: &str| match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("{field} must be a string")),
    };
    let jwks = match map.remove("jwks") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(object @ serde_json::Value::Object(_)) => Some(object.to_string()),
        Some(_) => return Err("jwks must be a JSON Web Key Set object".to_string()),
    };
    let jwks_uri = optional_string(map.remove("jwks_uri"), "jwks_uri")?;
    let dpop_bound_access_tokens = match map.remove("dpop_bound_access_tokens") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => return Err("dpop_bound_access_tokens must be a boolean".to_string()),
    };
    let token_endpoint_auth_method = optional_string(
        map.remove("token_endpoint_auth_method"),
        "token_endpoint_auth_method",
    )?;
    if let Some(types) = map.remove("response_types") {
        let only_code = types
            .as_array()
            .is_some_and(|t| t.iter().all(|v| v.as_str() == Some("code")));
        if !only_code {
            return Err("response_types must be [\"code\"]".to_string());
        }
    }
    let body: pb::RegisterClientRequest = serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| format!("invalid registration metadata: {e}"))?;
    Ok((
        body,
        RegistrationExtras {
            jwks,
            jwks_uri,
            dpop_bound_access_tokens,
            token_endpoint_auth_method,
        },
    ))
}

pub(crate) fn parse_trust_level(
    name: &str,
) -> Result<crate::identity::ClientTrustLevel, (StatusCode, Json<serde_json::Value>)> {
    match name {
        "first_party" | "CLIENT_TRUST_LEVEL_FIRST_PARTY" => {
            Ok(crate::identity::ClientTrustLevel::FirstParty)
        }
        "third_party" | "CLIENT_TRUST_LEVEL_THIRD_PARTY" => {
            Ok(crate::identity::ClientTrustLevel::ThirdParty)
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_request",
                "error_description": "trust_level must be first_party or third_party"
            })),
        )),
    }
}

pub(crate) fn admin_registration_request(
    raw: serde_json::Value,
) -> Result<crate::identity::RegisterClientRequest, Response> {
    let unprocessable = |description: &str| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"error": description})),
        )
            .into_response()
    };
    let mut raw = raw;
    let trust_level = match raw.as_object_mut().and_then(|m| m.remove("trust_level")) {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => {
            let name = match value.as_u64() {
                Some(1) => "third_party",
                Some(2) => "first_party",
                _ => value.as_str().unwrap_or_default(),
            };
            Some(parse_trust_level(name).map_err(IntoResponse::into_response)?)
        }
    };
    let require_pkce = match raw.as_object_mut().and_then(|m| m.remove("require_pkce")) {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => return Err(unprocessable("require_pkce must be a boolean")),
    };
    let (body, extras) =
        split_registration_body(raw).map_err(|description| unprocessable(&description))?;
    if body.client_secret.is_some() {
        return Err(unprocessable(
            "client_secret must not be supplied: set token_endpoint_auth_method to \
             client_secret_basic or client_secret_post and Hearth returns a generated \
             secret once",
        ));
    }
    let mut request = crate::identity::RegisterClientRequest::from(body);
    request.jwks = extras.jwks;
    request.jwks_uri = extras.jwks_uri;
    request.dpop_bound_access_tokens = extras.dpop_bound_access_tokens;
    request.require_pkce = require_pkce;
    if let Some(trust_level) = trust_level {
        request.trust_level = trust_level;
    }
    request
        .apply_token_endpoint_auth_method(extras.token_endpoint_auth_method.as_deref())
        .map_err(|e| match e {
            crate::identity::IdentityError::InvalidInput { reason } => unprocessable(&reason),
            e => identity_error_to_response(&e).into_response(),
        })?;
    Ok(request)
}

pub(crate) fn admin_created_client_json(
    client: &crate::identity::OAuthClient,
    request: &crate::identity::RegisterClientRequest,
) -> serde_json::Value {
    proto_to_rest_json(&crate::protocol::client_admin::created_client_record(
        client, request,
    ))
}

pub(crate) fn admin_client_error(err: &crate::identity::IdentityError) -> Response {
    identity_error_to_response(err).into_response()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DcrAuthMethod {
    SecretBasic,
    SecretPost,
    PrivateKeyJwt,
    None,
}

impl DcrAuthMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretBasic => "client_secret_basic",
            Self::SecretPost => "client_secret_post",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::None => "none",
        }
    }

    fn mints_secret(self) -> bool {
        matches!(self, Self::SecretBasic | Self::SecretPost)
    }
}

fn resolve_dcr_auth_method(
    extras: &RegistrationExtras,
    default: DcrAuthMethod,
) -> Result<DcrAuthMethod, Response> {
    if extras.jwks.is_some() && extras.jwks_uri.is_some() {
        return Err(dcr_invalid_metadata(
            "jwks and jwks_uri must not both be present",
        ));
    }
    if let Some(jwks) = extras.jwks.as_deref() {
        if let Err(reason) = crate::identity::validate_client_jwks(jwks) {
            return Err(dcr_invalid_metadata(&format!("invalid jwks: {reason}")));
        }
    }
    let method = match extras.token_endpoint_auth_method.as_deref() {
        None if extras.jwks.is_some() => DcrAuthMethod::PrivateKeyJwt,
        None => default,
        Some("client_secret_basic") => DcrAuthMethod::SecretBasic,
        Some("client_secret_post") => DcrAuthMethod::SecretPost,
        Some("private_key_jwt") => DcrAuthMethod::PrivateKeyJwt,
        Some("none") => DcrAuthMethod::None,
        Some(_) => {
            return Err(dcr_invalid_metadata(
                "token_endpoint_auth_method must be client_secret_basic, client_secret_post, \
                 private_key_jwt or none",
            ))
        }
    };
    if method == DcrAuthMethod::PrivateKeyJwt && extras.jwks.is_none() {
        return Err(dcr_invalid_metadata(
            "private_key_jwt requires the client's public keys inline in jwks; \
             jwks_uri is not fetched",
        ));
    }
    Ok(method)
}

fn dcr_engine_refusal(err: &crate::identity::IdentityError) -> Response {
    match err {
        crate::identity::IdentityError::InvalidInput { reason } => dcr_invalid_metadata(reason),
        _ => identity_error_to_response(err).into_response(),
    }
}

pub(super) async fn register_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let auth = match super::extract_admin_auth(&headers, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = super::require_admin_permission(&auth, "hearth.clients.admin") {
        return e.into_response();
    }

    let request = match admin_registration_request(body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) = super::require_app_admin(&auth, request.trust_level) {
        return e.into_response();
    }

    match state
        .identity
        .register_client(&auth.realm_id, &request)
        .await
    {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: auth.realm_id.clone(),
                    actor: auth.user_id.as_uuid().to_string(),
                    action: crate::audit::AuditAction::ClientRegistered,
                    resource_type: "client".to_string(),
                    resource_id: client.client_id().as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "clients_api"}),
                    )),
                },
            );
            (
                StatusCode::CREATED,
                Json(admin_created_client_json(&client, &request)),
            )
                .into_response()
        }
        Err(e) => admin_client_error(&e),
    }
}

#[derive(Debug, Serialize)]
struct DcrResponse {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<u64>,
    token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    dpop_bound_access_tokens: bool,
    client_id_issued_at: i64,
    id_token_signed_response_alg: String,
}

const DCR_UNSUPPORTED_ID_TOKEN_ALG: &str = "id_token_signed_response_alg must be RS256 or EdDSA";

fn resolve_dcr_id_token_alg(requested: Option<&str>) -> Result<String, &'static str> {
    use crate::identity::IdTokenSigningAlg;
    let alg = match requested {
        None => IdTokenSigningAlg::Rs256,
        Some(alg) => IdTokenSigningAlg::parse(alg).map_err(|_| DCR_UNSUPPORTED_ID_TOKEN_ALG)?,
    };
    Ok(alg.as_str().to_string())
}

const DCR_INITIAL_ACCESS_PERMISSION: &str = "hearth.clients.admin";

async fn require_dcr_initial_access(
    state: &AppState,
    realm_id: &RealmId,
    claims: &crate::identity::TokenClaims,
) -> Result<(), Response> {
    let permissions =
        crate::protocol::admin_auth::realm_wide_permissions(state.rbac.as_ref(), realm_id, claims)
            .map_err(|e| super::auth::rbac_error_to_response(&e).into_response())?;
    if permissions
        .iter()
        .any(|p| p == "hearth.admin" || p == DCR_INITIAL_ACCESS_PERMISSION)
        && crate::protocol::admin_auth::token_client_may_administer(
            &state.identity,
            realm_id,
            claims,
        )
        .await
        .map_err(|e| super::auth::identity_error_to_response(&e).into_response())?
    {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "insufficient_scope",
            "error_description": "the initial access token must carry the hearth.clients.admin permission"
        })),
    )
        .into_response())
}

async fn authorize_dynamic_registration(
    state: &AppState,
    realm_id: &RealmId,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let realm = match state.identity.get_realm(realm_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm not found"})),
            )
                .into_response());
        }
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };

    let dcr_policy = realm.config().dcr_policy.clone().unwrap_or_default();

    match dcr_policy {
        crate::identity::DcrPolicy::Disabled => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "dynamic client registration is disabled for this realm"})),
            )
                .into_response());
        }
        crate::identity::DcrPolicy::Open => {
            tracing::warn!(
                realm_id = %realm_id.as_uuid(),
                "Open DCR policy allows unauthenticated client registration; \
                 consider switching to `authenticated` mode"
            );
        }
        crate::identity::DcrPolicy::Authenticated => {
            let token = match extract_bearer_token(headers) {
                Ok(t) => t,
                Err((status, body)) => return Err((status, body).into_response()),
            };
            let htu = match super::auth::issuer(&state.identity).await {
                Ok(issuer) => format!("{issuer}{}", uri.path()),
                Err(response) => return Err(response),
            };
            let claims = match validate_user_token_with_dpop(
                headers,
                state,
                realm_id,
                &token,
                method.as_str(),
                &htu,
            )
            .await
            {
                Ok(claims) => claims,
                Err(unavailable) if unavailable.0 == StatusCode::SERVICE_UNAVAILABLE => {
                    return Err(unavailable.into_response());
                }
                Err(_) => {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "unauthorized",
                            "error_description": "a valid bearer token is required to register clients in this realm"
                        })),
                    )
                        .into_response());
                }
            };
            require_dcr_initial_access(state, realm_id, &claims).await?;
        }
    }
    Ok(())
}

pub(super) async fn register_client_dynamic(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match extract_realm_id(&headers) {
        Ok(t) => t,
        Err(e) => return e.into_response(),
    };

    if let Err(resp) =
        authorize_dynamic_registration(&state, &realm_id, &method, &uri, &headers).await
    {
        return resp;
    }

    let (body, extras) = match split_registration_body(body) {
        Ok(split) => split,
        Err(description) => return dcr_invalid_metadata(&description),
    };
    let auth_method = match resolve_dcr_auth_method(&extras, DcrAuthMethod::SecretBasic) {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    let grant_types_omitted = body.grant_types.is_empty();
    let mut request = crate::identity::RegisterClientRequest::from(body);
    if grant_types_omitted {
        request.grant_types = vec![crate::identity::oidc::GRANT_AUTHORIZATION_CODE.to_string()];
    }
    request.client_secret = None;
    request.trust_level = crate::identity::ClientTrustLevel::ThirdParty;
    request.jwks = extras.jwks.clone();
    request.jwks_uri = extras.jwks_uri.clone();
    request.dpop_bound_access_tokens = extras.dpop_bound_access_tokens;

    match resolve_dcr_id_token_alg(request.id_token_signed_response_alg.as_deref()) {
        Ok(alg) => request.id_token_signed_response_alg = Some(alg),
        Err(description) => return dcr_invalid_metadata(description),
    }

    let generated_secret = if auth_method.mints_secret() {
        let generated = crate::identity::GeneratedClientSecret::generate();
        let exposed = generated.expose().to_string();
        request.generated_client_secret = Some(generated);
        Some(exposed)
    } else {
        None
    };

    request.trust_level = crate::identity::ClientTrustLevel::ThirdParty;
    request.require_consent = true;

    let base_slug = request.client_name.to_lowercase().replace(' ', "-");
    let slug = generate_unique_slug(state.clone(), &realm_id, &base_slug).await;
    request.slug = Some(slug);

    match state.identity.register_client(&realm_id, &request).await {
        Ok(client) => {
            crate::protocol::audit_log::record(
                state.audit.as_ref(),
                &CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: "anonymous".to_string(),
                    action: crate::audit::AuditAction::ClientRegistered,
                    resource_type: "client".to_string(),
                    resource_id: client.client_id().as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({"via": "dynamic_registration"}),
                    )),
                },
            );

            let response = DcrResponse {
                client_id: client.client_id().as_uuid().to_string(),
                client_secret_expires_at: generated_secret.as_ref().map(|_| 0),
                client_secret: generated_secret,
                client_name: client.client_name().to_string(),
                redirect_uris: client.redirect_uris().to_vec(),
                grant_types: client.grant_types().to_vec(),
                token_endpoint_auth_method: auth_method.as_str().to_string(),
                jwks: client.jwks().and_then(|j| serde_json::from_str(j).ok()),
                dpop_bound_access_tokens: client.dpop_bound_access_tokens(),
                client_id_issued_at: client.created_at().as_micros() / 1_000_000,
                id_token_signed_response_alg: client
                    .id_token_signed_response_alg()
                    .as_str()
                    .to_string(),
            };

            (
                StatusCode::CREATED,
                Json(serde_json::to_value(response).unwrap_or_default()),
            )
                .into_response()
        }
        Err(e) => dcr_engine_refusal(&e),
    }
}

async fn generate_unique_slug(state: Arc<AppState>, realm_id: &RealmId, base: &str) -> String {
    for _ in 0..5 {
        let suffix = uuid::Uuid::new_v4().to_string();
        let candidate = format!("{base}-{}", &suffix[..8]);

        match state
            .identity
            .list_clients(
                realm_id,
                &crate::core::PageRequest::new(0, crate::core::MAX_PAGE_LIMIT),
            )
            .await
        {
            Ok(page) => {
                let collision = page.items.iter().any(|c| c.slug() == candidate);
                if !collision {
                    return candidate;
                }
            }
            Err(_) => {
                return candidate;
            }
        }
    }

    let suffix = uuid::Uuid::new_v4().to_string();
    format!("{base}-{}", &suffix[..8])
}

fn dcr_invalid_metadata(description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_client_metadata",
            "error_description": description,
        })),
    )
        .into_response()
}

pub(super) async fn realm_register_client_dynamic(
    State(state): State<Arc<AppState>>,
    Path(realm_name): Path<String>,
    method: axum::http::Method,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(e) => return e,
    };
    if let Err(resp) =
        authorize_dynamic_registration(&state, &realm_id, &method, &uri, &headers).await
    {
        return resp;
    }
    let mut body = body;
    let extras = match realm_dcr_extras(&mut body) {
        Ok(extras) => extras,
        Err(resp) => return resp,
    };
    let auth_method = match resolve_dcr_auth_method(&extras, DcrAuthMethod::None) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let generated = auth_method
        .mints_secret()
        .then(crate::identity::GeneratedClientSecret::generate);
    let generated_secret = generated.as_ref().map(|g| g.expose().to_string());
    let client_name = body
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("Dynamic Client")
        .to_string();
    let redirect_uris: Vec<String> = body
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let grant_types = match requested_dcr_grant_types(&state, &body).await {
        Ok(grant_types) => grant_types,
        Err(resp) => return resp,
    };
    let requested_id_token_alg = match body.get("id_token_signed_response_alg") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(alg)) => Some(alg.as_str()),
        Some(_) => return dcr_invalid_metadata(DCR_UNSUPPORTED_ID_TOKEN_ALG),
    };
    let id_token_signed_response_alg = match resolve_dcr_id_token_alg(requested_id_token_alg) {
        Ok(alg) => alg,
        Err(description) => return dcr_invalid_metadata(description),
    };
    let base_slug = client_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let slug = generate_unique_slug(state.clone(), &realm_id, &base_slug).await;
    let request = crate::identity::RegisterClientRequest {
        client_name,
        redirect_uris,
        cors_origins: Vec::new(),
        client_secret: None,
        generated_client_secret: generated,
        grant_types,
        require_consent: true,
        client_logo_url: None,
        slug: Some(slug),
        trust_level: crate::identity::ClientTrustLevel::ThirdParty,
        declared_scopes: vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
        ],
        consent_spans_orgs: false,
        access_token_authorization: crate::identity::AccessTokenAuthorization::Embedded,
        jwks: extras.jwks.clone(),
        jwks_uri: extras.jwks_uri.clone(),
        id_token_signed_response_alg: Some(id_token_signed_response_alg),
        dpop_bound_access_tokens: extras.dpop_bound_access_tokens,
        mfa_required: None,
        require_pkce: true,
    };
    match state.identity.register_client(&realm_id, &request).await {
        Ok(client) => realm_dcr_response(&client, auth_method, generated_secret),
        Err(e) => dcr_engine_refusal(&e),
    }
}

fn realm_dcr_extras(body: &mut serde_json::Value) -> Result<RegistrationExtras, Response> {
    let mut keys_only = serde_json::Map::new();
    if let serde_json::Value::Object(map) = body {
        for field in [
            "jwks",
            "jwks_uri",
            "token_endpoint_auth_method",
            "dpop_bound_access_tokens",
        ] {
            if let Some(v) = map.remove(field) {
                keys_only.insert(field.to_string(), v);
            }
        }
    }
    match split_registration_body(serde_json::Value::Object(keys_only)) {
        Ok((_, extras)) => Ok(extras),
        Err(description) => Err(dcr_invalid_metadata(&description)),
    }
}

async fn requested_dcr_grant_types(
    state: &AppState,
    body: &serde_json::Value,
) -> Result<Vec<String>, Response> {
    match body.get("grant_types") {
        None | Some(serde_json::Value::Null) => Ok(vec!["authorization_code".to_string()]),
        Some(serde_json::Value::Array(items)) => {
            let supported = match state.identity.oidc_discovery().await {
                Ok(discovery) => discovery.grant_types_supported,
                Err(e) => return Err(identity_error_to_response(&e).into_response()),
            };
            let mut requested = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(dcr_invalid_metadata("grant_types entries must be strings"));
                };
                if !supported.iter().any(|s| s == name) {
                    return Err(dcr_invalid_metadata(&format!(
                        "grant_type '{name}' is not supported by this authorization server"
                    )));
                }
                if !requested.iter().any(|g: &String| g == name) {
                    requested.push(name.to_string());
                }
            }
            if requested.is_empty() {
                return Err(dcr_invalid_metadata("grant_types must not be empty"));
            }
            Ok(requested)
        }
        Some(_) => Err(dcr_invalid_metadata(
            "grant_types must be an array of strings",
        )),
    }
}

fn realm_dcr_response(
    client: &crate::identity::OAuthClient,
    auth_method: DcrAuthMethod,
    generated_secret: Option<String>,
) -> Response {
    let mut resp = serde_json::json!({
        "client_id": client.client_id().as_uuid().to_string(),
        "client_name": client.client_name(),
        "redirect_uris": client.redirect_uris(),
        "grant_types": client.grant_types(),
        "id_token_signed_response_alg": client.id_token_signed_response_alg().as_str(),
        "token_endpoint_auth_method": auth_method.as_str(),
    });
    if let Some(secret) = generated_secret {
        resp["client_secret"] = serde_json::json!(secret);
        resp["client_secret_expires_at"] = serde_json::json!(0);
    }
    if client.dpop_bound_access_tokens() {
        resp["dpop_bound_access_tokens"] = serde_json::json!(true);
    }
    if let Some(jwks) = client
        .jwks()
        .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
    {
        resp["jwks"] = jwks;
    }
    (StatusCode::CREATED, Json(resp)).into_response()
}
