use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::audit::CreateAuditEvent;
use crate::core::RealmId;
use crate::protocol::proto::identity::v1 as pb;

use super::super::admin::gate::{Admin, ClientsAdmin};
use super::super::{
    extract_access_token, extract_realm_id, identity_error_to_response, proto_to_rest_json,
    validate_user_token_with_dpop, AppState,
};
use super::refused_body;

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
    if let Some(serde_json::Value::String(mode)) = raw.get_mut("access_token_authorization") {
        mode.make_ascii_uppercase();
    }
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
    metadata: &DynamicRegistration,
    jwks: Option<&str>,
) -> Result<DcrAuthMethod, Response> {
    if jwks.is_some() && metadata.jwks_uri.is_some() {
        return Err(dcr_invalid_metadata(
            "jwks and jwks_uri must not both be present",
        ));
    }
    if let Some(jwks) = jwks {
        if let Err(reason) = crate::identity::validate_client_jwks(jwks) {
            return Err(dcr_invalid_metadata(&format!("invalid jwks: {reason}")));
        }
    }
    let method = match metadata.token_endpoint_auth_method.as_deref() {
        None if jwks.is_some() => DcrAuthMethod::PrivateKeyJwt,
        None => DcrAuthMethod::SecretBasic,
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
    if method == DcrAuthMethod::PrivateKeyJwt && jwks.is_none() {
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
    Admin { auth, .. }: Admin<ClientsAdmin>,
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let request = match admin_registration_request(body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) = super::require_app_admin(&auth, request.trust_level) {
        return e.into_response();
    }

    match auth
        .identity(&state)
        .register_client(&auth.realm_id, &request)
        .await
    {
        Ok(client) => (
            StatusCode::CREATED,
            Json(admin_created_client_json(&client, &request)),
        )
            .into_response(),
        Err(e) => admin_client_error(&e),
    }
}

#[derive(Deserialize)]
pub(super) struct DynamicRegistration {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
    id_token_signed_response_alg: Option<String>,
    jwks: Option<serde_json::Value>,
    jwks_uri: Option<String>,
    dpop_bound_access_tokens: Option<bool>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    #[serde(flatten)]
    other: HashMap<String, Option<IgnoredAny>>,
}

fn dcr_jwks(jwks: Option<serde_json::Value>) -> Result<Option<String>, Response> {
    match jwks {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(object @ serde_json::Value::Object(_)) => Ok(Some(object.to_string())),
        Some(_) => Err(dcr_invalid_metadata(
            "jwks must be a JSON Web Key Set object",
        )),
    }
}

const ADMIN_REGISTERED_GRANTS: [&str; 3] = [
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

const ADMIN_ONLY_METADATA: [&str; 8] = [
    "access_token_authorization",
    "consent_spans_orgs",
    "cors_origins",
    "declared_scopes",
    "mfa_required",
    "require_consent",
    "require_pkce",
    "trust_level",
];

async fn dcr_grant_types(
    state: &AppState,
    requested: Option<Vec<String>>,
) -> Result<Vec<String>, Response> {
    let Some(requested) = requested else {
        return Ok(vec![
            crate::identity::oidc::GRANT_AUTHORIZATION_CODE.to_string()
        ]);
    };
    if requested.is_empty() {
        return Err(dcr_invalid_metadata("grant_types must not be empty"));
    }
    let supported = match state.identity.oidc_discovery().await {
        Ok(discovery) => discovery.grant_types_supported,
        Err(e) => return Err(identity_error_to_response(&e).into_response()),
    };
    let mut grant_types = Vec::new();
    for name in requested {
        if !supported.contains(&name) {
            return Err(dcr_invalid_metadata(&format!(
                "grant_type '{name}' is not supported by this authorization server"
            )));
        }
        if ADMIN_REGISTERED_GRANTS.contains(&name.as_str()) {
            return Err(dcr_invalid_metadata(&format!(
                "grant_type '{name}' needs a client that an administrator registers"
            )));
        }
        if !grant_types.contains(&name) {
            grant_types.push(name);
        }
    }
    Ok(grant_types)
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frontchannel_logout_uri: Option<String>,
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
            .map_err(|e| super::auth::unread_rights_response(&e).into_response())?;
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
                Json(serde_json::json!({
                    "error": "dynamic client registration is disabled for this realm",
                    "error_code": crate::protocol::error_codes::FORBIDDEN,
                })),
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
            let token = match extract_access_token(headers) {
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
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Result<Json<DynamicRegistration>, JsonRejection>,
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

    let metadata = match body {
        Ok(Json(metadata)) => metadata,
        Err(JsonRejection::JsonDataError(e)) => {
            return dcr_invalid_metadata(&format!(
                "invalid registration metadata: {}",
                std::error::Error::source(&e).map_or_else(|| e.body_text(), ToString::to_string)
            ));
        }
        Err(rejection) => return refused_body(rejection.status(), &rejection.body_text()),
    };
    if let Some(field) = ADMIN_ONLY_METADATA
        .iter()
        .find(|field| metadata.other.contains_key(**field))
    {
        return dcr_invalid_metadata(&format!("{field} is set by an administrator"));
    }
    let (auth_method, request) = match dcr_client_request(&state, &realm_id, metadata).await {
        Ok(request) => request,
        Err(resp) => return resp,
    };
    let generated_secret = request
        .generated_client_secret
        .as_ref()
        .map(|generated| generated.expose().to_string());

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
                post_logout_redirect_uris: client.post_logout_redirect_uris().to_vec(),
                backchannel_logout_uri: client.backchannel_logout_uri().map(str::to_string),
                frontchannel_logout_uri: client.frontchannel_logout_uri().map(str::to_string),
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

async fn dcr_client_request(
    state: &Arc<AppState>,
    realm_id: &RealmId,
    mut metadata: DynamicRegistration,
) -> Result<(DcrAuthMethod, crate::identity::RegisterClientRequest), Response> {
    let only_code = metadata
        .response_types
        .iter()
        .flatten()
        .all(|response_type| response_type == "code");
    if !only_code {
        return Err(dcr_invalid_metadata("response_types must be [\"code\"]"));
    }
    let jwks = dcr_jwks(metadata.jwks.take())?;
    let auth_method = resolve_dcr_auth_method(&metadata, jwks.as_deref())?;
    let id_token_signed_response_alg =
        resolve_dcr_id_token_alg(metadata.id_token_signed_response_alg.as_deref())
            .map_err(dcr_invalid_metadata)?;
    let grant_types = dcr_grant_types(state, metadata.grant_types).await?;
    let client_name = metadata
        .client_name
        .unwrap_or_else(|| "Dynamic Client".to_string());
    let base_slug = client_name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect::<String>();
    let slug = generate_unique_slug(Arc::clone(state), realm_id, &base_slug).await;
    let request = crate::identity::RegisterClientRequest {
        client_name,
        cors_origins: crate::identity::client_metadata::web_origins(&metadata.redirect_uris),
        redirect_uris: metadata.redirect_uris,
        generated_client_secret: auth_method
            .mints_secret()
            .then(crate::identity::GeneratedClientSecret::generate),
        grant_types,
        require_consent: true,
        slug: Some(slug),
        trust_level: crate::identity::ClientTrustLevel::ThirdParty,
        jwks,
        jwks_uri: metadata.jwks_uri,
        id_token_signed_response_alg: Some(id_token_signed_response_alg),
        dpop_bound_access_tokens: metadata.dpop_bound_access_tokens.unwrap_or_default(),
        post_logout_redirect_uris: metadata.post_logout_redirect_uris,
        backchannel_logout_uri: metadata.backchannel_logout_uri,
        frontchannel_logout_uri: metadata.frontchannel_logout_uri,
        ..crate::identity::RegisterClientRequest::default()
    };
    Ok((auth_method, request))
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
            "error_code": crate::protocol::error_codes::INVALID_INPUT,
        })),
    )
        .into_response()
}
