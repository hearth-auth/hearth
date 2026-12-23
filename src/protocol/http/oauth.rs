use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::core::FormSecret;

use super::{
    check_anonymous_token_rate_limit, check_token_rate_limit, extract_realm_id,
    identity_error_response, identity_error_to_response, proto_to_rest_json, resolve_realm_by_name,
    AppState,
};

mod authorize;
mod client_auth;
mod cors;
mod device;
mod discovery;
mod introspection;
mod registration;
mod token_grants;
mod userinfo;

use token_grants::{realm_token_exchange, token_exchange};

use super::{auth, extract_admin_auth, require_admin_permission};
use authorize::{
    authorize, authorize_browser_redirect, pushed_authorization_request, realm_authorize,
    realm_authorize_browser_redirect, realm_pushed_authorization_request,
};
pub(super) use client_auth::enforce_confidential_client_auth;
use client_auth::{
    backfill_client_id, invalid_client_response, parse_basic_auth, refresh_error_to_response,
    resolve_client_credentials, screen_presented_assertion, token_error_to_response,
    token_response_not_cached, verify_assertion_client, verify_endpoint_client_or_assertion,
    GRANTS_AUTHENTICATING_CLIENT, GRANTS_CHECKING_DPOP_BINDING,
};
use cors::{apply_cors_to_response, realm_token_preflight, token_preflight};
use device::{device_authorization, realm_device_authorization};
use discovery::{
    jwks, oidc_discovery, protected_resource_metadata, realm_jwks, realm_oidc_discovery,
};
use introspection::{
    oauth_decide_permission, realm_token_introspection, realm_token_revocation,
    token_introspection, token_revocation,
};
pub(super) use registration::{
    admin_client_error, admin_created_client_json, admin_registration_request,
};
use registration::{realm_register_client_dynamic, register_client, register_client_dynamic};
use userinfo::{me_permissions, realm_userinfo, self_list_consents, self_revoke_consent, userinfo};

async fn allow_any_origin(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("*"),
    );
    response
}

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    let metadata = axum::Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route("/jwks", get(jwks))
        .route("/certs", get(jwks))
        .route("/.well-known/jwks.json", get(jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    axum::Router::new()
        .merge(metadata)
        .route(
            "/register",
            post(register_client_dynamic)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/authorize",
            get(authorize_browser_redirect).post(authorize),
        )
        .route(
            "/as/par",
            post(pushed_authorization_request)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/token",
            post(token_exchange)
                .options(token_preflight)
                .route_layer(axum::middleware::from_fn(token_response_not_cached)),
        )
        .route(
            "/revoke",
            post(token_revocation)
                .options(token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/introspect",
            post(token_introspection)
                .options(token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/device_authorization",
            post(device_authorization).options(token_preflight),
        )
        .route("/userinfo", get(userinfo).post(userinfo))
        .route("/v1/me/permissions", get(me_permissions))
        .route(
            "/oauth/authorize",
            post(oauth_decide_permission)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route("/oauth/consents", get(self_list_consents))
        .route(
            "/oauth/consents/{client_id}",
            axum::routing::delete(self_revoke_consent),
        )
}

pub(super) fn admin_routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new().route("/clients", axum::routing::post(register_client))
}

pub(super) fn realm_routes() -> axum::Router<Arc<AppState>> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    let metadata = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(realm_oidc_discovery),
        )
        .route("/.well-known/jwks.json", get(realm_jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    axum::Router::new()
        .merge(metadata)
        .route(
            "/authorize",
            get(realm_authorize_browser_redirect).post(realm_authorize),
        )
        .route(
            "/as/par",
            post(realm_pushed_authorization_request)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/token",
            post(realm_token_exchange)
                .options(realm_token_preflight)
                .route_layer(axum::middleware::from_fn(token_response_not_cached)),
        )
        .route(
            "/revoke",
            post(realm_token_revocation)
                .options(realm_token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/introspect",
            post(realm_token_introspection)
                .options(realm_token_preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/device_authorization",
            post(realm_device_authorization).options(realm_token_preflight),
        )
        .route("/userinfo", get(realm_userinfo).post(realm_userinfo))
        .route(
            "/register",
            post(realm_register_client_dynamic)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
}

fn is_form_urlencoded(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        })
}

pub(super) struct JsonOrForm<T>(pub(super) T);

impl<T, S> axum::extract::FromRequest<S> for JsonOrForm<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        if is_form_urlencoded(req.headers()) {
            let bytes = axum::body::Bytes::from_request(req, state)
                .await
                .map_err(axum::response::IntoResponse::into_response)?;
            let value = serde_urlencoded::from_bytes::<T>(&bytes).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": e.to_string(),
                    })),
                )
                    .into_response()
            })?;
            Ok(JsonOrForm(value))
        } else {
            let Json(value) = Json::<T>::from_request(req, state)
                .await
                .map_err(axum::response::IntoResponse::into_response)?;
            Ok(JsonOrForm(value))
        }
    }
}

const MAGIC_LINK_GRANT_TYPE: &str = "urn:hearth:grant-type:magic-link";

async fn exchange_magic_link(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    token: &str,
    client_ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<serde_json::Value, crate::identity::IdentityError> {
    state
        .identity
        .check_realm_network_policy(realm_id, client_ip)
        .await?;
    let crate::identity::MagicLinkSignIn {
        user_id,
        access_generation,
    } = state.identity.redeem_magic_link(realm_id, token).await?;
    let user = state
        .identity
        .get_user(realm_id, &user_id)?
        .ok_or(crate::identity::IdentityError::MagicLinkTokenInvalid)?;
    if !user.required_actions().is_empty() {
        return Err(crate::identity::IdentityError::RequiredActionsBlocking {
            actions: user.required_actions().to_vec(),
        });
    }
    let session = state
        .identity
        .create_session(
            realm_id,
            &user_id,
            &crate::identity::SessionContext {
                ip_address: client_ip.map(str::to_string),
                user_agent_raw: user_agent.map(str::to_string),
                sign_in: crate::identity::SignInMethod::Inbox,
                access_generation: Some(access_generation),
                ..crate::identity::SessionContext::default()
            },
        )
        .await?;
    let tokens = state
        .identity
        .issue_tokens(realm_id, &user_id, session.id())
        .await?;
    crate::metrics::metrics()
        .tokens_issued_total
        .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "magic_link"])
        .inc();
    Ok(serde_json::json!({
        "access_token": tokens.access_token(),
        "refresh_token": tokens.refresh_token(),
        "token_type": "Bearer",
        "expires_in": 900,
    }))
}

#[derive(Deserialize)]
struct HttpTokenRequest {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    grant_type: Option<String>,
    #[serde(default)]
    code: Option<FormSecret>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<FormSecret>,
    #[serde(default)]
    refresh_token: Option<FormSecret>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    device_code: Option<FormSecret>,
    #[serde(default)]
    assertion: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
    #[serde(default)]
    token: Option<FormSecret>,
    #[serde(default)]
    subject_token: Option<FormSecret>,
    #[serde(default)]
    subject_token_type: Option<String>,
    #[serde(default)]
    actor_token: Option<FormSecret>,
    #[serde(default)]
    actor_token_type: Option<String>,
    #[serde(default)]
    requested_token_type: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    audience: Option<String>,
}

impl std::fmt::Debug for HttpTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTokenRequest")
            .field("client_id", &self.client_id)
            .field("grant_type", &self.grant_type)
            .field("code", &self.code)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &self.code_verifier)
            .field("refresh_token", &self.refresh_token)
            .field("client_secret", &self.client_secret)
            .field("scope", &self.scope)
            .field("device_code", &self.device_code)
            .field("assertion", &self.assertion)
            .field("client_assertion_type", &self.client_assertion_type)
            .field("client_assertion", &self.client_assertion)
            .field("token", &self.token)
            .field("subject_token", &self.subject_token)
            .field("subject_token_type", &self.subject_token_type)
            .field("actor_token", &self.actor_token)
            .field("actor_token_type", &self.actor_token_type)
            .field("requested_token_type", &self.requested_token_type)
            .field("resource", &self.resource)
            .field("audience", &self.audience)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct HttpRevocationBody {
    token: FormSecret,
    #[serde(default)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

#[derive(Debug, Deserialize)]
struct HttpDeviceAuthorizationBody {
    #[serde(default, alias = "clientId")]
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default, alias = "clientSecret")]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

#[derive(Debug, Deserialize)]
struct HttpIntrospectionBody {
    token: FormSecret,
    #[serde(default)]
    token_type_hint: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<FormSecret>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<FormSecret>,
}

#[derive(Clone, Copy)]
pub(super) struct ClientAssertion<'a> {
    pub(super) assertion_type: Option<&'a str>,
    pub(super) assertion: Option<&'a str>,
    pub(super) check: AssertionCheck,
}

#[cfg(test)]
impl ClientAssertion<'_> {
    pub(super) const NONE: Self = ClientAssertion {
        assertion_type: None,
        assertion: None,
        check: AssertionCheck::Here,
    };
}

#[derive(Clone, Copy)]
pub(super) enum AssertionCheck {
    ByEngine,
    Here,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod secret_field_tests;
