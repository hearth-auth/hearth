use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::core::FormSecret;

use super::{extract_realm_id, identity_error_response, resolve_realm_by_name, AppState};

mod authorize;
mod client_auth;
mod cors;
mod device;
mod discovery;
mod introspection;
mod registration;
mod token_grants;
mod userinfo;

use token_grants::token_exchange;

use super::{auth, require_app_admin};
use authorize::{authorize, authorize_browser_redirect, pushed_authorization_request};
use client_auth::{
    backfill_client_id, invalid_client_response, parse_basic_auth, refresh_error_to_response,
    resolve_client_credentials, screen_presented_assertion, token_error_response,
    verify_assertion_client, verify_endpoint_client_or_assertion, RequestBudget,
    GRANTS_AUTHENTICATING_CLIENT, GRANTS_CHECKING_DPOP_BINDING,
};
pub(super) use client_auth::{enforce_confidential_client_auth, response_not_cached};
use cors::{apply_cors_to_response, preflight};
use device::device_authorization;
use discovery::{
    jwks, oidc_discovery, protected_resource_metadata, realm_jwks, realm_oidc_discovery,
    realm_protected_resource_metadata,
};
use introspection::{oauth_decide_permission, token_introspection, token_revocation};
pub(super) use registration::{
    admin_client_error, admin_created_client_json, admin_registration_request, parse_trust_level,
};
use registration::{register_client, register_client_dynamic};
use userinfo::{me_permissions, self_list_consents, self_revoke_consent, userinfo};

async fn allow_any_origin(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        axum::http::HeaderValue::from_static("*"),
    );
    response
}

pub(super) fn routes() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    let metadata = axum::Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/realms/{realm}",
            get(realm_protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/realms/{realm}",
            get(realm_oidc_discovery),
        )
        .route(
            "/.well-known/openid-configuration/realms/{realm}",
            get(realm_oidc_discovery),
        )
        .route("/jwks", get(jwks))
        .route("/certs", get(jwks))
        .route("/.well-known/jwks.json", get(jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    axum::Router::new()
        .merge(metadata)
        .merge(endpoints())
        .route("/authorize", get(authorize_browser_redirect))
}

fn endpoints() -> axum::Router<Arc<AppState>> {
    use axum::extract::DefaultBodyLimit;
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/authorize", post(authorize))
        .route(
            "/as/par",
            post(pushed_authorization_request)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route("/token", post(token_exchange).options(preflight))
        .route(
            "/revoke",
            post(token_revocation)
                .options(preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/introspect",
            post(token_introspection)
                .options(preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL)),
        )
        .route(
            "/device_authorization",
            post(device_authorization).options(preflight),
        )
        .route(
            "/register",
            post(register_client_dynamic)
                .options(preflight)
                .route_layer(DefaultBodyLimit::max(super::BODY_LIMIT_SMALL))
                .route_layer(axum::middleware::map_response(allow_any_origin)),
        )
        .route("/userinfo", get(userinfo).post(userinfo).options(preflight))
        .route("/v1/me/permissions", get(me_permissions).options(preflight))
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
        .route_layer(axum::middleware::from_fn(response_not_cached))
}

pub(super) fn admin_routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new().route(
        "/clients",
        axum::routing::post(register_client)
            .route_layer(axum::middleware::from_fn(response_not_cached)),
    )
}

pub(super) fn realm_routes(
    state: &Arc<AppState>,
    admin_routes: axum::Router<Arc<AppState>>,
) -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    let metadata = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(realm_oidc_discovery),
        )
        .route("/.well-known/jwks.json", get(realm_jwks))
        .route_layer(axum::middleware::map_response(allow_any_origin));
    let shared = endpoints()
        .merge(admin_routes)
        .merge(super::mfa::webauthn_routes())
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(state),
            bind_path_realm,
        ));
    axum::Router::new()
        .merge(metadata)
        .merge(shared)
        .route("/authorize", get(authorize_browser_redirect))
}

#[derive(Deserialize)]
struct RealmPath {
    realm_name: String,
}

async fn bind_path_realm(
    State(state): State<Arc<AppState>>,
    Path(RealmPath { realm_name }): Path<RealmPath>,
    mut req: Request,
    next: Next,
) -> Response {
    let realm_id = match resolve_realm_by_name(&state, &realm_name).await {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Ok(realm_header) = HeaderValue::from_str(&realm_id.as_uuid().to_string()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    req.headers_mut().insert("x-realm-id", realm_header);
    next.run(req).await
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

fn invalid_request(description: &str) -> Response {
    refused_body(StatusCode::BAD_REQUEST, description)
}

fn refused_body(status: StatusCode, description: &str) -> Response {
    let status = match status {
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNSUPPORTED_MEDIA_TYPE => status,
        _ => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(serde_json::json!({
            "error": "invalid_request",
            "error_description": description,
            "error_code": crate::protocol::error_codes::INVALID_INPUT,
        })),
    )
        .into_response()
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
                .map_err(|e| refused_body(e.status(), &e.body_text()))?;
            let value = serde_urlencoded::from_bytes::<T>(&bytes)
                .map_err(|e| invalid_request(&e.to_string()))?;
            Ok(JsonOrForm(value))
        } else if !req.headers().contains_key(axum::http::header::CONTENT_TYPE) {
            Err(invalid_request("the request has no Content-Type"))
        } else {
            let Json(value) = Json::<T>::from_request(req, state)
                .await
                .map_err(|e| refused_body(e.status(), &e.body_text()))?;
            Ok(JsonOrForm(value))
        }
    }
}

const MAGIC_LINK_GRANT_TYPE: &str = "urn:hearth:grant-type:magic-link";

struct MagicLinkRedemption<'a> {
    token: &'a str,
    client_id: crate::core::ClientId,
    scope: &'a str,
    dpop_jkt: Option<String>,
}

async fn exchange_magic_link(
    state: &Arc<AppState>,
    realm_id: &crate::core::RealmId,
    link: MagicLinkRedemption<'_>,
    client_ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<crate::identity::TokenPair, crate::identity::IdentityError> {
    state
        .identity
        .check_realm_network_policy(realm_id, client_ip)
        .await?;
    let realm = state.identity.get_realm(realm_id).await?;
    if !realm.is_some_and(|realm| realm.config().allows_auth_method("magic_link")) {
        return Err(crate::identity::IdentityError::MagicLinkTokenInvalid);
    }
    let requested: Vec<String> = link.scope.split_whitespace().map(str::to_string).collect();
    let check_scope = |user_id: crate::core::UserId| {
        let (app, scope) = (&link.client_id, link.scope);
        let named = !requested.is_empty();
        async move {
            if named {
                state
                    .identity
                    .authorization_scopes(realm_id, &user_id, app, scope, None, None)
                    .await?;
            }
            Ok::<_, crate::identity::IdentityError>(())
        }
    };
    if let Ok(Some(user_id)) = state.identity.magic_link_user(realm_id, link.token).await {
        check_scope(user_id).await?;
    }
    let crate::identity::MagicLinkSignIn {
        user_id,
        access_generation,
        ..
    } = state
        .identity
        .redeem_magic_link(realm_id, link.token)
        .await?;
    let user = state
        .identity
        .get_user(realm_id, &user_id)?
        .ok_or(crate::identity::IdentityError::MagicLinkTokenInvalid)?;
    if !user.required_actions().is_empty() {
        return Err(crate::identity::IdentityError::RequiredActionsBlocking {
            actions: user.required_actions().to_vec(),
        });
    }
    if state
        .identity
        .effective_mfa_requirement(realm_id, &user_id, Some(&link.client_id))
        .await?
    {
        return Err(crate::identity::IdentityError::MfaRequired);
    }
    check_scope(user_id.clone()).await?;
    let session = state
        .identity
        .start_session(
            realm_id,
            &user_id,
            access_generation,
            &crate::identity::SessionContext {
                ip_address: client_ip.map(str::to_string),
                user_agent_raw: user_agent.map(str::to_string),
                sign_in: crate::identity::SignInMethod::Inbox,
                ..crate::identity::SessionContext::default()
            },
        )
        .await?;
    let tokens = state
        .identity
        .issue_tokens_with_context(
            realm_id,
            &user_id,
            session.id(),
            &crate::identity::TokenIssuanceContext {
                client_id: Some(link.client_id),
                granted_scopes: requested.into_iter().collect(),
                dpop_jkt: link.dpop_jkt,
                ..Default::default()
            },
        )
        .await?;
    crate::metrics::metrics()
        .tokens_issued_total
        .with_label_values(&[realm_id.as_uuid().to_string().as_str(), "magic_link"])
        .inc();
    Ok(tokens)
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
    #[serde(default)]
    resource: Option<String>,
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
