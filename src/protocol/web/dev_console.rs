use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Router;

use crate::core::{RealmId, UserId};
use crate::identity::{MfaProof, SessionContext};
use crate::protocol::client_info::{build_session_context, PeerAddr};
use crate::protocol::dev_accounts::{self, DevAccounts};

use super::auth::{issue_auth_cookies, revoke_prior_session_cookie, IssuedCookies};
use super::handlers::append_cookie;
use super::templates::render;
use super::WebState;

struct AccountView {
    key: &'static str,
    title: &'static str,
    email: &'static str,
    password: &'static str,
    realm_id: String,
    login_url: String,
    totp_secret: String,
    totp_code: String,
    totp_qr_svg: String,
    access_token: String,
}

#[derive(Template)]
#[template(path = "dev/console.html")]
struct ConsoleTemplate {
    accounts: Vec<AccountView>,
    seconds_left: u64,
    error: Option<String>,
}

pub(super) fn routes() -> Router<Arc<WebState>> {
    Router::new()
        .route("/dev", axum::routing::get(console))
        .route("/dev/codes", axum::routing::get(codes))
        .route("/dev/credentials", axum::routing::get(credentials))
        .route("/dev/sign-in/{account}", axum::routing::post(sign_in))
        .route_layer(axum::middleware::from_fn(
            crate::protocol::http::dev_loopback_only,
        ))
}

fn seconds_left(now: u64) -> u64 {
    30 - now % 30
}

fn account_target(accounts: &DevAccounts, key: &str) -> Option<(RealmId, UserId)> {
    match key {
        "console" => Some((
            crate::identity::keys::system_realm_id(),
            accounts.system_admin.clone(),
        )),
        "realm" => Some((accounts.realm_id.clone(), accounts.realm_admin.clone())),
        _ => None,
    }
}

async fn start_session(
    state: &WebState,
    realm_id: &RealmId,
    user_id: &UserId,
    ctx: &SessionContext,
) -> Result<crate::identity::Session, crate::identity::IdentityError> {
    let access_generation = state.identity.access_generation(realm_id, user_id)?;
    state
        .identity
        .start_session(realm_id, user_id, access_generation, ctx)
        .await
}

async fn token_pair(
    state: &WebState,
    realm_id: &RealmId,
    user_id: &UserId,
    client: &SessionContext,
) -> (String, String) {
    let ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..client.clone()
    };
    let tokens = match start_session(state, realm_id, user_id, &ctx).await {
        Ok(session) => {
            state
                .identity
                .issue_tokens(realm_id, user_id, session.id())
                .await
        }
        Err(e) => Err(e),
    };
    tokens.map_or_else(
        |e| {
            tracing::warn!(error = %e, "dev console: token issuance failed");
            (String::new(), String::new())
        },
        |tokens| {
            (
                tokens.access_token().to_string(),
                tokens.refresh_token().to_string(),
            )
        },
    )
}

async fn totp_secret(state: &WebState, realm_id: &RealmId, user_id: &UserId) -> String {
    state
        .identity
        .dev_totp_secret(realm_id, user_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "dev console: TOTP secret lookup failed");
            None
        })
        .unwrap_or_default()
}

async fn account_view(
    state: &WebState,
    key: &'static str,
    accounts: &DevAccounts,
    now: u64,
    client: &SessionContext,
) -> Option<AccountView> {
    let (realm_id, user_id) = account_target(accounts, key)?;
    let (title, email, password, login_url) = if key == "console" {
        (
            "Admin console",
            dev_accounts::SYSTEM_ADMIN_EMAIL,
            dev_accounts::SYSTEM_ADMIN_PASSWORD,
            "/ui/admin/login".to_string(),
        )
    } else {
        (
            "Realm admin (dev-realm)",
            dev_accounts::DEV_REALM_ADMIN_EMAIL,
            dev_accounts::DEV_REALM_ADMIN_PASSWORD,
            format!("/ui/realms/{}/login", dev_accounts::DEV_REALM_NAME),
        )
    };
    let totp_secret = totp_secret(state, &realm_id, &user_id).await;
    let totp_code = crate::identity::totp::code_at(&totp_secret, now).unwrap_or_default();
    let totp_qr_svg = if totp_secret.is_empty() {
        String::new()
    } else {
        super::account::generate_qr_svg(&crate::identity::totp::generate_provisioning_uri(
            &totp_secret,
            email,
            "Hearth (dev)",
        ))
    };
    Some(AccountView {
        key,
        title,
        email,
        password,
        realm_id: realm_id.as_uuid().to_string(),
        login_url,
        totp_secret,
        totp_code,
        totp_qr_svg,
        access_token: token_pair(state, &realm_id, &user_id, client).await.0,
    })
}

async fn console(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let client = build_session_context(&headers, peer, &state.trusted_proxies);
    let now = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    let (accounts, error) =
        match dev_accounts::ensure(&state.identity, state.rbac.as_ref(), state.clock.now()).await {
            Ok(accounts) => {
                let mut views = Vec::with_capacity(2);
                for key in ["console", "realm"] {
                    if let Some(view) = account_view(&state, key, &accounts, now, &client).await {
                        views.push(view);
                    }
                }
                (views, None)
            }
            Err(e) => {
                tracing::warn!(error = %e, "dev console: account setup failed");
                (
                    Vec::new(),
                    Some(format!(
                        "The dev accounts could not be set up: {e}. If this data directory \
                         predates the current code, run `make dev-reset` and reload."
                    )),
                )
            }
        };
    let mut response = render(&ConsoleTemplate {
        accounts,
        seconds_left: seconds_left(now),
        error,
    });
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn codes(State(state): State<Arc<WebState>>) -> Response {
    let now = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();
    let Ok(accounts) =
        dev_accounts::ensure(&state.identity, state.rbac.as_ref(), state.clock.now()).await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut current = [String::new(), String::new()];
    for (slot, key) in current.iter_mut().zip(["console", "realm"]) {
        if let Some((realm, user)) = account_target(&accounts, key) {
            let secret = state
                .identity
                .dev_totp_secret(&realm, &user)
                .await
                .ok()
                .flatten();
            *slot = secret
                .and_then(|secret| crate::identity::totp::code_at(&secret, now))
                .unwrap_or_default();
        }
    }
    let [console_code, realm_code] = current;
    let mut response = axum::Json(serde_json::json!({
        "console": console_code,
        "realm": realm_code,
        "seconds_left": seconds_left(now),
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn credentials(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let client = build_session_context(&headers, peer, &state.trusted_proxies);
    let accounts =
        match dev_accounts::ensure(&state.identity, state.rbac.as_ref(), state.clock.now()).await {
            Ok(accounts) => accounts,
            Err(e) => {
                tracing::warn!(error = %e, "dev console: account setup failed");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
    let system = crate::identity::keys::system_realm_id();
    let (access_token, refresh_token) =
        token_pair(&state, &accounts.realm_id, &accounts.realm_admin, &client).await;
    let (system_access_token, _) =
        token_pair(&state, &system, &accounts.system_admin, &client).await;
    let mut response = axum::Json(serde_json::json!({
        "realm_id": accounts.realm_id.as_uuid().to_string(),
        "user_id": accounts.realm_admin.as_uuid().to_string(),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "admin_password": dev_accounts::SYSTEM_ADMIN_PASSWORD,
        "system_access_token": system_access_token,
        "system_realm_id": system.as_uuid().to_string(),
        "totp_secret": totp_secret(&state, &accounts.realm_id, &accounts.realm_admin).await,
        "admin_totp_secret": totp_secret(&state, &system, &accounts.system_admin).await,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    origin == format!("http://{host}") || origin == format!("https://{host}")
}

async fn sign_in(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer): PeerAddr,
    Path(account): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let accounts =
        match dev_accounts::ensure(&state.identity, state.rbac.as_ref(), state.clock.now()).await {
            Ok(accounts) => accounts,
            Err(e) => {
                tracing::warn!(error = %e, "dev console: account setup failed");
                return Redirect::to("/dev").into_response();
            }
        };
    let Some((realm_id, user_id)) = account_target(&accounts, &account) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut ctx = build_session_context(&headers, peer, &state.trusted_proxies);
    ctx.mfa_proof = MfaProof::Proved;
    revoke_prior_session_cookie(&state.identity, &headers, &state.cookie_secret).await;
    let session = match start_session(&state, &realm_id, &user_id, &ctx).await {
        Ok(session) => session,
        Err(e) => {
            tracing::warn!(error = %e, "dev console: session creation failed");
            return Redirect::to("/dev").into_response();
        }
    };
    let secure = state.is_secure_request(&headers);
    let IssuedCookies {
        session_cookie,
        csrf_cookie,
    } = issue_auth_cookies(&state.cookie_secret, &realm_id, session.id(), secure);
    state.set_current_realm(realm_id.clone());

    let target = if account == "console" {
        "/ui/admin"
    } else {
        "/ui"
    };
    let mut response = Redirect::to(target).into_response();
    append_cookie(&mut response, &session_cookie);
    append_cookie(&mut response, &csrf_cookie);
    append_cookie(
        &mut response,
        &super::auth::last_realm_cookie(
            &super::auth::last_realm_value(&state.identity, &realm_id).await,
            secure,
        ),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cross_site_origin_is_refused() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:8420".parse().expect("header"));
        assert!(same_origin(&h), "no Origin: not a browser form post");
        h.insert(
            header::ORIGIN,
            "http://127.0.0.1:8420".parse().expect("header"),
        );
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            "https://evil.example".parse().expect("header"),
        );
        assert!(!same_origin(&h));
        h.remove(header::HOST);
        h.insert(
            header::ORIGIN,
            "http://127.0.0.1:8420".parse().expect("header"),
        );
        assert!(
            !same_origin(&h),
            "an Origin with no Host to match is refused"
        );
    }

    #[test]
    fn the_step_countdown_runs_from_30_to_1() {
        assert_eq!(seconds_left(60), 30);
        assert_eq!(seconds_left(61), 29);
        assert_eq!(seconds_left(89), 1);
    }
}
