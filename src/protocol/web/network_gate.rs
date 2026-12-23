use std::sync::Arc;

use axum::extract::{MatchedPath, RawPathParams, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;

use crate::core::RealmId;
use crate::identity::ra_token;
use crate::protocol::client_info::{readable_client_ip, PeerAddr};

use super::auth::{cookie_value_from_headers, parse_mfa_pending_cookie, MFA_PENDING_COOKIE};
use super::required_action::forbidden_page;
use super::{realm_resolver, WebState};

pub(super) async fn refuse_denied_networks(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer): PeerAddr,
    route: MatchedPath,
    params: RawPathParams,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let address = readable_client_ip(headers, peer, &state.trusted_proxies);
    if let Some(realm) = realm_of(&state, route.as_str(), &params, headers).await {
        if let Err(e) = state
            .identity
            .check_realm_network_policy(&realm, address.as_deref())
            .await
        {
            tracing::info!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "sign-in page: the realm's network policy refuses this address"
            );
            return forbidden_page();
        }
    }
    next.run(request).await
}

async fn realm_of(
    state: &WebState,
    route: &str,
    params: &RawPathParams,
    headers: &HeaderMap,
) -> Option<RealmId> {
    if route.starts_with("/required-action/") {
        let token = cookie_value_from_headers(headers, ra_token::RA_SESSION_COOKIE)?;
        let realm = ra_token::extract_realm_unchecked(token)?;
        return uuid::Uuid::parse_str(&realm).ok().map(RealmId::new);
    }
    if route.starts_with("/ui/mfa-") {
        let cookie = cookie_value_from_headers(headers, MFA_PENDING_COOKIE)?;
        let pending = parse_mfa_pending_cookie(&state.cookie_secret, cookie, state.clock.now())?;
        return Some(pending.realm_id);
    }
    if route.starts_with("/ui/admin/") {
        return Some(crate::identity::keys::system_realm_id());
    }
    let name = params
        .iter()
        .find_map(|(key, value)| (key == "realm").then_some(value));
    let realm = realm_resolver::resolve(state, name).await.ok()?;
    Some(realm.id().clone())
}
