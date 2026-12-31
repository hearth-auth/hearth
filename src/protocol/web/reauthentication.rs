use std::sync::Arc;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::core::{RealmId, Timestamp};
use crate::identity::{ResponseMode, SignInMethod};

use super::auth::{cookie_secret_bytes, login_url_for_realm, CookieSecret, UiSession};
use super::authorize_gate::{refuse_if_silent, AuthorizeParams};
use super::oauth_consent::{authorization_error_redirect, ErrorReturn};
use super::{handlers_common, WebState};

pub(super) const MARKER_PARAM: &str = "hearth_reauth";

pub(super) const MARKER_TTL_SECS: i64 = 600;

const SET_UP_PARAM: &str = "hearth_set_up";

const BURN_PREFIX: &str = "reauth:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SignInFreshness {
    pub prompt_login: bool,
    pub max_age: Option<i64>,
}

impl SignInFreshness {
    pub(super) fn parse(prompt: &str, max_age: Option<&str>) -> Result<Self, ()> {
        let max_age = match max_age.map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => Some(v.parse::<u32>().map_err(|_| ())?.into()),
        };
        Ok(Self {
            prompt_login: prompt
                .split_whitespace()
                .any(|p| p == "login" || p == "select_account"),
            max_age,
        })
    }

    fn needs_sign_in(self, authenticated_at: Timestamp, now: Timestamp) -> bool {
        self.prompt_login
            || self.max_age.is_some_and(|secs| {
                now.as_micros().saturating_sub(authenticated_at.as_micros())
                    > secs.saturating_mul(1_000_000)
            })
    }
}

pub(super) fn demanded_by(return_to: &str) -> Option<i64> {
    let (path, query) = return_to.split_once('?')?;
    if !path.ends_with("/oauth/authorize") {
        return None;
    }
    let (mut prompt, mut max_age) = (String::new(), None);
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        match name.as_ref() {
            "prompt" => prompt = value.into_owned(),
            "max_age" => max_age = Some(value.into_owned()),
            _ => {}
        }
    }
    let demand = SignInFreshness::parse(&prompt, max_age.as_deref()).ok()?;
    if demand.prompt_login {
        Some(0)
    } else {
        demand.max_age
    }
}

pub(super) fn for_set_up(raw_query: &str) -> String {
    let mut query = form_urlencoded::Serializer::new(raw_query.to_string());
    if !names_set_up(raw_query) {
        query.append_pair(SET_UP_PARAM, "1");
    }
    query.finish()
}

pub(super) fn waits_for_set_up(return_to: &str) -> bool {
    return_to
        .split_once('?')
        .is_some_and(|(path, query)| path.ends_with("/oauth/authorize") && names_set_up(query))
}

fn names_set_up(query: &str) -> bool {
    form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == SET_UP_PARAM)
}

async fn proven_at(state: &WebState, realm: &RealmId, session: &UiSession) -> Timestamp {
    let never = Timestamp::from_micros(0);
    let provider = match session.sign_in {
        SignInMethod::Federated => return never,
        SignInMethod::FederatedBy(provider) => provider,
        _ => return session.authenticated_at,
    };
    let Some(at) = provider.authenticated_at() else {
        return never;
    };
    let connector = state.identity.get_idp(realm, &provider.connector()).await;
    let leeway = connector.ok().flatten().map_or(0, |idp| idp.leeway_seconds);
    at.add_micros(i64::from(leeway) * 1_000_000)
        .min(session.authenticated_at)
}

pub(super) async fn reauthentication_gate(
    state: &Arc<WebState>,
    realm: &RealmId,
    session: &UiSession,
    params: &AuthorizeParams,
    freshness: SignInFreshness,
    raw_query: &str,
    now: Timestamp,
) -> Option<Response> {
    if freshness.max_age.is_none() && !freshness.prompt_login {
        return None;
    }
    let proven_at = proven_at(state, realm, session).await;
    if !freshness.needs_sign_in(proven_at, now) {
        return None;
    }
    let (binding, marker) = split_marker(raw_query);
    if let Some(marker) = marker {
        match admit_marker(state, realm, proven_at, &binding, &marker, now).await {
            Ok(true) => return None,
            Ok(false) => {}
            Err(()) => return Some(handlers_common::server_error()),
        }
    }
    if let Some(refusal) = refuse_if_silent(
        state,
        realm,
        &session.user_id,
        params,
        "login_required",
        "the request needs a new sign-in",
    )
    .await
    {
        return Some(refusal);
    }
    Some(sign_in_redirect(state, realm, raw_query, now).await)
}

pub(super) fn plain_query(params: &AuthorizeParams, max_age: Option<&str>) -> String {
    let client_id = params.client_id.as_uuid().to_string();
    let method = params.code_challenge_method.as_ref().map(|_| "S256");
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            [
                ("client_id", Some(client_id.as_str())),
                ("response_type", Some("code")),
                ("redirect_uri", Some(params.redirect_uri.as_str())),
                ("scope", Some(params.scope.as_str())),
                ("state", Some(params.state.as_str())),
                ("code_challenge", params.code_challenge.as_deref()),
                ("code_challenge_method", method),
                ("nonce", params.nonce.as_deref()),
                ("prompt", Some(params.prompt.as_str())),
                ("max_age", max_age),
                ("login_hint", params.login_hint.as_deref()),
                (
                    "response_mode",
                    params.response_mode.as_ref().map(ResponseMode::as_str),
                ),
                ("resource", params.resource.as_deref()),
                ("organization", params.organization.as_deref()),
                ("dpop_jkt", params.dpop_jkt.as_deref()),
            ]
            .into_iter()
            .filter_map(|(name, value)| Some((name, value.filter(|v| !v.is_empty())?))),
        )
        .finish()
}

fn split_marker(raw_query: &str) -> (String, Option<String>) {
    let mut marker = None;
    let mut rest = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form_urlencoded::parse(raw_query.as_bytes()) {
        if k == MARKER_PARAM {
            marker = Some(v.into_owned());
        } else {
            rest.append_pair(&k, &v);
        }
    }
    (rest.finish(), marker)
}

fn marker_mac(
    secret: &CookieSecret,
    realm: &RealmId,
    nonce: &str,
    issued: i64,
    binding: &str,
) -> Option<String> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(cookie_secret_bytes(secret)).ok()?;
    mac.update(b"hearth-reauth|");
    mac.update(realm.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(nonce.as_bytes());
    mac.update(b"|");
    mac.update(issued.to_string().as_bytes());
    mac.update(b"|");
    mac.update(binding.as_bytes());
    Some(BASE64URL_NOPAD.encode(&mac.finalize().into_bytes()))
}

fn issue_marker(
    secret: &CookieSecret,
    realm: &RealmId,
    binding: &str,
    now: Timestamp,
) -> Option<String> {
    let nonce = crate::core::random_secret_hex();
    let issued = now.as_micros();
    let mac = marker_mac(secret, realm, &nonce, issued, binding)?;
    Some(format!("{nonce}.{issued}.{mac}"))
}

async fn admit_marker(
    state: &Arc<WebState>,
    realm: &RealmId,
    proven_at: Timestamp,
    binding: &str,
    marker: &str,
    now: Timestamp,
) -> Result<bool, ()> {
    let mut parts = marker.splitn(3, '.');
    let (Some(nonce), Some(issued), Some(mac)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(false);
    };
    let Ok(issued) = issued.parse::<i64>() else {
        return Ok(false);
    };
    if nonce.len() != 32 || HEXLOWER.decode(nonce.as_bytes()).is_err() {
        return Ok(false);
    }
    let expected = marker_mac(&state.cookie_secret, realm, nonce, issued, binding).ok_or(())?;
    if !bool::from(expected.as_bytes().ct_eq(mac.as_bytes())) {
        return Ok(false);
    }
    let expires = issued.saturating_add(MARKER_TTL_SECS * 1_000_000);
    if now.as_micros() > expires || issued > now.as_micros() {
        return Ok(false);
    }
    if proven_at.as_micros() < issued {
        return Ok(false);
    }
    let expires_secs = u64::try_from(expires / 1_000_000).unwrap_or(0);
    match state
        .identity
        .redeem_mfa_nonce(realm, &format!("{BURN_PREFIX}{nonce}"), expires_secs)
        .await
    {
        Ok(first_use) => Ok(first_use),
        Err(e) => {
            tracing::warn!(error = %e, "authorize: burning a sign-in marker failed");
            Err(())
        }
    }
}

pub(super) async fn sign_in_redirect(
    state: &Arc<WebState>,
    realm: &RealmId,
    raw_query: &str,
    now: Timestamp,
) -> Response {
    let (binding, _) = split_marker(raw_query);
    let realm_name = match state.identity.get_realm(realm).await {
        Ok(Some(r)) => r.name().to_string(),
        Ok(None) => return handlers_common::not_found("Realm not found"),
        Err(e) => {
            tracing::warn!(error = %e, "authorize: realm lookup failed before a forced sign-in");
            return handlers_common::server_error();
        }
    };
    let Some(marker) = issue_marker(&state.cookie_secret, realm, &binding, now) else {
        tracing::warn!("authorize: the re-authentication marker MAC failed");
        return handlers_common::server_error();
    };
    let login_hint = form_urlencoded::parse(raw_query.as_bytes())
        .find(|(name, value)| name == "login_hint" && !value.is_empty())
        .map(|(_, value)| value);
    let mut resume = form_urlencoded::Serializer::new(binding);
    resume.append_pair(MARKER_PARAM, &marker);
    let return_to = format!(
        "/ui/realms/{realm_name}/oauth/authorize?{}",
        resume.finish()
    );
    let location = format!(
        "{}?{}",
        login_url_for_realm(Some(&realm_name)),
        form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", &return_to)
            .extend_pairs(login_hint.map(|hint| ("login_hint", hint)))
            .finish()
    );
    let Ok(location) = HeaderValue::try_from(location) else {
        return handlers_common::bad_request("invalid authorization request");
    };
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response()
}

pub(super) async fn invalid_max_age(
    state: &Arc<WebState>,
    realm: &RealmId,
    params: &AuthorizeParams,
) -> Response {
    authorization_error_redirect(
        state,
        realm,
        &ErrorReturn {
            redirect_uri: &params.redirect_uri,
            state: &params.state,
            response_mode: params.response_mode.as_ref(),
        },
        "invalid_request",
        "max_age must be a non-negative integer",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_micros(secs * 1_000_000)
    }

    #[test]
    fn prompt_login_always_needs_a_sign_in() {
        let f = SignInFreshness::parse("login consent", None).expect("parse");
        assert!(f.needs_sign_in(at(100), at(100)));
    }

    #[test]
    fn max_age_counts_from_the_last_sign_in() {
        let f = SignInFreshness::parse("", Some("10")).expect("parse");
        assert!(
            !f.needs_sign_in(at(100), at(110)),
            "10 s old meets max_age=10"
        );
        assert!(f.needs_sign_in(at(100), at(111)), "11 s old does not");
    }

    #[test]
    fn max_age_zero_needs_a_sign_in_after_any_time() {
        let f = SignInFreshness::parse("", Some("0")).expect("parse");
        assert!(f.needs_sign_in(at(100), Timestamp::from_micros(100_000_001)));
    }

    #[test]
    fn no_prompt_and_no_max_age_needs_nothing() {
        let f = SignInFreshness::parse("consent", None).expect("parse");
        assert!(!f.needs_sign_in(at(0), at(1_000_000)));
    }

    #[test]
    fn a_demand_is_read_from_the_request_that_waits_only() {
        let app = "/ui/realms/demo/oauth/authorize";
        for (return_to, demand) in [
            (format!("{app}?client_id=a&prompt=login"), Some(0)),
            (format!("{app}?prompt=consent%20login&max_age=60"), Some(0)),
            (format!("{app}?max_age=60&hearth_reauth=m"), Some(60)),
            (format!("{app}?client_id=a&hearth_reauth=m"), None),
            (format!("{app}?max_age=-1"), None),
            ("/ui/account?prompt=login".to_string(), None),
            (app.to_string(), None),
        ] {
            assert_eq!(demanded_by(&return_to), demand, "{return_to}");
        }
    }

    #[test]
    fn a_bad_max_age_is_refused() {
        for bad in ["-1", "abc", "1.5"] {
            assert!(SignInFreshness::parse("", Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_marker_is_split_from_the_other_parameters() {
        let (binding, marker) = split_marker("a=1&hearth_reauth=m.1.x&b=two+words");
        assert_eq!(binding, "a=1&b=two+words");
        assert_eq!(marker.as_deref(), Some("m.1.x"));
    }

    #[test]
    fn the_marker_mac_binds_the_request_and_the_realm() {
        let secret = CookieSecret::from_bytes([7u8; 32]);
        let realm = RealmId::new(uuid::Uuid::new_v4());
        let other = RealmId::new(uuid::Uuid::new_v4());
        let mac = marker_mac(&secret, &realm, "n", 1, "a=1");
        assert_eq!(
            mac.as_deref().map(str::len),
            Some(43),
            "a 32-byte MAC, base64url"
        );
        assert_ne!(mac, marker_mac(&secret, &realm, "n", 1, "a=2"));
        assert_ne!(mac, marker_mac(&secret, &other, "n", 1, "a=1"));
        assert_ne!(mac, marker_mac(&secret, &realm, "n", 2, "a=1"));
    }
}
