use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::core::{RealmId, SessionId, Timestamp, UserId};
use crate::identity::federation::is_placeholder_address;
use crate::identity::{IdentityError, IdentityFacade, Session};
use crate::protocol::client_info::{readable_client_ip, PeerAddr};

pub use super::first_factor::FirstFactor;
use super::handlers_common::ForbiddenTemplate;
use super::templates::render_status;
use super::WebState;

pub const SESSION_COOKIE: &str = "hearth_ui_session";
pub const CSRF_COOKIE: &str = "hearth_ui_csrf";

pub const MFA_PENDING_COOKIE: &str = "hearth_ui_mfa_pending";

pub const LAST_REALM_COOKIE: &str = "hearth_ui_last_realm";

pub const SYSTEM_REALM_SENTINEL: &str = "__system__";

const LAST_REALM_TTL_SECS: u64 = 31_536_000;

const MFA_PENDING_TTL_SECS: u64 = 300;
const MFA_PENDING_MAX_TTL_SECS: u64 = 3_600;
const MFA_PENDING_COOKIE_SECS: u64 = 86_400;

#[derive(Clone)]
pub struct CookieSecret(Arc<[u8; 32]>);

impl CookieSecret {
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        // INVARIANT: `aws_lc_rs::rand::SystemRandom::fill` returns `Err` only on
        // catastrophic OS RNG failure, at which point the process
        // cannot proceed safely.
        #[allow(clippy::unwrap_used)]
        SystemRandom::new().fill(&mut bytes).unwrap();
        Self(Arc::new(bytes))
    }

    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Arc::new(bytes))
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(super) fn cookie_secret_bytes(secret: &CookieSecret) -> &[u8] {
    secret.as_bytes()
}

pub(super) fn cookie_secret_bytes_32(secret: &CookieSecret) -> &[u8; 32] {
    secret.as_bytes()
}

impl std::fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CookieSecret(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct MfaPending {
    pub user_id: UserId,
    pub realm_id: RealmId,
    pub return_to: Option<String>,
    pub nonce: String,
    pub first_factor: FirstFactor,
    pub access_generation: Uuid,
}

#[must_use]
pub fn issue_mfa_pending_cookie(
    secret: &CookieSecret,
    realm_id: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    access_generation: Uuid,
    secure: bool,
    now: Timestamp,
) -> String {
    issue_mfa_pending_cookie_after(
        secret,
        realm_id,
        user_id,
        return_to,
        FirstFactor::Password,
        access_generation,
        secure,
        now,
    )
}

#[must_use]
pub fn issue_mfa_pending_cookie_after(
    secret: &CookieSecret,
    realm_id: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    first_factor: FirstFactor,
    access_generation: Uuid,
    secure: bool,
    now: Timestamp,
) -> String {
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 16];
    rng.fill(&mut nonce_bytes)
        .expect("SystemRandom::fill must not fail");
    let pending = MfaPending {
        user_id: user_id.clone(),
        realm_id: realm_id.clone(),
        return_to: return_to.map(str::to_string),
        nonce: BASE64URL_NOPAD.encode(&nonce_bytes),
        first_factor,
        access_generation,
    };
    mfa_pending_cookie(secret, &pending, MFA_PENDING_TTL_SECS, secure, now)
}

pub(super) fn mfa_pending_ttl_for_code(code_ttl_secs: u64) -> u64 {
    code_ttl_secs.clamp(MFA_PENDING_TTL_SECS, MFA_PENDING_MAX_TTL_SECS)
}

pub(super) fn spent_mfa_nonce_until(now: Timestamp) -> u64 {
    u64::try_from(now.as_secs())
        .unwrap_or_default()
        .saturating_add(MFA_PENDING_MAX_TTL_SECS)
}

pub(super) fn mfa_pending_cookie(
    secret: &CookieSecret,
    pending: &MfaPending,
    ttl_secs: u64,
    secure: bool,
    now: Timestamp,
) -> String {
    let expires = u64::try_from(now.as_secs()).unwrap_or_default() + ttl_secs;
    let kept_secs = MFA_PENDING_COOKIE_SECS;
    let return_to_b64 = pending
        .return_to
        .as_deref()
        .map(|r| BASE64URL_NOPAD.encode(r.as_bytes()))
        .unwrap_or_default();
    let nonce = &pending.nonce;
    let first = pending.first_factor.wire();
    let mac = compute_mfa_pending_mac(
        secret,
        &pending.user_id,
        &pending.realm_id,
        expires,
        &return_to_b64,
        nonce,
        &first,
        pending.access_generation,
    );
    let value = format!(
        "{}.{}.{expires}.{return_to_b64}.{nonce}.{first}.{}.{mac}",
        pending.user_id.as_uuid(),
        pending.realm_id.as_uuid(),
        pending.access_generation,
    );

    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{MFA_PENDING_COOKIE}={value}; HttpOnly; Path=/ui; SameSite=Lax; Max-Age={kept_secs}{secure_attr}"
    )
}

#[must_use]
pub fn parse_mfa_pending_cookie(
    secret: &CookieSecret,
    value: &str,
    now: Timestamp,
) -> Option<MfaPending> {
    let mut parts = value.splitn(8, '.');
    let uid_str = parts.next()?;
    let tid_str = parts.next()?;
    let expires_str = parts.next()?;
    let return_to_b64 = parts.next()?;
    let nonce = parts.next()?;
    let first = parts.next()?;
    let access_generation: Uuid = parts.next()?.parse().ok()?;
    let mac_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let uid: Uuid = uid_str.parse().ok()?;
    let tid: Uuid = tid_str.parse().ok()?;
    let expires: u64 = expires_str.parse().ok()?;

    let user_id = UserId::new(uid);
    let realm_id = RealmId::new(tid);

    let expected = compute_mfa_pending_mac(
        secret,
        &user_id,
        &realm_id,
        expires,
        return_to_b64,
        nonce,
        first,
        access_generation,
    );
    let mac_match: bool = expected.as_bytes().ct_eq(mac_str.as_bytes()).into();
    if !mac_match {
        return None;
    }
    let first_factor = FirstFactor::from_wire(first)?;

    let now = u64::try_from(now.as_secs()).unwrap_or_default();
    if now > expires {
        return None;
    }

    let return_to = if return_to_b64.is_empty() {
        None
    } else {
        let decoded = BASE64URL_NOPAD.decode(return_to_b64.as_bytes()).ok()?;
        Some(String::from_utf8(decoded).ok()?)
    };

    Some(MfaPending {
        user_id,
        realm_id,
        return_to,
        nonce: nonce.to_string(),
        first_factor,
        access_generation,
    })
}

pub(super) fn live_pending_sign_in(state: &WebState, value: &str) -> Option<MfaPending> {
    let pending = parse_mfa_pending_cookie(&state.cookie_secret, value, state.clock.now())?;
    state
        .identity
        .access_generation(&pending.realm_id, &pending.user_id)
        .is_ok_and(|current| current == pending.access_generation)
        .then_some(pending)
}

#[must_use]
pub fn clear_mfa_pending_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{MFA_PENDING_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}")
}

pub const MFA_OTP_COOKIE: &str = "hearth_ui_mfa_otp";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MfaOtpChallenge {
    pub factor: String,
    pub otp_nonce: String,
}

#[must_use]
pub(super) fn issue_mfa_otp_cookie(
    secret: &CookieSecret,
    pending: &MfaPending,
    factor: &str,
    otp_nonce: &str,
    ttl_secs: u64,
    secure: bool,
) -> String {
    let mac = compute_mfa_otp_mac(secret, pending, factor, otp_nonce);
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{MFA_OTP_COOKIE}={factor}.{otp_nonce}.{mac}; HttpOnly; Path=/ui; SameSite=Lax; \
         Max-Age={ttl_secs}{secure_attr}"
    )
}

#[must_use]
pub(super) fn parse_mfa_otp_cookie(
    secret: &CookieSecret,
    pending: &MfaPending,
    value: &str,
) -> Option<MfaOtpChallenge> {
    let (body, mac_str) = value.rsplit_once('.')?;
    let (factor, otp_nonce) = body.split_once('.')?;
    if factor.is_empty() || otp_nonce.is_empty() {
        return None;
    }
    let expected = compute_mfa_otp_mac(secret, pending, factor, otp_nonce);
    let ok: bool = expected.as_bytes().ct_eq(mac_str.as_bytes()).into();
    ok.then(|| MfaOtpChallenge {
        factor: factor.to_string(),
        otp_nonce: otp_nonce.to_string(),
    })
}

#[must_use]
pub(super) fn clear_mfa_otp_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{MFA_OTP_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}")
}

fn compute_mfa_otp_mac(
    secret: &CookieSecret,
    pending: &MfaPending,
    factor: &str,
    otp_nonce: &str,
) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(b"hearth-mfa-otp|");
    mac.update(pending.user_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(pending.realm_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(pending.nonce.as_bytes());
    mac.update(b"|");
    mac.update(factor.as_bytes());
    mac.update(b"|");
    mac.update(otp_nonce.as_bytes());
    BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
}

fn compute_mfa_pending_mac(
    secret: &CookieSecret,
    user_id: &UserId,
    realm_id: &RealmId,
    expires: u64,
    return_to_b64: &str,
    nonce: &str,
    first_factor: &str,
    access_generation: Uuid,
) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(expires.to_string().as_bytes());
    mac.update(b"|");
    mac.update(return_to_b64.as_bytes());
    mac.update(b"|");
    mac.update(nonce.as_bytes());
    mac.update(b"|");
    mac.update(first_factor.as_bytes());
    mac.update(b"|");
    mac.update(access_generation.as_bytes());
    let tag = mac.finalize().into_bytes();
    BASE64URL_NOPAD.encode(&tag)
}

pub fn cookie_value_from_headers<'a>(
    headers: &'a axum::http::HeaderMap,
    name: &str,
) -> Option<&'a str> {
    let mut values = headers
        .get_all(header::COOKIE)
        .into_iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

#[derive(Clone)]
pub(super) struct NewSession {
    pub(super) realm: RealmId,
    pub(super) session: SessionId,
}

pub struct IssuedCookies {
    pub session_cookie: String,
    pub csrf_cookie: String,
    pub device_cookie: Option<String>,
    new_session: NewSession,
}

impl IssuedCookies {
    pub(super) fn append_to(&self, response: &mut Response, secure: bool) {
        for cookie in [
            &self.session_cookie,
            &self.csrf_cookie,
            &crate::identity::ra_token::clear_ra_session_cookie(secure),
        ] {
            super::handlers::append_cookie(response, cookie);
        }
        if let Some(cookie) = &self.device_cookie {
            super::handlers::append_cookie(response, cookie);
        }
        response.extensions_mut().insert(self.new_session.clone());
    }
}

fn compute_mac(secret: &CookieSecret, session_id: &SessionId, realm_id: &RealmId) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts any 32-byte key");
    mac.update(session_id.as_uuid().as_bytes());
    mac.update(b"|");
    mac.update(realm_id.as_uuid().as_bytes());
    let tag = mac.finalize().into_bytes();
    BASE64URL_NOPAD.encode(&tag)
}

#[must_use]
pub(super) fn issue_auth_cookies(
    state: &WebState,
    realm_id: &RealmId,
    session: &Session,
    secure: bool,
) -> IssuedCookies {
    let user = state.identity.get_user(realm_id, session.user_id());
    let device_cookie = user.ok().flatten().and_then(|user| {
        let now = state.clock.now();
        state
            .device_cookies
            .issue(&state.cookie_secret, realm_id, user.email(), now)
    });
    IssuedCookies {
        device_cookie,
        ..session_cookies(&state.cookie_secret, realm_id, session.id(), secure)
    }
}

#[must_use]
pub fn session_cookies(
    secret: &CookieSecret,
    realm_id: &RealmId,
    session_id: &SessionId,
    secure: bool,
) -> IssuedCookies {
    let mac = compute_mac(secret, session_id, realm_id);
    let session_value = format!("{}.{}.{mac}", session_id.as_uuid(), realm_id.as_uuid());

    let mut csrf_bytes = [0u8; 32];
    // INVARIANT: see CookieSecret::random().
    #[allow(clippy::unwrap_used)]
    SystemRandom::new().fill(&mut csrf_bytes).unwrap();
    let csrf_value = BASE64URL_NOPAD.encode(&csrf_bytes);

    let secure_attr = if secure { "; Secure" } else { "" };
    IssuedCookies {
        session_cookie: format!(
            "{SESSION_COOKIE}={session_value}; HttpOnly; Path=/ui; SameSite=Lax{secure_attr}"
        ),
        csrf_cookie: format!("{CSRF_COOKIE}={csrf_value}; Path=/ui; SameSite=Lax{secure_attr}"),
        device_cookie: None,
        new_session: NewSession {
            realm: realm_id.clone(),
            session: session_id.clone(),
        },
    }
}

#[must_use]
pub fn fresh_csrf_cookie(secure: bool) -> (String, String) {
    let mut csrf_bytes = [0u8; 32];
    // INVARIANT: see CookieSecret::random().
    #[allow(clippy::unwrap_used)]
    SystemRandom::new().fill(&mut csrf_bytes).unwrap();
    let csrf_value = BASE64URL_NOPAD.encode(&csrf_bytes);
    let secure_attr = if secure { "; Secure" } else { "" };
    let cookie = format!("{CSRF_COOKIE}={csrf_value}; Path=/ui; SameSite=Lax{secure_attr}");
    (csrf_value, cookie)
}

pub(crate) struct PageToken {
    pub(crate) value: String,
    cookie: Option<String>,
}

impl PageToken {
    pub(crate) fn of(state: &WebState, headers: &axum::http::HeaderMap) -> Self {
        if let Some(value) = csrf_cookie_value_from_headers(headers) {
            return Self {
                value: value.to_string(),
                cookie: None,
            };
        }
        let (value, cookie) = fresh_csrf_cookie(state.is_secure_request(headers));
        Self {
            value,
            cookie: Some(cookie),
        }
    }

    pub(crate) fn keep(self, mut response: Response) -> Response {
        if let Some(cookie) = self.cookie {
            super::handlers::append_cookie(&mut response, &cookie);
        }
        response
    }
}

#[must_use]
pub fn csrf_token_eq(cookie_val: &str, submitted: &str) -> bool {
    ct_eq_str(cookie_val, submitted)
}

#[must_use]
pub fn clearing_cookies(secure: bool) -> [String; 2] {
    let secure_attr = if secure { "; Secure" } else { "" };
    [
        format!("{SESSION_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}"),
        format!("{CSRF_COOKIE}=; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}"),
    ]
}

#[must_use]
pub fn last_realm_cookie(realm_name: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{LAST_REALM_COOKIE}={realm_name}; Path=/ui; SameSite=Lax; Max-Age={LAST_REALM_TTL_SECS}{secure_attr}"
    )
}

#[must_use]
pub async fn last_realm_value(
    identity: &crate::identity::IdentityFacade,
    realm_id: &RealmId,
) -> String {
    if realm_id == &crate::identity::keys::system_realm_id() {
        return SYSTEM_REALM_SENTINEL.to_string();
    }
    match identity.get_realm(realm_id).await {
        Ok(Some(realm)) => realm.name().to_string(),
        _ => SYSTEM_REALM_SENTINEL.to_string(),
    }
}

#[must_use]
pub fn login_url_for_realm(realm_name: Option<&str>) -> String {
    match realm_name {
        Some(name) if name == SYSTEM_REALM_SENTINEL => "/ui/admin/login".to_string(),
        Some(name) => format!("/ui/realms/{name}/login"),
        None => "/ui/login".to_string(),
    }
}

pub(super) async fn login_page_of(state: &WebState, realm_id: &RealmId) -> String {
    login_url_for_realm(Some(&last_realm_value(&state.identity, realm_id).await))
}

pub(super) async fn login_page_from(state: &WebState, headers: &axum::http::HeaderMap) -> String {
    let signing_in = cookie_value_from_headers(headers, MFA_PENDING_COOKIE).and_then(|raw| {
        parse_mfa_pending_cookie(&state.cookie_secret, raw, Timestamp::from_micros(0))
    });
    match signing_in {
        Some(pending) => login_page_of(state, &pending.realm_id).await,
        None => login_url_for_realm(
            cookie_value_from_headers(headers, LAST_REALM_COOKIE).filter(|name| !name.is_empty()),
        ),
    }
}

fn cookie_value<'a>(parts: &'a Parts, name: &str) -> Option<&'a str> {
    cookie_value_from_headers(&parts.headers, name)
}

#[must_use]
pub fn csrf_cookie_value_from_headers(headers: &axum::http::HeaderMap) -> Option<&str> {
    cookie_value_from_headers(headers, CSRF_COOKIE)
}

fn csrf_cookie_value(parts: &Parts) -> Option<&str> {
    csrf_cookie_value_from_headers(&parts.headers)
}

#[derive(Debug, Clone)]
pub struct UiSession {
    pub realm_id: RealmId,
    pub session_id: SessionId,
    pub user_id: UserId,
    pub user_email: String,
    pub user_display_name: String,
    pub csrf: Option<String>,
    pub mfa_proof: crate::identity::MfaProof,
    pub sign_in: crate::identity::SignInMethod,
    pub authenticated_at: crate::core::Timestamp,
    pub client_ip: Option<String>,
}

impl UiSession {
    #[must_use]
    pub fn own_email(&self) -> Option<String> {
        (!is_placeholder_address(&self.user_email)).then(|| self.user_email.clone())
    }

    #[must_use]
    pub fn label(&self) -> String {
        self.own_email()
            .unwrap_or_else(|| self.user_display_name.clone())
    }

    #[must_use]
    pub fn signed_in(&self) -> crate::identity::SignedIn {
        crate::identity::SignedIn::through(
            self.authenticated_at,
            self.sign_in.auth_time(),
            self.mfa_proof,
            self.sign_in,
        )
    }

    pub(crate) fn as_admin(&self) -> crate::audit::AuditContext {
        crate::audit::AuditContext {
            actor: crate::audit::Actor::User(self.user_id.clone()),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({ "via": "ui" }),
            )),
        }
    }
}

#[must_use]
pub fn parse_session_cookie(secret: &CookieSecret, value: &str) -> Option<(SessionId, RealmId)> {
    let mut parts = value.splitn(3, '.');
    let sid_str = parts.next()?;
    let tid_str = parts.next()?;
    let mac_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let sid_uuid: Uuid = sid_str.parse().ok()?;
    let tid_uuid: Uuid = tid_str.parse().ok()?;
    let session_id = SessionId::new(sid_uuid);
    let realm_id = RealmId::new(tid_uuid);

    let expected = compute_mac(secret, &session_id, &realm_id);
    if expected.as_bytes().ct_eq(mac_str.as_bytes()).into() {
        Some((session_id, realm_id))
    } else {
        None
    }
}

#[must_use]
pub fn session_in_cookie(
    headers: &axum::http::HeaderMap,
    secret: &CookieSecret,
) -> Option<(SessionId, RealmId)> {
    let raw = cookie_value_from_headers(headers, SESSION_COOKIE)?;
    parse_session_cookie(secret, raw)
}

impl<S> FromRequestParts<S> for UiSession
where
    Arc<WebState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let web_state = Arc::<WebState>::from_ref(state);

        let Some(raw) = cookie_value(parts, SESSION_COOKIE) else {
            return Err(redirect_to_login(parts));
        };

        let Some((session_id, realm_id)) = parse_session_cookie(&web_state.cookie_secret, raw)
        else {
            return Err(redirect_to_login(parts));
        };

        let session = match web_state.identity.get_session(&realm_id, &session_id) {
            Ok(Some(s)) => s,
            Ok(None) => return Err(redirect_to_login(parts)),
            Err(e) => {
                tracing::warn!(error = %e, "UiSession: get_session failed");
                return Err(redirect_to_login(parts));
            }
        };
        if session.use_is_worth_recording(web_state.clock.now()) {
            match web_state
                .identity
                .record_session_use(&realm_id, &session_id)
                .await
            {
                Ok(()) => {}
                Err(crate::identity::IdentityError::SessionNotFound) => {
                    return Err(redirect_to_login(parts));
                }
                Err(e) => tracing::warn!(error = %e, "UiSession: session use not recorded"),
            }
        }

        let Ok(PeerAddr(peer)) = PeerAddr::from_request_parts(parts, state).await;
        let client_ip = readable_client_ip(&parts.headers, peer, &web_state.trusted_proxies);
        match web_state
            .identity
            .check_session_network(&realm_id, &session_id, client_ip.as_deref())
            .await
        {
            Ok(()) => {}
            Err(IdentityError::Unauthorized) => {
                return Err(super::network_gate::refused_page(&web_state, &realm_id).await);
            }
            Err(e) => {
                tracing::warn!(error = %e, "UiSession: the network check failed");
                return Err(redirect_to_login(parts));
            }
        }

        let Ok(Some(user)) = web_state.identity.get_user(&realm_id, session.user_id()) else {
            return Err(redirect_to_login(parts));
        };

        Ok(UiSession {
            realm_id,
            session_id: session.id().clone(),
            user_id: session.user_id().clone(),
            user_email: user.email().to_string(),
            user_display_name: user.display_name().to_string(),
            csrf: csrf_cookie_value(parts).map(ToString::to_string),
            mfa_proof: session.mfa_proof(),
            sign_in: session.sign_in(),
            authenticated_at: session.created_at(),
            client_ip,
        })
    }
}

#[must_use]
pub fn resolve_session(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    session_id: &SessionId,
) -> Option<Session> {
    identity.get_session(realm_id, session_id).ok().flatten()
}

#[must_use]
pub fn open_session_in_cookie(
    state: &WebState,
    headers: &axum::http::HeaderMap,
    realm_id: &RealmId,
) -> Option<Session> {
    session_in_cookie(headers, &state.cookie_secret)
        .filter(|(_, of_realm)| of_realm == realm_id)
        .and_then(|(session_id, _)| resolve_session(&state.identity, realm_id, &session_id))
}

#[derive(Debug, Clone)]
pub struct TargetRealm(pub crate::identity::Realm);

impl TargetRealm {
    #[must_use]
    pub fn id(&self) -> &crate::core::RealmId {
        self.0.id()
    }

    pub async fn from_name(state: &Arc<WebState>, name: &str) -> Result<Self, Response> {
        resolve_named_realm(state, name).await
    }
}

impl<S> FromRequestParts<S> for TargetRealm
where
    Arc<WebState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let web_state = Arc::<WebState>::from_ref(state);

        if let Some(name) = path_realm_segment(parts.uri.path()) {
            if name == crate::identity::keys::SYSTEM_REALM_NAME {
                return resolve_named_realm(&web_state, &name).await;
            }
            return match web_state.identity.get_realm_by_name(&name).await {
                Ok(Some(realm)) => Ok(TargetRealm(realm)),
                Ok(None) => {
                    let session = UiSession::from_request_parts(parts, state).await.ok();
                    Err(match session {
                        Some(ref s) => super::handlers_common::not_found_authed(
                            &web_state,
                            s,
                            "Realm not found.",
                        ),
                        None => render_status(
                            &super::handlers_common::NotFoundTemplate::new(
                                "Realm not found.".to_string(),
                            ),
                            StatusCode::NOT_FOUND,
                        ),
                    })
                }
                Err(e) => {
                    tracing::warn!(error = %e, realm = %name, "TargetRealm: get_realm_by_name failed");
                    Err(super::handlers_common::lookup_failed(&e))
                }
            };
        }

        if parts.method == Method::GET {
            Err(render_status(
                &super::handlers_common::NotFoundTemplate::new(
                    "Admin URL requires a realm context. Pick a realm from /ui/admin/realms."
                        .to_string(),
                ),
                StatusCode::NOT_FOUND,
            ))
        } else {
            Err((
                StatusCode::BAD_REQUEST,
                "Admin mutation requires realm context in the URL path",
            )
                .into_response())
        }
    }
}

fn path_realm_segment(path: &str) -> Option<String> {
    let admin = path
        .strip_prefix("/ui")
        .unwrap_or(path)
        .strip_prefix("/admin/")?;
    let rest = admin
        .strip_prefix("api/")
        .unwrap_or(admin)
        .strip_prefix("realms/")?;
    let name = rest.split('/').next()?;
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

async fn resolve_named_realm(
    web_state: &Arc<WebState>,
    name: &str,
) -> Result<TargetRealm, Response> {
    if name == crate::identity::keys::SYSTEM_REALM_NAME {
        let system_id = crate::identity::keys::system_realm_id();
        return match web_state.identity.get_realm(&system_id).await {
            Ok(Some(realm)) => Ok(TargetRealm(realm)),
            Ok(None) => {
                tracing::warn!("resolve_named_realm: system realm not found in storage");
                Err(render_status(
                    &super::handlers_common::ServerErrorTemplate::new(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                ))
            }
            Err(e) => {
                tracing::warn!(error = %e, "resolve_named_realm: system realm lookup failed");
                Err(super::handlers_common::lookup_failed(&e))
            }
        };
    }
    match web_state.identity.get_realm_by_name(name).await {
        Ok(Some(realm)) => Ok(TargetRealm(realm)),
        Ok(None) => Err(render_status(
            &super::handlers_common::NotFoundTemplate::new("Realm not found.".to_string()),
            StatusCode::NOT_FOUND,
        )),
        Err(e) => {
            tracing::warn!(error = %e, realm = %name, "TargetRealm: get_realm_by_name failed");
            Err(super::handlers_common::lookup_failed(&e))
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequireAdmin(pub UiSession);

impl<S> FromRequestParts<S> for RequireAdmin
where
    Arc<WebState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = UiSession::from_request_parts(parts, state).await?;
        let web_state = Arc::<WebState>::from_ref(state);

        if super::handlers::is_admin(&web_state, &session) {
            Ok(RequireAdmin(session))
        } else {
            Err(render_status(
                &ForbiddenTemplate::new(Some(session.user_email.clone())),
                StatusCode::FORBIDDEN,
            ))
        }
    }
}

#[derive(Debug)]
pub struct CsrfToken;

impl<S> FromRequestParts<S> for CsrfToken
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let method = parts.method.clone();
        if !method_mutates(&method) {
            return Ok(CsrfToken);
        }

        let Some(cookie) = csrf_cookie_value(parts) else {
            return Err(csrf_failure_response());
        };

        let header_val = parts
            .headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok());

        if let Some(h) = header_val {
            if ct_eq_str(h, cookie) {
                return Ok(CsrfToken);
            }
            return Err(csrf_failure_response());
        }

        Ok(CsrfToken)
    }
}

#[derive(Debug)]
pub struct RequireCsrf;

impl<S> FromRequestParts<S> for RequireCsrf
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if !method_mutates(&parts.method) {
            return Ok(RequireCsrf);
        }

        let Some(cookie) = csrf_cookie_value(parts) else {
            return Err(csrf_failure_response());
        };
        let header_val = parts
            .headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok());

        match header_val {
            Some(h) if ct_eq_str(h, cookie) => Ok(RequireCsrf),
            _ => Err(csrf_failure_response()),
        }
    }
}

pub fn verify_csrf_form_field(session: &UiSession, submitted: &str) -> Result<(), Response> {
    match session.csrf.as_deref() {
        Some(cookie) if ct_eq_str(cookie, submitted) => Ok(()),
        _ => Err(csrf_failure_response()),
    }
}

fn method_mutates(method: &Method) -> bool {
    matches!(
        method,
        &Method::POST | &Method::PUT | &Method::DELETE | &Method::PATCH
    )
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    if a_bytes.len() != b_bytes.len() {
        return false;
    }
    a_bytes.ct_eq(b_bytes).into()
}

pub(super) fn csrf_failure_response() -> Response {
    let tmpl = ForbiddenTemplate::new(None);
    render_status(&tmpl, StatusCode::FORBIDDEN)
}

fn redirect_to_login(parts: &Parts) -> Response {
    let path = parts.uri.path();
    let path_and_query = {
        let raw = parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
        if raw.starts_with("/ui") {
            raw
        } else if raw == "/" {
            "/ui".to_string()
        } else {
            format!("/ui{raw}")
        }
    };

    let is_admin = path.starts_with("/ui/admin/")
        || path == "/ui/admin"
        || path.starts_with("/admin/")
        || path == "/admin";
    let realm_in_path = path
        .strip_prefix("/ui/realms/")
        .or_else(|| path.strip_prefix("/realms/"));
    let login_path = if is_admin {
        login_url_for_realm(Some(SYSTEM_REALM_SENTINEL))
    } else if let Some(rest) = realm_in_path {
        let name = rest.split('/').next().unwrap_or("");
        if name.is_empty() {
            login_url_for_realm(realm_from_last_realm_cookie(parts).as_deref())
        } else {
            login_url_for_realm(Some(name))
        }
    } else {
        login_url_for_realm(realm_from_last_realm_cookie(parts).as_deref())
    };

    let sanitized = sanitize_return_to(&path_and_query).unwrap_or_else(|| "/ui".to_string());
    let encoded = url_encode(&sanitized);
    let location = format!("{login_path}?return_to={encoded}");

    let mut response = Redirect::to(&location).into_response();
    if let Ok(v) = HeaderValue::from_str("no-store") {
        response.headers_mut().insert(header::CACHE_CONTROL, v);
    }
    response
}

fn realm_from_last_realm_cookie(parts: &Parts) -> Option<String> {
    cookie_value(parts, LAST_REALM_COOKIE)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

#[must_use]
pub fn sanitize_return_to(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return None;
    }
    if !trimmed.starts_with("/ui/") && trimmed != "/ui" {
        return None;
    }
    if trimmed.contains(char::is_control) {
        return None;
    }
    Some(trimmed.to_string())
}

fn url_encode(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, IdpId, SystemClock};

    fn pending_for_otp(nonce: &str) -> MfaPending {
        MfaPending {
            user_id: UserId::new(Uuid::from_u128(1)),
            realm_id: RealmId::new(Uuid::from_u128(2)),
            return_to: None,
            nonce: nonce.to_string(),
            first_factor: FirstFactor::Password,
            access_generation: Uuid::nil(),
        }
    }

    fn otp_cookie_value(set_cookie: &str) -> &str {
        set_cookie
            .strip_prefix(&format!("{MFA_OTP_COOKIE}="))
            .and_then(|rest| rest.split(';').next())
            .expect("cookie value")
    }

    #[test]
    fn mfa_otp_cookie_round_trips_for_its_own_pending_login() {
        let secret = CookieSecret::from_bytes([5u8; 32]);
        let pending = pending_for_otp("pending-a");
        let set = issue_mfa_otp_cookie(&secret, &pending, "email_otp", "00ff", 300, true);
        assert!(set.contains("HttpOnly") && set.contains("; Secure"));
        let parsed = parse_mfa_otp_cookie(&secret, &pending, otp_cookie_value(&set));
        assert_eq!(
            parsed,
            Some(MfaOtpChallenge {
                factor: "email_otp".to_string(),
                otp_nonce: "00ff".to_string(),
            })
        );
    }

    #[test]
    fn mfa_otp_cookie_is_bound_to_one_password_step() {
        let secret = CookieSecret::from_bytes([5u8; 32]);
        let set = issue_mfa_otp_cookie(
            &secret,
            &pending_for_otp("pending-a"),
            "email_otp",
            "00ff",
            300,
            false,
        );
        let value = otp_cookie_value(&set);
        assert_eq!(
            parse_mfa_otp_cookie(&secret, &pending_for_otp("pending-b"), value),
            None
        );
        let mut other_user = pending_for_otp("pending-a");
        other_user.user_id = UserId::new(Uuid::from_u128(3));
        assert_eq!(parse_mfa_otp_cookie(&secret, &other_user, value), None);
        assert_eq!(
            parse_mfa_otp_cookie(
                &CookieSecret::from_bytes([6u8; 32]),
                &pending_for_otp("pending-a"),
                value
            ),
            None
        );
    }

    #[test]
    fn mfa_otp_cookie_rejects_a_swapped_factor_or_nonce() {
        let secret = CookieSecret::from_bytes([5u8; 32]);
        let pending = pending_for_otp("pending-a");
        let set = issue_mfa_otp_cookie(&secret, &pending, "totp", "00ff", 300, false);
        let mac = otp_cookie_value(&set).rsplit_once('.').expect("mac").1;
        for forged in [
            format!("email_otp.00ff.{mac}"),
            format!("totp.11ee.{mac}"),
            format!("totp..{mac}"),
            format!(".00ff.{mac}"),
            "totp.00ff".to_string(),
            String::new(),
        ] {
            assert_eq!(
                parse_mfa_otp_cookie(&secret, &pending, &forged),
                None,
                "{forged:?} must not parse"
            );
        }
    }

    #[test]
    fn mfa_otp_cookie_clear_expires_it() {
        let c = clear_mfa_otp_cookie(true);
        assert!(c.starts_with(&format!("{MFA_OTP_COOKIE}=;")));
        assert!(c.contains("Max-Age=0") && c.contains("; Secure"));
    }

    #[test]
    fn mac_tag_matches_round_trip() {
        let secret = CookieSecret::from_bytes([7u8; 32]);
        let sid = SessionId::new(Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888));
        let tid = RealmId::new(Uuid::from_u128(0xAAAA_BBBB_CCCC_DDDD_EEEE_FFFF_1234_5678));
        let mac = compute_mac(&secret, &sid, &tid);
        let value = format!("{}.{}.{mac}", sid.as_uuid(), tid.as_uuid());
        let parsed = parse_session_cookie(&secret, &value).expect("valid cookie");
        assert_eq!(parsed.0, sid);
        assert_eq!(parsed.1, tid);
    }

    #[test]
    fn mac_tag_detects_realm_substitution() {
        let secret = CookieSecret::from_bytes([9u8; 32]);
        let sid = SessionId::generate();
        let tid = RealmId::generate();
        let other = RealmId::generate();
        let mac = compute_mac(&secret, &sid, &tid);
        let tampered = format!("{}.{}.{mac}", sid.as_uuid(), other.as_uuid());
        assert!(parse_session_cookie(&secret, &tampered).is_none());
    }

    #[test]
    fn mac_tag_detects_session_substitution() {
        let secret = CookieSecret::from_bytes([3u8; 32]);
        let sid = SessionId::generate();
        let other = SessionId::generate();
        let tid = RealmId::generate();
        let mac = compute_mac(&secret, &sid, &tid);
        let tampered = format!("{}.{}.{mac}", other.as_uuid(), tid.as_uuid());
        assert!(parse_session_cookie(&secret, &tampered).is_none());
    }

    #[test]
    fn mac_detects_key_substitution() {
        let secret_a = CookieSecret::from_bytes([1u8; 32]);
        let secret_b = CookieSecret::from_bytes([2u8; 32]);
        let sid = SessionId::generate();
        let tid = RealmId::generate();
        let mac_a = compute_mac(&secret_a, &sid, &tid);
        let value = format!("{}.{}.{mac_a}", sid.as_uuid(), tid.as_uuid());
        assert!(parse_session_cookie(&secret_b, &value).is_none());
    }

    #[test]
    fn parse_rejects_malformed_values() {
        let secret = CookieSecret::from_bytes([1u8; 32]);
        assert!(parse_session_cookie(&secret, "").is_none());
        assert!(parse_session_cookie(&secret, "onlyone").is_none());
        assert!(parse_session_cookie(&secret, "one.two").is_none());
        assert!(parse_session_cookie(&secret, "one.two.three.four").is_none());
        assert!(parse_session_cookie(&secret, "not-a-uuid.not-a-uuid.mac").is_none());
    }

    #[test]
    fn ct_eq_str_behaves_like_eq_for_equal_inputs() {
        assert!(ct_eq_str("abc", "abc"));
        assert!(!ct_eq_str("abc", "abd"));
        assert!(!ct_eq_str("abc", "abcd"));
        assert!(ct_eq_str("", ""));
    }

    #[test]
    fn sanitize_return_to_accepts_ui_paths() {
        assert_eq!(
            sanitize_return_to("/ui/admin/users"),
            Some("/ui/admin/users".to_string())
        );
        assert_eq!(sanitize_return_to("/ui"), Some("/ui".to_string()));
    }

    #[test]
    fn sanitize_return_to_rejects_open_redirects() {
        assert!(sanitize_return_to("//evil.com/phish").is_none());
        assert!(sanitize_return_to("https://evil.com").is_none());
        assert!(sanitize_return_to("/admin/api").is_none());
        assert!(sanitize_return_to("javascript:alert(1)").is_none());
        assert!(sanitize_return_to("/ui/\r\nSet-Cookie: evil").is_none());
        assert!(sanitize_return_to("/ui/\u{1}x").is_none());
        assert!(sanitize_return_to("/ui/\u{7f}x").is_none());
    }

    #[test]
    fn mfa_pending_cookie_round_trip() {
        let secret = CookieSecret::from_bytes([5u8; 32]);
        let uid = UserId::generate();
        let tid = RealmId::generate();

        let full = issue_mfa_pending_cookie(
            &secret,
            &tid,
            &uid,
            None,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .expect("prefix")
            .split(';')
            .next()
            .expect("value");

        let parsed = parse_mfa_pending_cookie(&secret, value, SystemClock.now()).expect("valid");
        assert_eq!(parsed.user_id, uid);
        assert_eq!(parsed.realm_id, tid);
        assert!(parsed.return_to.is_none());
    }

    #[test]
    fn mfa_pending_cookie_detects_user_id_tampering() {
        let secret = CookieSecret::from_bytes([6u8; 32]);
        let uid = UserId::generate();
        let other = UserId::generate();
        let tid = RealmId::generate();

        let full = issue_mfa_pending_cookie(
            &secret,
            &tid,
            &uid,
            None,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .expect("prefix")
            .split(';')
            .next()
            .expect("value");

        let tampered = value.replacen(&uid.as_uuid().to_string(), &other.as_uuid().to_string(), 1);
        assert!(
            parse_mfa_pending_cookie(&secret, &tampered, SystemClock.now()).is_none(),
            "tampered user_id should be rejected"
        );
    }

    #[test]
    fn mfa_pending_cookie_detects_realm_id_tampering() {
        let secret = CookieSecret::from_bytes([7u8; 32]);
        let uid = UserId::generate();
        let tid = RealmId::generate();
        let other_tid = RealmId::generate();

        let full = issue_mfa_pending_cookie(
            &secret,
            &tid,
            &uid,
            None,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .expect("prefix")
            .split(';')
            .next()
            .expect("value");

        let tampered = value.replacen(
            &tid.as_uuid().to_string(),
            &other_tid.as_uuid().to_string(),
            1,
        );
        assert!(
            parse_mfa_pending_cookie(&secret, &tampered, SystemClock.now()).is_none(),
            "tampered realm_id should be rejected"
        );
    }

    #[test]
    fn mfa_pending_cookie_rejects_expired() {
        let secret = CookieSecret::from_bytes([8u8; 32]);
        let (uid, tid) = (UserId::generate(), RealmId::generate());
        let issued = SystemClock.now();
        let full = issue_mfa_pending_cookie(&secret, &tid, &uid, None, Uuid::nil(), false, issued);
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .and_then(|rest| rest.split(';').next())
            .expect("value");
        let after = |secs: u64| {
            let micros = i64::try_from(secs * 1_000_000).expect("small");
            parse_mfa_pending_cookie(
                &secret,
                value,
                Timestamp::from_micros(issued.as_micros() + micros),
            )
        };

        assert!(after(MFA_PENDING_TTL_SECS - 2).is_some(), "still valid");
        assert!(after(MFA_PENDING_TTL_SECS + 2).is_none(), "expired");
    }

    fn pending_value(set_cookie: &str) -> &str {
        set_cookie
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .and_then(|rest| rest.split(';').next())
            .expect("cookie value")
    }

    #[test]
    fn mfa_pending_cookie_records_an_inbox_first_factor() {
        let secret = CookieSecret::from_bytes([10u8; 32]);
        let (uid, tid) = (UserId::generate(), RealmId::generate());
        let full = issue_mfa_pending_cookie_after(
            &secret,
            &tid,
            &uid,
            None,
            FirstFactor::Inbox,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let parsed = parse_mfa_pending_cookie(&secret, pending_value(&full), SystemClock.now())
            .expect("valid");
        assert_eq!(parsed.first_factor, FirstFactor::Inbox);
        let full = issue_mfa_pending_cookie(
            &secret,
            &tid,
            &uid,
            None,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let parsed = parse_mfa_pending_cookie(&secret, pending_value(&full), SystemClock.now())
            .expect("valid");
        assert_eq!(parsed.first_factor, FirstFactor::Password);
    }

    #[test]
    fn mfa_pending_cookie_keeps_the_provider_and_its_session_end() {
        let secret = CookieSecret::from_bytes([10u8; 32]);
        let (uid, tid) = (UserId::generate(), RealmId::generate());
        let from = |until| {
            Some(crate::identity::ProviderSignIn::new(
                &IdpId::generate(),
                until,
            ))
        };
        let end = Timestamp::from_micros(1_900_000_000_000_000);
        let timed = |provider: Option<crate::identity::ProviderSignIn>| {
            provider.map(|provider| provider.authenticated(Some(Timestamp::from_micros(7))))
        };
        for provider in [
            None,
            from(None),
            from(Some(end)),
            timed(from(None)),
            timed(from(Some(end))),
        ] {
            let first = FirstFactor::Federated(provider);
            let now = SystemClock.now();
            let full = issue_mfa_pending_cookie_after(
                &secret,
                &tid,
                &uid,
                None,
                first,
                Uuid::nil(),
                false,
                now,
            );
            let parsed =
                parse_mfa_pending_cookie(&secret, pending_value(&full), now).expect("valid");
            assert_eq!(parsed.first_factor, first);
            assert_eq!(
                parsed.first_factor.sign_in_method(),
                provider.map_or(
                    crate::identity::SignInMethod::Federated,
                    crate::identity::SignInMethod::FederatedBy
                )
            );
        }
    }

    #[test]
    fn mfa_pending_cookie_detects_first_factor_tampering() {
        let secret = CookieSecret::from_bytes([11u8; 32]);
        let (uid, tid) = (UserId::generate(), RealmId::generate());
        let full = issue_mfa_pending_cookie_after(
            &secret,
            &tid,
            &uid,
            None,
            FirstFactor::Inbox,
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let value = pending_value(&full);
        let mut parts: Vec<&str> = value.split('.').collect();
        assert_eq!(parts[5], "i");
        parts[5] = "p";
        assert!(
            parse_mfa_pending_cookie(&secret, &parts.join("."), SystemClock.now()).is_none(),
            "an inbox login must not be relabelled as a password login"
        );
    }

    #[test]
    fn mfa_pending_cookie_preserves_return_to() {
        let secret = CookieSecret::from_bytes([9u8; 32]);
        let uid = UserId::generate();
        let tid = RealmId::generate();

        let full = issue_mfa_pending_cookie(
            &secret,
            &tid,
            &uid,
            Some("/ui/admin/users"),
            Uuid::nil(),
            false,
            SystemClock.now(),
        );
        let value = full
            .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
            .expect("prefix")
            .split(';')
            .next()
            .expect("value");

        let parsed = parse_mfa_pending_cookie(&secret, value, SystemClock.now()).expect("valid");
        assert_eq!(parsed.user_id, uid);
        assert_eq!(parsed.realm_id, tid);
        assert_eq!(parsed.return_to.as_deref(), Some("/ui/admin/users"));
    }
}
