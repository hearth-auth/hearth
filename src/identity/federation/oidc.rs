use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize};

use crate::core::{ClaimValue, CustomClaims, Timestamp};
use crate::identity::federation::connector::{AuthorizeUrl, IdpConnector};
use crate::identity::federation::fresh::{auth_time, whole_seconds};
use crate::identity::federation::http::{
    bearer, get, post_form, request_json, shown, FederationHttpTransport,
};
use crate::identity::federation::jws;
use crate::identity::federation::state::pkce_s256_challenge;
use crate::identity::federation::types::{ExternalIdentity, IdpConfig, IdpKind, StateBag};
use crate::identity::IdentityError;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JwksDoc {
    pub keys: Vec<Jwk>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub aud: Option<IdpAudience>,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub exp: i64,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default, deserialize_with = "whole_seconds")]
    pub auth_time: Option<i64>,
    #[serde(default)]
    pub azp: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "flag_or_text")]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub picture: Option<String>,
}

fn flag_or_text<'de, D: Deserializer<'de>>(value: D) -> Result<Option<bool>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Verified {
        Flag(bool),
        Text(String),
        Other(serde::de::IgnoredAny),
    }
    Ok(match Verified::deserialize(value)? {
        Verified::Flag(flag) => Some(flag),
        Verified::Text(text) => Some(text == "true"),
        Verified::Other(_) => None,
    })
}

pub struct GenericOidcConnector {
    pub(crate) config: IdpConfig,
    pub(crate) http: Arc<dyn FederationHttpTransport>,
    pub(crate) redirect_uri: String,
}

impl GenericOidcConnector {
    pub fn new(
        config: IdpConfig,
        http: Arc<dyn FederationHttpTransport>,
        redirect_uri: String,
    ) -> Self {
        Self {
            config,
            http,
            redirect_uri,
        }
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
}

impl IdpConnector for GenericOidcConnector {
    fn kind(&self) -> IdpKind {
        IdpKind::Oidc
    }

    fn display_name(&self) -> &str {
        &self.config.display_name
    }

    fn begin(&self, state: &StateBag) -> Result<AuthorizeUrl, IdentityError> {
        Ok(build_authorize_url(&self.config, &self.redirect_uri, state))
    }

    fn exchange(
        &self,
        code: &str,
        state: &StateBag,
        now: Timestamp,
    ) -> Result<ExternalIdentity, IdentityError> {
        exchange_code(
            &self.config,
            &*self.http,
            &self.redirect_uri,
            code,
            state,
            now,
        )
    }
}

fn build_authorize_url(cfg: &IdpConfig, redirect_uri: &str, state: &StateBag) -> AuthorizeUrl {
    let challenge = pkce_s256_challenge(&state.pkce_verifier);
    let scopes = cfg.scopes.join(" ");
    let mut url = form_urlencoded::Serializer::new(String::new());
    url.append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scopes)
        .append_pair("state", &state.state_token)
        .append_pair("nonce", &state.nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if let Some(fresh) = state.fresh {
        fresh.ask(&cfg.issuer, &mut url);
    }
    let query = url.finish();
    let sep = if cfg.authorization_endpoint.contains('?') {
        "&"
    } else {
        "?"
    };
    AuthorizeUrl(format!("{}{sep}{query}", cfg.authorization_endpoint))
}

fn exchange_code(
    cfg: &IdpConfig,
    http: &dyn FederationHttpTransport,
    redirect_uri: &str,
    code: &str,
    state: &StateBag,
    now: Timestamp,
) -> Result<ExternalIdentity, IdentityError> {
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("client_id", &cfg.client_id)
        .append_pair("client_secret", cfg.client_secret.expose_secret())
        .append_pair("code_verifier", &state.pkce_verifier)
        .finish();
    #[derive(Deserialize)]
    struct TokenResponse {
        id_token: Option<String>,
        access_token: Option<String>,
    }
    let tokens: TokenResponse = request_json(
        http,
        cfg.kind,
        "token endpoint",
        &post_form(&cfg.token_endpoint, body),
    )?;
    let id_token = tokens
        .id_token
        .ok_or_else(|| IdentityError::FederationUpstreamError {
            provider: cfg.kind.label().to_string(),
            reason: "token endpoint sent no id_token; is `openid` in the provider's scopes?"
                .to_string(),
        })?;

    let mut payload = signed_payload(cfg, http, &id_token)?;
    let mut claims = mapped_claims(&payload, cfg)?;
    verify_id_token_claims(&claims, cfg, state, now.as_secs())?;
    let authenticated_at = auth_time(claims.auth_time, now);

    if let Some(url) = cfg.userinfo_endpoint.as_deref() {
        if lacks_a_claim(&payload, cfg) {
            let access_token = tokens.access_token.unwrap_or_default();
            match userinfo(cfg, http, url, &access_token, &payload) {
                Ok(more) => fill_in(&mut payload, more, cfg),
                Err(e) if lacks_identity(&payload, cfg) => return Err(e),
                Err(e) => tracing::warn!(
                    idp = %cfg.name,
                    error = %e,
                    "the ID token leaves out details, and userinfo could not add them"
                ),
            }
            claims = mapped_claims(&payload, cfg)?;
        }
    }

    if let Some(source) = absent_source("sub", &payload, cfg) {
        let missing = format!("`sub` is mapped to \"{source}\", which the provider left out");
        return Err(unverified(USER_ID_MISSING, missing));
    }
    Ok(ExternalIdentity {
        authenticated_at,
        ..claims_to_identity(&claims, cfg)
    })
}

pub(crate) const USER_ID_MISSING: &str = "user_id";

const EXPECTED_CLAIMS: [&str; 3] = ["email", "email_verified", "name"];

fn has(payload: &CustomClaims, name: &str) -> bool {
    payload.get(name).is_some_and(|value| !value.is_null())
}

fn lacks_a_claim(payload: &CustomClaims, cfg: &IdpConfig) -> bool {
    let sources = cfg.claim_mappings.values().map(String::as_str);
    let mut wanted = EXPECTED_CLAIMS
        .into_iter()
        .filter(|name| !cfg.claim_mappings.contains_key(*name))
        .chain(sources);
    wanted.any(|name| !has(payload, name))
}

fn userinfo(
    cfg: &IdpConfig,
    http: &dyn FederationHttpTransport,
    url: &str,
    access_token: &str,
    id_token: &CustomClaims,
) -> Result<CustomClaims, IdentityError> {
    let mut request = get(url);
    request.headers.push(bearer(access_token));
    let more: CustomClaims = request_json(http, cfg.kind, "userinfo endpoint", &request)?;
    if more.text("sub").is_none() || more.text("sub") != id_token.text("sub") {
        return Err(IdentityError::FederationUpstreamError {
            provider: cfg.kind.label().to_string(),
            reason: "the `sub` of the userinfo answer is not the one of the ID token".to_string(),
        });
    }
    Ok(more)
}

fn lacks_identity(payload: &CustomClaims, cfg: &IdpConfig) -> bool {
    let absent = |field| absent_source(field, payload, cfg).is_some();
    address(payload, cfg).is_none() || absent("email") || absent("sub")
}

fn absent_source<'a>(field: &str, payload: &CustomClaims, cfg: &'a IdpConfig) -> Option<&'a str> {
    let source = cfg.claim_mappings.get(field)?;
    (!has(payload, source)).then_some(source.as_str())
}

fn address(payload: &CustomClaims, cfg: &IdpConfig) -> Option<String> {
    let mapped = cfg.claim_mappings.get("email");
    let mapped = mapped.and_then(|source| payload.text(source));
    let address = mapped.or_else(|| payload.text("email"))?;
    Some(address.to_ascii_lowercase())
}

fn drop_word_on_address(payload: &mut CustomClaims, cfg: &IdpConfig) {
    payload.remove("email_verified");
    if let Some(source) = cfg.claim_mappings.get("email_verified") {
        payload.remove(source);
    }
}

fn fill_in(payload: &mut CustomClaims, mut more: CustomClaims, cfg: &IdpConfig) {
    let mut missing = more.clone();
    missing.retain(|name| !has(payload, name));
    let mut together = payload.clone();
    together.extend(missing);
    let used = address(&together, cfg);
    if address(payload, cfg) != used {
        drop_word_on_address(payload, cfg);
    }
    if address(&more, cfg) != used {
        drop_word_on_address(&mut more, cfg);
    }
    more.retain(|name| !has(payload, name));
    payload.extend(more);
}

fn mapped_claims(payload: &CustomClaims, cfg: &IdpConfig) -> Result<IdTokenClaims, IdentityError> {
    let mut payload = payload.clone();
    apply_claim_mappings(&mut payload, cfg);
    serde_json::to_vec(&payload)
        .ok()
        .and_then(|mapped| serde_json::from_slice(&mapped).ok())
        .ok_or_else(|| {
            unverified(
                "parse",
                "a claim of the ID token is missing or has a wrong type",
            )
        })
}

pub(super) fn unverified(reason: &'static str, detail: impl Into<String>) -> IdentityError {
    IdentityError::FederationTokenVerificationFailed {
        reason,
        detail: detail.into(),
    }
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

pub(super) fn signed_payload<T: serde::de::DeserializeOwned>(
    cfg: &IdpConfig,
    http: &dyn FederationHttpTransport,
    id_token: &str,
) -> Result<T, IdentityError> {
    let malformed = || unverified("parse", "the ID token is not a readable signed token");
    let (signed, signature) = id_token.rsplit_once('.').ok_or_else(malformed)?;
    let (header, payload) = signed.split_once('.').ok_or_else(malformed)?;
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| malformed());
    let header: JwtHeader = serde_json::from_slice(&decode(header)?).map_err(|_| malformed())?;
    let payload = decode(payload)?;

    if !jws::is_supported(&header.alg) {
        let alg = shown(&header.alg);
        return Err(unverified(
            "algorithm",
            format!("the ID token is signed with {alg}, which Hearth does not accept"),
        ));
    }
    let jwks = fetch_jwks(cfg, http)?;
    let key = select_jwk(&jwks, &header.alg, header.kid.as_deref())?;
    jws::verify_jws(&header.alg, key, signed, signature)
        .map_err(|detail| unverified("signature", detail))?;
    serde_json::from_slice(&payload).map_err(|_| {
        unverified(
            "parse",
            "a claim of the ID token is missing or has a wrong type",
        )
    })
}

fn fetch_jwks(
    cfg: &IdpConfig,
    http: &dyn FederationHttpTransport,
) -> Result<JwksDoc, IdentityError> {
    let url = cfg
        .jwks_uri
        .as_deref()
        .ok_or_else(|| IdentityError::FederationUpstreamError {
            provider: cfg.kind.label().to_string(),
            reason: "connector has no jwks_uri".to_string(),
        })?;
    request_json(http, cfg.kind, "jwks endpoint", &get(url))
}

fn select_jwk<'a>(
    jwks: &'a JwksDoc,
    alg: &str,
    kid: Option<&str>,
) -> Result<&'a Jwk, IdentityError> {
    let named = |key: &&Jwk| kid.is_none() || key.kid.as_deref() == kid;
    let mut fitting = jwks.keys.iter().filter(named).filter(|k| jws::fits(alg, k));
    let first = fitting.next();
    let several = kid.is_none() && fitting.next().is_some();
    let id = kid.map(shown).unwrap_or_default();
    match first {
        Some(key) if !several => Ok(key),
        Some(_) => Err(unverified(
            "key",
            format!("the ID token names no key, and several keys of the provider fit {alg}"),
        )),
        None if kid.is_some() && jwks.keys.iter().any(|key| named(&key)) => Err(unverified(
            "algorithm",
            format!("the ID token is signed with {alg}, and the provider's key \"{id}\" is for another algorithm"),
        )),
        None if kid.is_some() => Err(unverified(
            "key",
            format!("the ID token is signed with the key \"{id}\", which the provider's jwks_uri does not list"),
        )),
        None => Err(unverified(
            "key",
            format!("the ID token names no key, and no key of the provider fits {alg}"),
        )),
    }
}

pub fn verify_id_token_claims(
    claims: &IdTokenClaims,
    cfg: &IdpConfig,
    state: &StateBag,
    now_unix_secs: i64,
) -> Result<(), IdentityError> {
    if claims.iss != cfg.issuer {
        let (got, expected) = (shown(&claims.iss), &cfg.issuer);
        return Err(unverified(
            "issuer",
            format!(
                "the ID token's iss is \"{got}\", and the provider's `issuer` is \"{expected}\""
            ),
        ));
    }
    if !audience_contains(claims.aud.as_ref(), &cfg.client_id) {
        let got = serde_json::to_string(&claims.aud).unwrap_or_default();
        let (got, expected) = (shown(&got), &cfg.client_id);
        return Err(unverified(
            "audience",
            format!(
                "the ID token's aud is {got}, and the provider's `client_id` is \"{expected}\""
            ),
        ));
    }
    verify_azp(claims.aud.as_ref(), claims.azp.as_deref(), &cfg.client_id)?;
    let leeway = i64::from(cfg.leeway_seconds);
    if claims.exp.saturating_add(leeway) < now_unix_secs {
        let ago = now_unix_secs.saturating_sub(claims.exp);
        return Err(unverified(
            "expired",
            format!("the ID token expired {ago} seconds ago; is the clock of both servers right?"),
        ));
    }
    if let Some(nbf) = claims.nbf {
        if nbf > now_unix_secs + leeway {
            let early = nbf.saturating_sub(now_unix_secs);
            return Err(unverified(
                "expired",
                format!("the ID token is valid in {early} seconds (nbf); is the clock of both servers right?"),
            ));
        }
    }
    match claims.nonce.as_deref() {
        Some(n) if n == state.nonce => Ok(()),
        Some(_) => Err(unverified(
            "nonce",
            "the ID token has the nonce of another sign-in",
        )),
        None => Err(unverified("nonce", "the ID token has no nonce")),
    }
}

fn verify_azp(
    aud: Option<&IdpAudience>,
    azp: Option<&str>,
    client_id: &str,
) -> Result<(), IdentityError> {
    let multi_valued = matches!(aud, Some(IdpAudience::Many(entries)) if entries.len() > 1);
    match azp {
        Some(p) if p == client_id => Ok(()),
        Some(other) => Err(unverified(
            "authorized_party",
            format!(
                "the ID token's azp is \"{}\", which is another client",
                shown(other)
            ),
        )),
        None if multi_valued => Err(unverified(
            "authorized_party",
            "the ID token has several audiences and no azp",
        )),
        None => Ok(()),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum IdpAudience {
    One(String),
    Many(Vec<AudienceEntry>),
    Other(ClaimValue),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum AudienceEntry {
    Text(String),
    Other(ClaimValue),
}

fn audience_contains(aud: Option<&IdpAudience>, client_id: &str) -> bool {
    match aud {
        Some(IdpAudience::One(aud)) => aud == client_id,
        Some(IdpAudience::Many(entries)) => entries
            .iter()
            .any(|entry| matches!(entry, AudienceEntry::Text(aud) if aud == client_id)),
        Some(IdpAudience::Other(_)) | None => false,
    }
}

fn apply_claim_mappings(payload: &mut CustomClaims, cfg: &IdpConfig) {
    let own_email = payload.text("email").map(str::to_owned);
    let word = cfg.claim_mappings.get("email_verified");
    let mapped_word = word.is_some_and(|source| has(payload, source));
    let sent = payload.clone();
    for (target, source) in &cfg.claim_mappings {
        if let Some(value) = sent.get(source).filter(|v| !v.is_null()) {
            payload.insert(target.clone(), value.clone());
        }
    }
    let same_email = match (&own_email, payload.text("email")) {
        (Some(own), Some(mapped)) => own.eq_ignore_ascii_case(mapped),
        (own, mapped) => own.as_deref() == mapped,
    };
    if !same_email && !mapped_word {
        payload.remove("email_verified");
    }
}

fn claims_to_identity(claims: &IdTokenClaims, cfg: &IdpConfig) -> ExternalIdentity {
    ExternalIdentity {
        idp_id: cfg.id.clone(),
        issuer: cfg.issuer.clone(),
        session_until: None,
        authenticated_at: None,
        external_sub: claims.sub.clone(),
        email: claims.email.clone().unwrap_or_default(),
        email_verified: claims.email_verified.unwrap_or(false),
        display_name: claims.name.clone().unwrap_or_default(),
        first_name: claims.given_name.clone().unwrap_or_default(),
        last_name: claims.family_name.clone().unwrap_or_default(),
        picture_url: claims.picture.clone(),
    }
}

pub fn verify_iss_param(
    iss_hint: Option<&str>,
    expected_issuer: &str,
) -> Result<(), IdentityError> {
    if let Some(iss) = iss_hint {
        if iss != expected_issuer {
            return Err(IdentityError::FederationIdpMixup);
        }
    }
    Ok(())
}

pub fn fuzz_parse_id_token_claims(bytes: &[u8]) -> Result<IdTokenClaims, serde_json::Error> {
    serde_json::from_slice(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, IdpId, RealmId, SystemClock, Timestamp};
    use crate::identity::federation::http::StubFederationTransport;
    use crate::identity::federation::types::FederationSecret;
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn sample_config() -> IdpConfig {
        IdpConfig {
            id: IdpId::new(Uuid::nil()),
            realm_id: RealmId::new(Uuid::nil()),
            name: "google".to_string(),
            kind: IdpKind::Oidc,
            display_name: "Google".to_string(),
            issuer: "https://accounts.google.com".to_string(),
            authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_string(),
            userinfo_endpoint: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
            jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs".to_string()),
            scopes: vec!["openid".to_string(), "email".to_string()],
            client_id: "client-abc".to_string(),
            client_secret: FederationSecret::new("sekret".to_string()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: IdpConfig::default_leeway_seconds(),
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            disabled: false,
            allow_new_users: false,
            apple: None,
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        }
    }

    fn sample_state(nonce: &str, verifier: &str) -> StateBag {
        StateBag {
            state_token: "st".to_string(),
            realm_id: RealmId::new(Uuid::nil()),
            idp_id: IdpId::new(Uuid::nil()),
            nonce: nonce.to_string(),
            pkce_verifier: verifier.to_string(),
            return_to: "/ui/account".to_string(),
            expires_at: Timestamp::from_micros(0),
            apple_user_json: None,
            fresh: None,
            replaces: None,
        }
    }

    fn sample_claims(nonce: &str, now: i64) -> IdTokenClaims {
        IdTokenClaims {
            iss: "https://accounts.google.com".to_string(),
            sub: "ext-sub-123".to_string(),
            aud: Some(IdpAudience::One("client-abc".to_string())),
            azp: None,
            nbf: None,
            exp: now + 600,
            iat: Some(now),
            auth_time: None,
            nonce: Some(nonce.to_string()),
            email: Some("alice@example.com".to_string()),
            email_verified: Some(true),
            name: Some("Alice".to_string()),
            given_name: None,
            family_name: None,
            picture: Some("https://pic/".to_string()),
        }
    }

    #[test]
    fn single_audience_without_azp_is_accepted() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let claims = sample_claims("n1", 1_000);
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_000).is_ok());
    }

    #[test]
    fn multi_audience_with_foreign_azp_is_rejected() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let mut claims = sample_claims("n1", 1_000);
        claims.aud = Some(audience(serde_json::json!(["client-abc", "other-rp"])));
        claims.azp = Some("other-rp".to_string());
        assert!(
            matches!(
                verify_id_token_claims(&claims, &cfg, &state, 1_000),
                Err(IdentityError::FederationTokenVerificationFailed { .. })
            ),
            "an ID token authorized to another party must not verify"
        );
    }

    #[test]
    fn multi_audience_without_azp_is_rejected() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let mut claims = sample_claims("n1", 1_000);
        claims.aud = Some(audience(serde_json::json!(["client-abc", "other-rp"])));
        claims.azp = None;
        assert!(matches!(
            verify_id_token_claims(&claims, &cfg, &state, 1_000),
            Err(IdentityError::FederationTokenVerificationFailed { .. })
        ));
    }

    #[test]
    fn multi_audience_with_our_azp_is_accepted() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let mut claims = sample_claims("n1", 1_000);
        claims.aud = Some(audience(serde_json::json!(["client-abc", "other-rp"])));
        claims.azp = Some("client-abc".to_string());
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_000).is_ok());
    }

    #[test]
    fn single_audience_with_foreign_azp_is_rejected() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let mut claims = sample_claims("n1", 1_000);
        claims.azp = Some("other-rp".to_string());
        assert!(matches!(
            verify_id_token_claims(&claims, &cfg, &state, 1_000),
            Err(IdentityError::FederationTokenVerificationFailed { .. })
        ));
    }

    #[test]
    fn single_element_array_audience_needs_no_azp() {
        let cfg = sample_config();
        let state = sample_state("n1", "v1");
        let mut claims = sample_claims("n1", 1_000);
        claims.aud = Some(audience(serde_json::json!(["client-abc"])));
        claims.azp = None;
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_000).is_ok());
    }

    #[test]
    fn discovery_parses_google_style_document() {
        let body = r#"{
          "issuer": "https://accounts.google.com",
          "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
          "token_endpoint": "https://oauth2.googleapis.com/token",
          "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
          "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
          "response_types_supported": ["code"],
          "id_token_signing_alg_values_supported": ["RS256"]
        }"#;
        let doc: DiscoveryDocument = serde_json::from_str(body).expect("parse");
        assert_eq!(doc.issuer, "https://accounts.google.com");
        assert_eq!(doc.token_endpoint, "https://oauth2.googleapis.com/token");
        assert_eq!(
            doc.userinfo_endpoint.as_deref(),
            Some("https://openidconnect.googleapis.com/v1/userinfo")
        );
    }

    #[test]
    fn discovery_tolerates_missing_userinfo_endpoint() {
        let body = r#"{
          "issuer": "https://idp.example",
          "authorization_endpoint": "https://idp.example/auth",
          "token_endpoint": "https://idp.example/token",
          "jwks_uri": "https://idp.example/jwks"
        }"#;
        let doc: DiscoveryDocument = serde_json::from_str(body).expect("parse");
        assert!(doc.userinfo_endpoint.is_none());
    }

    #[test]
    fn jwks_parses_rsa_keys() {
        let body = r#"{
          "keys": [
            {
              "kty": "RSA",
              "alg": "RS256",
              "kid": "abc",
              "n": "x...",
              "e": "AQAB"
            }
          ]
        }"#;
        let jwks: JwksDoc = serde_json::from_str(body).expect("parse");
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kid.as_deref(), Some("abc"));
        assert_eq!(jwks.keys[0].alg.as_deref(), Some("RS256"));
    }

    #[test]
    fn select_jwk_by_kid_exact_match() {
        let jwks = JwksDoc {
            keys: vec![
                Jwk {
                    kty: "RSA".into(),
                    alg: Some("RS256".into()),
                    kid: Some("k1".into()),
                    n: Some("n1".into()),
                    e: Some("AQAB".into()),
                    x: None,
                    crv: None,
                    y: None,
                },
                Jwk {
                    kty: "RSA".into(),
                    alg: Some("RS256".into()),
                    kid: Some("k2".into()),
                    n: Some("n2".into()),
                    e: Some("AQAB".into()),
                    x: None,
                    crv: None,
                    y: None,
                },
            ],
        };
        assert_eq!(
            select_jwk(&jwks, "RS256", Some("k2"))
                .expect("k2 jwk")
                .n
                .as_deref(),
            Some("n2")
        );
        assert!(select_jwk(&jwks, "RS256", Some("missing")).is_err());
    }

    #[test]
    fn select_jwk_falls_back_to_single_key_when_kid_absent() {
        let jwks = JwksDoc {
            keys: vec![Jwk {
                kty: "RSA".into(),
                alg: None,
                kid: None,
                n: Some("n".into()),
                e: Some("AQAB".into()),
                x: None,
                crv: None,
                y: None,
            }],
        };
        assert!(select_jwk(&jwks, "RS256", None).is_ok());
    }

    #[test]
    fn select_jwk_refuses_ambiguous_no_kid_lookup() {
        let jwks = JwksDoc {
            keys: vec![
                Jwk {
                    kty: "RSA".into(),
                    alg: None,
                    kid: Some("k1".into()),
                    n: Some("n1".into()),
                    e: Some("AQAB".into()),
                    x: None,
                    crv: None,
                    y: None,
                },
                Jwk {
                    kty: "RSA".into(),
                    alg: None,
                    kid: Some("k2".into()),
                    n: Some("n2".into()),
                    e: Some("AQAB".into()),
                    x: None,
                    crv: None,
                    y: None,
                },
            ],
        };
        assert!(select_jwk(&jwks, "RS256", None).is_err());
    }

    #[test]
    fn claims_valid_pass_verification() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let claims = sample_claims("nnn", 1_700_000_000);
        verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).expect("valid claims");
    }

    #[test]
    fn claims_reject_wrong_issuer() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.iss = "https://evil.example".to_string();
        assert!(matches!(
            verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000),
            Err(IdentityError::FederationTokenVerificationFailed { .. })
        ));
    }

    #[test]
    fn claims_reject_wrong_audience_string() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.aud = Some(IdpAudience::One("other-client".to_string()));
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn claims_accept_audience_array_containing_client() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.aud = Some(audience(serde_json::json!(["other", "client-abc"])));
        claims.azp = Some("client-abc".to_string());
        verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).expect("aud array ok");
    }

    #[test]
    fn claims_reject_expired_beyond_skew() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.exp = 1_700_000_000;
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_700_000_090).is_err());
    }

    #[test]
    fn claims_with_the_largest_expiry_do_not_overflow() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.exp = i64::MAX;
        verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).expect("not expired");
    }

    #[test]
    fn claims_accept_expired_within_skew() {
        let cfg = sample_config();
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.exp = 1_700_000_000;
        verify_id_token_claims(&claims, &cfg, &state, 1_700_000_030).expect("skew ok");
    }

    #[test]
    fn claims_accept_the_largest_expiry() {
        let state = sample_state("nnn", "vvv");
        let mut claims = sample_claims("nnn", 1_700_000_000);
        claims.exp = i64::MAX;
        verify_id_token_claims(&claims, &sample_config(), &state, 1_700_000_000).expect("valid");
    }

    #[test]
    fn claims_reject_nonce_mismatch() {
        let cfg = sample_config();
        let state = sample_state("expected", "vvv");
        let claims = sample_claims("different", 1_700_000_000);
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn claims_reject_missing_nonce_when_expected() {
        let cfg = sample_config();
        let state = sample_state("expected", "vvv");
        let mut claims = sample_claims("expected", 1_700_000_000);
        claims.nonce = None;
        assert!(verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn begin_emits_url_with_required_params() {
        let cfg = sample_config();
        let state = sample_state("nonce-xyz", "verifier-abc");
        let url = build_authorize_url(&cfg, "https://hearth.local/callback", &state).0;
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=client-abc"));
        assert!(url.contains("state=st"));
        assert!(url.contains("nonce=nonce-xyz"));
        assert!(url.contains("code_challenge="));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("scope=openid+email") || url.contains("scope=openid%20email"));
        assert!(!url.contains("verifier-abc"));
    }

    #[test]
    fn begin_preserves_existing_query_string_in_authorization_endpoint() {
        let mut cfg = sample_config();
        cfg.authorization_endpoint = "https://idp.example/auth?tenant=acme".to_string();
        let state = sample_state("n", "v");
        let url = build_authorize_url(&cfg, "https://h/cb", &state).0;
        assert!(url.starts_with("https://idp.example/auth?tenant=acme&"));
        assert!(url.contains("client_id=client-abc"));
    }

    #[test]
    fn exchange_rejects_token_endpoint_5xx() {
        let cfg = sample_config();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub("POST", cfg.token_endpoint.clone(), 500, "oops");
        let state = sample_state("n", "v");
        let result = exchange_code(
            &cfg,
            &*stub,
            "https://h/cb",
            "code-xyz",
            &state,
            SystemClock.now(),
        );
        assert!(matches!(
            result,
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    #[test]
    fn exchange_rejects_token_endpoint_garbage_body() {
        let cfg = sample_config();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub("POST", cfg.token_endpoint.clone(), 200, "not json");
        let state = sample_state("n", "v");
        let result = exchange_code(
            &cfg,
            &*stub,
            "https://h/cb",
            "code",
            &state,
            SystemClock.now(),
        );
        assert!(matches!(
            result,
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    #[test]
    fn exchange_rejects_non_rs256_algorithm() {
        let cfg = sample_config();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"iss":"whatever"}"#);
        let jwt = format!("{header}.{payload}.signature");
        let body = serde_json::json!({ "id_token": jwt }).to_string();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub("POST", cfg.token_endpoint.clone(), 200, body);
        let state = sample_state("n", "v");
        assert!(matches!(
            exchange_code(
                &cfg,
                &*stub,
                "https://h/cb",
                "code",
                &state,
                SystemClock.now()
            ),
            Err(IdentityError::FederationTokenVerificationFailed { .. })
        ));
    }

    #[test]
    fn exchange_rejects_malformed_jwt_structure() {
        let cfg = sample_config();
        let body = serde_json::json!({ "id_token": "not-a-jwt" }).to_string();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub("POST", cfg.token_endpoint.clone(), 200, body);
        let state = sample_state("n", "v");
        assert!(matches!(
            exchange_code(
                &cfg,
                &*stub,
                "https://h/cb",
                "code",
                &state,
                SystemClock.now()
            ),
            Err(IdentityError::FederationTokenVerificationFailed { .. })
        ));
    }

    #[test]
    fn claims_to_identity_propagates_fields() {
        let cfg = sample_config();
        let claims = sample_claims("n", 1_000);
        let id = claims_to_identity(&claims, &cfg);
        assert_eq!(id.external_sub, "ext-sub-123");
        assert_eq!(id.email, "alice@example.com");
        assert!(id.email_verified);
        assert_eq!(id.display_name, "Alice");
        assert_eq!(id.picture_url.as_deref(), Some("https://pic/"));
        assert_eq!(id.idp_id, cfg.id);
    }

    #[test]
    fn apply_claim_mappings_renames_upn_to_email() {
        let mut cfg = sample_config();
        cfg.claim_mappings
            .insert("email".to_string(), "upn".to_string());
        let mut payload = claims_object(serde_json::json!({
            "iss": "https://accounts.google.com",
            "sub": "ext-1",
            "upn": "alice@corp.example",
            "exp": 9_999_999_999i64,
        }));
        apply_claim_mappings(&mut payload, &cfg);
        assert_eq!(payload.text("email"), Some("alice@corp.example"));
        assert_eq!(payload.text("upn"), Some("alice@corp.example"));
    }

    #[test]
    fn every_mapping_reads_the_claims_as_the_provider_sent_them() {
        let mut cfg = sample_config();
        for (target, source) in [("email", "upn"), ("sub", "email")] {
            cfg.claim_mappings
                .insert(target.to_string(), source.to_string());
        }
        let mut payload = claims_object(serde_json::json!({
            "sub": "ext-1",
            "email": "alice@mail.example",
            "upn": "alice@corp.example",
        }));
        apply_claim_mappings(&mut payload, &cfg);
        assert_eq!(payload.text("email"), Some("alice@corp.example"));
        assert_eq!(payload.text("sub"), Some("alice@mail.example"));
    }

    #[test]
    fn apply_claim_mappings_no_op_when_source_absent() {
        let mut cfg = sample_config();
        cfg.claim_mappings
            .insert("email".to_string(), "upn".to_string());
        let mut payload = claims_object(serde_json::json!({ "sub": "ext-1" }));
        apply_claim_mappings(&mut payload, &cfg);
        assert!(!payload.contains("email"));
    }

    #[test]
    fn apply_claim_mappings_is_no_op_when_mappings_empty() {
        let cfg = sample_config();
        let mut payload = claims_object(serde_json::json!({ "email": "original@example.com" }));
        apply_claim_mappings(&mut payload, &cfg);
        assert_eq!(payload.text("email"), Some("original@example.com"));
    }

    #[test]
    fn audience_contains_string_and_array_forms() {
        let one = audience(serde_json::json!("abc"));
        assert!(audience_contains(Some(&one), "abc"));
        assert!(!audience_contains(Some(&one), "def"));
        let many = audience(serde_json::json!(["x", "abc"]));
        assert!(audience_contains(Some(&many), "abc"));
        assert!(!audience_contains(
            Some(&audience(serde_json::json!(["x", "y"]))),
            "abc"
        ));
        assert!(!audience_contains(None, "abc"));
    }

    #[test]
    fn an_audience_of_any_json_shape_parses_and_round_trips() {
        for json in [r#""abc""#, r#"["abc",5,null]"#, "5", r#"{"a":1}"#] {
            let aud: IdpAudience = serde_json::from_str(json).expect("audience");
            assert_eq!(serde_json::to_string(&aud).expect("serialize"), json);
        }
        let mixed = audience(serde_json::json!(["abc", 5]));
        assert!(audience_contains(Some(&mixed), "abc"));
        assert!(!audience_contains(
            Some(&audience(serde_json::json!(5))),
            "5"
        ));
    }

    #[test]
    fn mapped_claims_reach_the_typed_id_token_claims() {
        let mut cfg = sample_config();
        cfg.claim_mappings
            .insert("email".to_string(), "upn".to_string());
        let mut payload = claims_object(serde_json::json!({
            "iss": "https://issuer",
            "sub": "ext-1",
            "aud": ["client-abc", "other"],
            "exp": 10,
            "upn": "alice@corp.example",
        }));
        apply_claim_mappings(&mut payload, &cfg);
        let claims: IdTokenClaims =
            serde_json::from_slice(&serde_json::to_vec(&payload).expect("serialize"))
                .expect("typed claims");
        assert_eq!(claims.email.as_deref(), Some("alice@corp.example"));
        assert!(audience_contains(claims.aud.as_ref(), "client-abc"));
    }

    fn audience(value: serde_json::Value) -> IdpAudience {
        serde_json::from_value(value).expect("audience")
    }

    fn claims_object(value: serde_json::Value) -> CustomClaims {
        serde_json::from_value(value).expect("claims object")
    }
}
