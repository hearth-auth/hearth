use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::core::Timestamp;
use crate::identity::federation::connector::{AuthorizeUrl, IdpConnector};
use crate::identity::federation::fresh::auth_time;
use crate::identity::federation::http::{FedHttpRequest, FederationHttpTransport};
use crate::identity::federation::oidc::{
    audience_contains, verify_rs256, IdpAudience, Jwk, JwksDoc,
};
use crate::identity::federation::types::{
    AppleConfig, ExternalIdentity, IdpConfig, IdpKind, StateBag,
};
use crate::identity::IdentityError;

pub struct AppleConnector {
    config: IdpConfig,
    apple: AppleConfig,
    http: Arc<dyn FederationHttpTransport>,
    redirect_uri: String,
}

impl AppleConnector {
    pub fn new(
        config: IdpConfig,
        http: Arc<dyn FederationHttpTransport>,
        redirect_uri: String,
    ) -> Result<Self, IdentityError> {
        let apple = config
            .apple
            .clone()
            .ok_or_else(|| IdentityError::InvalidInput {
                reason: "Apple IdP connector requires apple.team_id / key_id / private_key_pem"
                    .to_string(),
            })?;
        Ok(Self {
            config,
            apple,
            http,
            redirect_uri,
        })
    }
}

impl IdpConnector for AppleConnector {
    fn kind(&self) -> IdpKind {
        IdpKind::Apple
    }

    fn display_name(&self) -> &str {
        &self.config.display_name
    }

    fn begin(&self, state: &StateBag) -> Result<AuthorizeUrl, IdentityError> {
        let scopes = self.config.scopes.join(" ");
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("response_mode", "form_post")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &scopes)
            .append_pair("state", &state.state_token)
            .append_pair("nonce", &state.nonce)
            .finish();
        let sep = if self.config.authorization_endpoint.contains('?') {
            "&"
        } else {
            "?"
        };
        Ok(AuthorizeUrl(format!(
            "{}{sep}{query}",
            self.config.authorization_endpoint
        )))
    }

    fn exchange(
        &self,
        code: &str,
        state: &StateBag,
        now: Timestamp,
    ) -> Result<ExternalIdentity, IdentityError> {
        let client_secret = build_client_secret_jwt(
            &self.apple.team_id,
            &self.apple.key_id,
            &self.config.client_id,
            self.apple.private_key_pem.expose_secret(),
            now,
        )?;

        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", &client_secret)
            .finish();
        let token_resp = self.http.send(&FedHttpRequest {
            method: "POST",
            url: self.config.token_endpoint.clone(),
            headers: vec![("Accept".to_string(), "application/json".to_string())],
            body: body.into_bytes(),
            content_type: Some("application/x-www-form-urlencoded".to_string()),
        })?;
        if token_resp.status < 200 || token_resp.status >= 300 {
            return Err(IdentityError::FederationUpstreamError {
                provider: IdpKind::Apple.label().to_string(),
                reason: format!("token endpoint returned {}", token_resp.status),
            });
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let parsed: TokenResponse = serde_json::from_str(&token_resp.body).map_err(|e| {
            IdentityError::FederationUpstreamError {
                provider: IdpKind::Apple.label().to_string(),
                reason: format!("invalid token response: {e}"),
            }
        })?;

        let (header_b64, payload_b64, _) = split_jwt(&parsed.id_token)?;
        let header: JwtHeader = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(header_b64)
                .map_err(|_| IdentityError::FederationTokenVerificationFailed)?,
        )
        .map_err(|_| IdentityError::FederationTokenVerificationFailed)?;

        if header.alg != "RS256" {
            return Err(IdentityError::FederationTokenVerificationFailed);
        }

        let jwks = fetch_apple_jwks(&self.config, &*self.http)?;
        let key = select_jwk(&jwks, header.kid.as_deref())
            .ok_or(IdentityError::FederationTokenVerificationFailed)?;
        verify_rs256(&parsed.id_token, key)
            .map_err(|_| IdentityError::FederationTokenVerificationFailed)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| IdentityError::FederationTokenVerificationFailed)?;
        let claims: AppleIdTokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| IdentityError::FederationTokenVerificationFailed)?;

        verify_apple_claims(&claims, &self.config, state, now.as_secs())?;

        let (first_name, last_name) = extract_name(state.apple_user_json.as_deref());

        let email = claims.email.clone().unwrap_or_default();
        let email_verified = claims.email_verified_as_bool().unwrap_or(false);
        let display_name = build_display_name(first_name.as_deref(), last_name.as_deref(), &email);

        Ok(ExternalIdentity {
            idp_id: self.config.id.clone(),
            issuer: self.config.issuer.clone(),
            session_until: None,
            authenticated_at: auth_time(&payload_bytes, now),
            external_sub: claims.sub.clone(),
            email,
            email_verified,
            display_name,
            first_name: first_name.unwrap_or_default(),
            last_name: last_name.unwrap_or_default(),
            picture_url: None,
        })
    }
}

#[derive(Serialize)]
struct ClientSecretHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct ClientSecretClaims<'a> {
    aud: &'static str,
    exp: i64,
    iat: i64,
    iss: &'a str,
    sub: &'a str,
}

pub(crate) fn build_client_secret_jwt(
    team_id: &str,
    key_id: &str,
    client_id: &str,
    private_key_pem: &str,
    now: Timestamp,
) -> Result<String, IdentityError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let key_pair = load_private_key(private_key_pem)?;

    let now = now.as_secs();
    let header = ClientSecretHeader {
        alg: "ES256",
        kid: key_id,
    };
    let payload = ClientSecretClaims {
        aud: "https://appleid.apple.com",
        exp: now + 300,
        iat: now,
        iss: team_id,
        sub: client_id,
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&header)
            .map_err(|_| IdentityError::FederationUpstreamError {
                provider: IdpKind::Apple.label().to_string(),
                reason: "header serialization failed".to_string(),
            })?
            .as_bytes(),
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&payload)
            .map_err(|_| IdentityError::FederationUpstreamError {
                provider: IdpKind::Apple.label().to_string(),
                reason: "payload serialization failed".to_string(),
            })?
            .as_bytes(),
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = key_pair.sign(&rng, signing_input.as_bytes()).map_err(|_| {
        IdentityError::FederationUpstreamError {
            provider: IdpKind::Apple.label().to_string(),
            reason: "ES256 signing failed".to_string(),
        }
    })?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{signing_input}.{sig_b64}"))
}

fn load_private_key(
    private_key_pem: &str,
) -> Result<aws_lc_rs::signature::EcdsaKeyPair, IdentityError> {
    let der = pem_to_der(private_key_pem)?;
    aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &der,
    )
    .map_err(|_| IdentityError::FederationUpstreamError {
        provider: IdpKind::Apple.label().to_string(),
        reason: "failed to load Apple private key".to_string(),
    })
}

pub fn validate_private_key_pem(private_key_pem: &str) -> Result<(), IdentityError> {
    load_private_key(private_key_pem).map(|_| ())
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, IdentityError> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    BASE64_STD
        .decode(b64.trim())
        .map_err(|_| IdentityError::FederationUpstreamError {
            provider: IdpKind::Apple.label().to_string(),
            reason: "invalid Apple private key PEM (expected PKCS#8 base64)".to_string(),
        })
}

fn select_jwk<'a>(jwks: &'a JwksDoc, kid: Option<&str>) -> Option<&'a Jwk> {
    if let Some(k) = kid {
        jwks.keys.iter().find(|j| j.kid.as_deref() == Some(k))
    } else if jwks.keys.len() == 1 {
        jwks.keys.first()
    } else {
        None
    }
}

fn fetch_apple_jwks(
    cfg: &IdpConfig,
    http: &dyn FederationHttpTransport,
) -> Result<JwksDoc, IdentityError> {
    let url = cfg
        .jwks_uri
        .as_deref()
        .ok_or_else(|| IdentityError::FederationUpstreamError {
            provider: IdpKind::Apple.label().to_string(),
            reason: "Apple IdP config has no jwks_uri".to_string(),
        })?;
    let resp = http.send(&FedHttpRequest {
        method: "GET",
        url: url.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
        content_type: None,
    })?;
    if resp.status < 200 || resp.status >= 300 {
        return Err(IdentityError::FederationUpstreamError {
            provider: IdpKind::Apple.label().to_string(),
            reason: format!("JWKS endpoint returned {}", resp.status),
        });
    }
    serde_json::from_str(&resp.body).map_err(|e| IdentityError::FederationUpstreamError {
        provider: IdpKind::Apple.label().to_string(),
        reason: format!("invalid JWKS document: {e}"),
    })
}

#[derive(Debug, Deserialize)]
struct AppleIdTokenClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: Option<IdpAudience>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<AppleEmailVerified>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AppleEmailVerified {
    Flag(bool),
    Text(String),
    Other(serde::de::IgnoredAny),
}

impl AppleIdTokenClaims {
    fn email_verified_as_bool(&self) -> Option<bool> {
        match &self.email_verified {
            Some(AppleEmailVerified::Flag(b)) => Some(*b),
            Some(AppleEmailVerified::Text(s)) => Some(s == "true"),
            Some(AppleEmailVerified::Other(_)) | None => None,
        }
    }
}

fn verify_apple_claims(
    claims: &AppleIdTokenClaims,
    cfg: &IdpConfig,
    state: &StateBag,
    now_unix_secs: i64,
) -> Result<(), IdentityError> {
    if claims.iss != cfg.issuer {
        return Err(IdentityError::FederationTokenVerificationFailed);
    }
    if !audience_contains(claims.aud.as_ref(), &cfg.client_id) {
        return Err(IdentityError::FederationTokenVerificationFailed);
    }
    crate::identity::federation::oidc::verify_azp(
        claims.aud.as_ref(),
        claims.azp.as_deref(),
        &cfg.client_id,
    )?;
    let leeway = i64::from(cfg.leeway_seconds);
    if claims.exp.saturating_add(leeway) < now_unix_secs {
        return Err(IdentityError::FederationTokenVerificationFailed);
    }
    if let Some(nbf) = claims.nbf {
        if nbf > now_unix_secs + leeway {
            return Err(IdentityError::FederationTokenVerificationFailed);
        }
    }
    match claims.nonce.as_deref() {
        Some(n) if n == state.nonce => {}
        _ => return Err(IdentityError::FederationTokenVerificationFailed),
    }
    Ok(())
}

fn extract_name(user_json: Option<&str>) -> (Option<String>, Option<String>) {
    let json = match user_json {
        Some(j) if !j.is_empty() => j,
        _ => return (None, None),
    };
    #[derive(Deserialize)]
    struct UserName {
        #[serde(rename = "firstName", default)]
        first: Option<String>,
        #[serde(rename = "lastName", default)]
        last: Option<String>,
    }
    #[derive(Deserialize)]
    struct UserJson {
        #[serde(default)]
        name: Option<UserName>,
    }
    let parsed: UserJson = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return (None, None),
    };
    let Some(name) = parsed.name else {
        return (None, None);
    };
    let first = name.first.filter(|s| !s.is_empty());
    let last = name.last.filter(|s| !s.is_empty());
    (first, last)
}

fn build_display_name(first: Option<&str>, last: Option<&str>, email: &str) -> String {
    match (first, last) {
        (Some(f), Some(l)) => format!("{f} {l}"),
        (Some(f), None) => f.to_string(),
        (None, Some(l)) => l.to_string(),
        (None, None) => email
            .split_once('@')
            .map(|(local, _)| local.to_string())
            .unwrap_or_default(),
    }
}

fn split_jwt(jwt: &str) -> Result<(&str, &str, &str), IdentityError> {
    let mut parts = jwt.splitn(3, '.');
    let header = parts
        .next()
        .ok_or(IdentityError::FederationTokenVerificationFailed)?;
    let payload = parts
        .next()
        .ok_or(IdentityError::FederationTokenVerificationFailed)?;
    let sig = parts
        .next()
        .ok_or(IdentityError::FederationTokenVerificationFailed)?;
    if parts.next().is_some() {
        return Err(IdentityError::FederationTokenVerificationFailed);
    }
    Ok((header, payload, sig))
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, IdpId, RealmId, SystemClock, Timestamp};
    use crate::identity::federation::http::StubFederationTransport;
    use crate::identity::federation::types::{AppleConfig, FederationSecret};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use uuid::Uuid;

    fn apple_config() -> IdpConfig {
        IdpConfig {
            id: IdpId::new(Uuid::nil()),
            realm_id: RealmId::new(Uuid::nil()),
            name: "apple".to_string(),
            kind: IdpKind::Apple,
            display_name: "Apple".to_string(),
            issuer: "https://appleid.apple.com".to_string(),
            authorization_endpoint: "https://appleid.apple.com/auth/authorize".to_string(),
            token_endpoint: "https://appleid.apple.com/auth/token".to_string(),
            userinfo_endpoint: None,
            jwks_uri: Some("https://appleid.apple.com/auth/keys".to_string()),
            scopes: vec!["name".to_string(), "email".to_string()],
            client_id: "com.example.app".to_string(),
            client_secret: FederationSecret::new(String::new()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: IdpConfig::default_leeway_seconds(),
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            disabled: false,
            allow_new_users: false,
            apple: Some(AppleConfig {
                team_id: "TEAM123456".to_string(),
                key_id: "KEY123456".to_string(),
                private_key_pem: FederationSecret::new(test_p256_pkcs8_pem()),
            }),
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        }
    }

    fn sample_state(nonce: &str) -> StateBag {
        StateBag {
            state_token: "st".to_string(),
            realm_id: RealmId::new(Uuid::nil()),
            idp_id: IdpId::new(Uuid::nil()),
            nonce: nonce.to_string(),
            pkce_verifier: "v".to_string(),
            return_to: "/ui/account".to_string(),
            expires_at: Timestamp::from_micros(0),
            apple_user_json: None,
            fresh: None,
        }
    }

    fn test_p256_pkcs8_pem() -> String {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let b64 = BASE64_STD.encode(doc.as_ref());
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
    }

    #[test]
    fn begin_emits_form_post_response_mode() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        let conn =
            AppleConnector::new(cfg, stub, "https://hearth.local/cb".to_string()).expect("new");
        let state = sample_state("nonce-abc");
        let url = conn.begin(&state).expect("begin").0;

        assert!(url.starts_with("https://appleid.apple.com/auth/authorize?"));
        assert!(
            url.contains("response_mode=form_post"),
            "must set form_post"
        );
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=com.example.app"));
        assert!(url.contains("state=st"));
        assert!(url.contains("nonce=nonce-abc"));
        assert!(
            !url.contains("code_challenge"),
            "Apple does not support PKCE"
        );
    }

    #[test]
    fn begin_includes_name_email_scope() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        let state = sample_state("n");
        let url = conn.begin(&state).expect("begin").0;
        assert!(
            url.contains("scope=name+email") || url.contains("scope=name%20email"),
            "scope must include name and email"
        );
    }

    #[test]
    fn client_secret_jwt_has_correct_header_and_claims() {
        let pem = test_p256_pkcs8_pem();
        let jwt = build_client_secret_jwt(
            "TEAM123",
            "KID456",
            "com.example.app",
            &pem,
            SystemClock.now(),
        )
        .expect("build jwt");

        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT must have three parts");

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("decode header"))
                .expect("parse header");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KID456");

        let payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("decode payload"))
                .expect("parse payload");
        assert_eq!(payload["iss"], "TEAM123");
        assert_eq!(payload["sub"], "com.example.app");
        assert_eq!(payload["aud"], "https://appleid.apple.com");
        let iat = payload["iat"].as_i64().expect("iat");
        let exp = payload["exp"].as_i64().expect("exp");
        assert!(exp > iat, "exp must be after iat");
        assert_eq!(exp - iat, 300, "expiry window must be 5 minutes");
        assert_eq!(
            String::from_utf8(URL_SAFE_NO_PAD.decode(parts[0]).expect("decode header"))
                .expect("utf8"),
            r#"{"alg":"ES256","kid":"KID456"}"#
        );
        assert_eq!(
            String::from_utf8(URL_SAFE_NO_PAD.decode(parts[1]).expect("decode payload"))
                .expect("utf8"),
            payload.to_string(),
            "claims are written in name order, as the json! macro wrote them"
        );
    }

    #[test]
    fn client_secret_jwt_rejects_invalid_pem() {
        assert!(matches!(
            build_client_secret_jwt("T", "K", "c", "not-a-pem", SystemClock.now()),
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    #[test]
    fn extract_name_parses_first_and_last() {
        let json = r#"{"name":{"firstName":"Alice","lastName":"Smith"},"email":"a@b.c"}"#;
        let (first, last) = extract_name(Some(json));
        assert_eq!(first.as_deref(), Some("Alice"));
        assert_eq!(last.as_deref(), Some("Smith"));
    }

    #[test]
    fn extract_name_handles_missing_last() {
        let json = r#"{"name":{"firstName":"Bob"}}"#;
        let (first, last) = extract_name(Some(json));
        assert_eq!(first.as_deref(), Some("Bob"));
        assert!(last.is_none());
    }

    #[test]
    fn extract_name_returns_none_for_absent() {
        let (first, last) = extract_name(None);
        assert!(first.is_none());
        assert!(last.is_none());
    }

    #[test]
    fn extract_name_returns_none_for_empty_string() {
        let (first, last) = extract_name(Some(""));
        assert!(first.is_none());
        assert!(last.is_none());
    }

    #[test]
    fn extract_name_returns_none_for_invalid_json() {
        let (first, last) = extract_name(Some("not json"));
        assert!(first.is_none());
        assert!(last.is_none());
    }

    #[test]
    fn display_name_from_full_name() {
        assert_eq!(
            build_display_name(Some("Alice"), Some("Smith"), "a@b.c"),
            "Alice Smith"
        );
    }

    #[test]
    fn display_name_from_first_only() {
        assert_eq!(build_display_name(Some("Alice"), None, "a@b.c"), "Alice");
    }

    #[test]
    fn display_name_from_email_when_no_name() {
        assert_eq!(build_display_name(None, None, "alice@example.com"), "alice");
    }

    #[test]
    fn the_sign_in_time_of_apple_is_kept() {
        let now = SystemClock.now();
        let key = crate::identity::tokens::RsaSigningKey::generate("apple", 1, now).expect("key");
        let cfg = apple_config();
        let part = |json: serde_json::Value| URL_SAFE_NO_PAD.encode(json.to_string());
        let signed = format!(
            "{}.{}",
            part(serde_json::json!({ "alg": "RS256", "kid": "k" })),
            part(serde_json::json!({
                "iss": cfg.issuer,
                "aud": cfg.client_id,
                "sub": "person-1",
                "exp": now.as_secs() + 600,
                "nonce": "n",
                "auth_time": now.as_secs() - 7_200,
            })),
        );
        let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()).expect("sign"));
        let jwk = key.to_jwk().expect("jwk");
        let stub = Arc::new(StubFederationTransport::new());
        let token = serde_json::json!({ "id_token": format!("{signed}.{signature}") });
        stub.stub("POST", cfg.token_endpoint.clone(), 200, token.to_string());
        let jwks = serde_json::json!({ "keys": [
            { "kty": "RSA", "alg": "RS256", "kid": "k", "n": jwk.n, "e": jwk.e }
        ]});
        let jwks_uri = cfg.jwks_uri.clone().expect("jwks_uri");
        stub.stub("GET", jwks_uri, 200, jwks.to_string());

        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        let identity = conn.exchange("code", &sample_state("n"), now);
        let at = identity
            .expect("exchange")
            .authenticated_at
            .expect("a time");
        assert_eq!(at.as_secs(), now.as_secs() - 7_200);
    }

    #[test]
    fn exchange_rejects_token_endpoint_5xx() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub(
            "POST",
            "https://appleid.apple.com/auth/token".to_string(),
            500,
            "error",
        );
        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        assert!(matches!(
            conn.exchange("code", &sample_state("n"), SystemClock.now()),
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    #[test]
    fn exchange_rejects_token_endpoint_garbage_body() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        stub.stub(
            "POST",
            "https://appleid.apple.com/auth/token".to_string(),
            200,
            "not json",
        );
        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        assert!(matches!(
            conn.exchange("code", &sample_state("n"), SystemClock.now()),
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    #[test]
    fn exchange_rejects_non_rs256_id_token() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"iss":"x"}"#);
        let token_body = serde_json::json!({"id_token": format!("{hdr}.{pay}.sig")}).to_string();
        stub.stub(
            "POST",
            "https://appleid.apple.com/auth/token".to_string(),
            200,
            token_body,
        );
        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        assert!(matches!(
            conn.exchange("code", &sample_state("n"), SystemClock.now()),
            Err(IdentityError::FederationTokenVerificationFailed)
        ));
    }

    #[test]
    fn exchange_rejects_malformed_jwt() {
        let cfg = apple_config();
        let stub = Arc::new(StubFederationTransport::new());
        let token_body = serde_json::json!({"id_token": "not.a.jwt.at.all"}).to_string();
        stub.stub(
            "POST",
            "https://appleid.apple.com/auth/token".to_string(),
            200,
            token_body,
        );
        let conn = AppleConnector::new(cfg, stub, "https://h/cb".to_string()).expect("new");
        assert!(matches!(
            conn.exchange("code", &sample_state("n"), SystemClock.now()),
            Err(IdentityError::FederationTokenVerificationFailed)
        ));
    }

    #[test]
    fn new_fails_when_apple_config_absent() {
        let mut cfg = apple_config();
        cfg.apple = None;
        let stub = Arc::new(StubFederationTransport::new());
        assert!(matches!(
            AppleConnector::new(cfg, stub, "https://h/cb".to_string()),
            Err(IdentityError::InvalidInput { .. })
        ));
    }

    #[test]
    fn pem_to_der_strips_headers() {
        let pem = test_p256_pkcs8_pem();
        let der = pem_to_der(&pem).expect("parse");
        assert!(der.len() > 100, "DER must be non-trivial");
    }

    #[test]
    fn pem_to_der_rejects_garbage() {
        assert!(matches!(
            pem_to_der("garbage"),
            Err(IdentityError::FederationUpstreamError { .. })
        ));
    }

    fn sample_apple_claims(nonce: &str, now: i64) -> AppleIdTokenClaims {
        AppleIdTokenClaims {
            iss: "https://appleid.apple.com".to_string(),
            sub: "000abc.def123".to_string(),
            aud: Some(IdpAudience::One("com.example.app".to_string())),
            exp: now + 600,
            nbf: None,
            azp: None,
            nonce: Some(nonce.to_string()),
            email: Some("alice@privaterelay.appleid.com".to_string()),
            email_verified: Some(AppleEmailVerified::Flag(true)),
        }
    }

    fn sample_apple_config_for_claims() -> IdpConfig {
        let mut cfg = apple_config();
        cfg.leeway_seconds = 60;
        cfg
    }

    #[test]
    fn apple_claims_valid() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("nnn");
        let claims = sample_apple_claims("nnn", 1_700_000_000);
        verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).expect("valid");
    }

    #[test]
    fn apple_claims_reject_wrong_issuer() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("nnn");
        let mut claims = sample_apple_claims("nnn", 1_700_000_000);
        claims.iss = "https://evil.example".to_string();
        assert!(verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn apple_claims_reject_wrong_audience() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("nnn");
        let mut claims = sample_apple_claims("nnn", 1_700_000_000);
        claims.aud = Some(IdpAudience::One("other.app".to_string()));
        assert!(verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn apple_claims_reject_expired() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("nnn");
        let mut claims = sample_apple_claims("nnn", 1_700_000_000);
        claims.exp = 1_700_000_000;
        assert!(verify_apple_claims(&claims, &cfg, &state, 1_700_000_090).is_err());
    }

    #[test]
    fn apple_claims_with_the_largest_expiry_do_not_overflow() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("nnn");
        let mut claims = sample_apple_claims("nnn", 1_700_000_000);
        claims.exp = i64::MAX;
        verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).expect("not expired");
    }

    #[test]
    fn apple_claims_reject_nonce_mismatch() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("expected");
        let claims = sample_apple_claims("different", 1_700_000_000);
        assert!(verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn apple_claims_reject_absent_nonce() {
        let cfg = sample_apple_config_for_claims();
        let state = sample_state("expected");
        let mut claims = sample_apple_claims("expected", 1_700_000_000);
        claims.nonce = None;
        assert!(verify_apple_claims(&claims, &cfg, &state, 1_700_000_000).is_err());
    }

    #[test]
    fn email_verified_handles_string_true() {
        let claims = AppleIdTokenClaims {
            iss: "i".to_string(),
            sub: "s".to_string(),
            aud: None,
            exp: 0,
            nbf: None,
            azp: None,
            nonce: None,
            email: None,
            email_verified: Some(AppleEmailVerified::Text("true".to_string())),
        };
        assert_eq!(claims.email_verified_as_bool(), Some(true));
    }

    #[test]
    fn email_verified_handles_string_false() {
        let claims = AppleIdTokenClaims {
            iss: "i".to_string(),
            sub: "s".to_string(),
            aud: None,
            exp: 0,
            nbf: None,
            azp: None,
            nonce: None,
            email: None,
            email_verified: Some(AppleEmailVerified::Text("false".to_string())),
        };
        assert_eq!(claims.email_verified_as_bool(), Some(false));
    }
}
