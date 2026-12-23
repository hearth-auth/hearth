use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::core::Timestamp;
use crate::core::Uri;
use crate::core::{ClaimValue, CustomClaims};
use crate::identity::error::IdentityError;

const JWT_ALGORITHM: &str = "EdDSA";

const RS256_ALGORITHM: &str = "RS256";

pub(crate) const ID_TOKEN_TYPE: &str = "id_token";

pub const RSA_ID_TOKEN_MIN_MODULUS_BITS: usize = 2048;

pub const RSA_ID_TOKEN_MODULUS_BITS: usize = 3072;

pub(crate) const CLOCK_SKEW_SECS: i64 = 60;

const JWT_TYPE: &str = "JWT";

pub const ACCESS_TOKEN_HEADER_TYPE: &str = "at+jwt";

const REFRESH_TOKEN_HEADER_TYPE: &str = "rt+jwt";

const CAPABILITY_TOKEN_HEADER_TYPE: &str = "cap+jwt";

fn header_type_for(token_type: &str) -> &'static str {
    match token_type {
        "access" => ACCESS_TOKEN_HEADER_TYPE,
        "refresh" => REFRESH_TOKEN_HEADER_TYPE,
        "capability" => CAPABILITY_TOKEN_HEADER_TYPE,
        _ => JWT_TYPE,
    }
}

const MICROS_PER_SEC: i64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActClaim {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActClaim>>,
}

impl ActClaim {
    #[must_use]
    pub fn depth_up_to(&self, limit: usize) -> usize {
        let mut depth = 1;
        let mut cur = self.act.as_deref();
        while let Some(inner) = cur {
            if depth > limit {
                break;
            }
            depth += 1;
            cur = inner.act.as_deref();
        }
        depth
    }
}

#[must_use]
pub fn delegation_chain(sub: &str, act: Option<&ActClaim>) -> Vec<String> {
    let mut chain = vec![sub.to_string()];
    let mut cur = act;
    while let Some(actor) = cur {
        chain.push(actor.sub.clone());
        cur = actor.act.as_deref();
    }
    chain[1..].reverse();
    chain
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multi(Vec<String>),
}

impl Audience {
    pub fn single(s: impl Into<String>) -> Self {
        Self::Single(s.into())
    }

    pub fn with_resource(base: impl Into<String>, resource: &Uri) -> Self {
        Self::Multi(vec![base.into(), resource.as_str().to_string()])
    }

    pub(crate) fn for_access(base: &str, resource: Option<&Uri>) -> Self {
        Self::single(resource.map_or(base, Uri::as_str))
    }

    pub fn contains(&self, candidate: &str) -> bool {
        match self {
            Self::Single(a) => a == candidate,
            Self::Multi(list) => list.iter().any(|a| a == candidate),
        }
    }

    pub(crate) fn members(&self) -> &[String] {
        match self {
            Self::Single(a) => std::slice::from_ref(a),
            Self::Multi(list) => list,
        }
    }

    pub(crate) fn resource(&self, base: &str) -> Option<&str> {
        self.members()
            .iter()
            .map(String::as_str)
            .find(|aud| *aud != base)
    }
}

#[derive(Debug, Clone)]
pub struct TokenConfig {
    pub issuer: String,
    pub audience: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub signing_key_rotation_grace_period_secs: u64,
    pub claims_cache_max: usize,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self {
            issuer: "hearth".to_string(),
            audience: "hearth".to_string(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 604_800,
            signing_key_rotation_grace_period_secs: 86_400,
            claims_cache_max: 65_536,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct JwtHeader {
    pub(crate) alg: String,
    pub(crate) typ: String,
    pub(crate) kid: String,
}

pub(crate) fn verify_jwt_typed<T: serde::de::DeserializeOwned>(
    token: &str,
    public_key_bytes: &[u8],
    expected_typ: Option<&str>,
) -> Result<T, IdentityError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::InvalidToken);
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| IdentityError::InvalidToken)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| IdentityError::InvalidToken)?;
    if header.alg != JWT_ALGORITHM {
        return Err(IdentityError::InvalidToken);
    }
    if let Some(exp_typ) = expected_typ {
        if header.typ != exp_typ {
            return Err(IdentityError::InvalidToken);
        }
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| IdentityError::InvalidToken)?;
    let pk = signature::UnparsedPublicKey::new(&signature::ED25519, public_key_bytes);
    pk.verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| IdentityError::InvalidToken)?;
    serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidToken)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CnfClaim {
    pub jkt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Audience,
    pub exp: i64,
    pub iat: i64,
    pub sid: String,
    pub tid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub org_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActClaim>,
    #[serde(default, flatten)]
    pub custom: CustomClaims,
}

pub const CLIENT_ID_CLAIM: &str = "client_id";

impl TokenClaims {
    pub fn client_id(&self) -> Option<&str> {
        self.custom.text(CLIENT_ID_CLAIM)
    }

    pub(crate) fn insert_client_id(custom: &mut CustomClaims, issued_client_id: String) {
        custom.insert(CLIENT_ID_CLAIM, ClaimValue::text(issued_client_id));
    }
}

#[must_use]
pub(crate) fn issued_client_id(client_id: &crate::core::ClientId) -> String {
    client_id.as_uuid().to_string()
}

#[must_use]
pub(crate) fn parse_issued_client_id(raw: &str) -> Option<crate::core::ClientId> {
    let Ok(uuid) = Uuid::parse_str(raw) else {
        return crate::identity::client_metadata::client_id_of_url(raw);
    };
    let client_id = crate::core::ClientId::new(uuid);
    (issued_client_id(&client_id) == raw).then_some(client_id)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtAssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
}

#[derive(Clone)]
pub struct TokenPair {
    access_token: String,
    refresh_token: String,
}

impl std::fmt::Debug for TokenPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenPair")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

impl TokenPair {
    pub(crate) fn new(access_token: String, refresh_token: String) -> Self {
        Self {
            access_token,
            refresh_token,
        }
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    pub kid: String,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
    #[serde(
        rename = "x-key-role",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub x_key_role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

pub struct SigningKey {
    key_pair: Ed25519KeyPair,
    key_id: String,
    pkcs8_doc: ZeroizingBytes,
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    pub fn generate() -> Result<Self, IdentityError> {
        let rng = SystemRandom::new();
        let pkcs8_bytes =
            Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| IdentityError::SigningError {
                reason: format!("key generation failed: {e}"),
            })?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref()).map_err(|e| {
            IdentityError::SigningError {
                reason: format!("key parsing failed: {e}"),
            }
        })?;
        let key_id = compute_key_id(key_pair.public_key().as_ref());
        Ok(Self {
            key_pair,
            key_id,
            pkcs8_doc: ZeroizingBytes(pkcs8_bytes.as_ref().to_vec()),
        })
    }

    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, IdentityError> {
        let key_pair =
            Ed25519KeyPair::from_pkcs8(pkcs8_der).map_err(|e| IdentityError::SigningError {
                reason: format!("key parsing failed: {e}"),
            })?;
        let key_id = compute_key_id(key_pair.public_key().as_ref());
        Ok(Self {
            key_pair,
            key_id,
            pkcs8_doc: ZeroizingBytes(pkcs8_der.to_vec()),
        })
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8_doc.0
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key_pair.sign(message).as_ref().to_vec()
    }

    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kty: "OKP".to_string(),
            crv: Some("Ed25519".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(self.public_key_bytes())),
            y: None,
            n: None,
            e: None,
            kid: self.key_id.clone(),
            use_: "sig".to_string(),
            alg: JWT_ALGORITHM.to_string(),
            x_key_role: Some("access-token-signing".to_string()),
        }
    }

    pub fn to_jwks(&self) -> JwksDocument {
        JwksDocument {
            keys: vec![self.to_jwk()],
        }
    }

    pub fn issue_token(&self, claims: &TokenClaims) -> Result<String, IdentityError> {
        let header = JwtHeader {
            alg: JWT_ALGORITHM.to_string(),
            typ: header_type_for(&claims.token_type).to_string(),
            kid: self.key_id.clone(),
        };

        let header_json =
            serde_json::to_vec(&header).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let claims_json = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);

        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn issue_assertion_jwt(
        &self,
        claims: &JwtAssertionClaims,
    ) -> Result<String, IdentityError> {
        let header = JwtHeader {
            alg: JWT_ALGORITHM.to_string(),
            typ: JWT_TYPE.to_string(),
            kid: self.key_id.clone(),
        };

        let header_json =
            serde_json::to_vec(&header).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let claims_json = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig_b64 = URL_SAFE_NO_PAD.encode(self.sign(signing_input.as_bytes()));

        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn issue_logout_token(&self, claims: &LogoutTokenClaims) -> Result<String, IdentityError> {
        let header = JwtHeader {
            alg: JWT_ALGORITHM.to_string(),
            typ: LOGOUT_TOKEN_TYPE.to_string(),
            kid: self.key_id.clone(),
        };

        let header_json =
            serde_json::to_vec(&header).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let claims_json = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);

        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub(crate) fn sign_jwt<T: serde::Serialize>(
        &self,
        claims: &T,
        typ: &str,
    ) -> Result<String, IdentityError> {
        let header = JwtHeader {
            alg: JWT_ALGORITHM.to_string(),
            typ: typ.to_string(),
            kid: self.key_id.clone(),
        };

        let header_json =
            serde_json::to_vec(&header).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let claims_json = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);

        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);

        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn issue_token_pair(
        &self,
        request: &IssueTokenRequest,
    ) -> Result<TokenPair, IdentityError> {
        let iat = request.now.as_micros() / MICROS_PER_SEC;
        let iss = request
            .issuer_override
            .as_deref()
            .unwrap_or(&request.config.issuer)
            .to_string();

        let aud = match request.resource {
            Some(res) => Audience::with_resource(&request.config.audience, res),
            None => Audience::single(&request.config.audience),
        };

        let org_groups: Vec<String> = match request.org_slug {
            Some(slug) if !request.groups.is_empty() => request
                .groups
                .iter()
                .map(|g| format!("/{slug}/{g}"))
                .collect(),
            _ => Vec::new(),
        };

        let access_claims = TokenClaims {
            sub: request.sub.to_string(),
            iss: iss.clone(),
            aud: Audience::for_access(&request.config.audience, request.resource),
            exp: iat + request.config.access_token_ttl_secs,
            iat,
            nbf: None,
            sid: request.sid.to_string(),
            tid: request.tid.to_string(),
            oid: request.oid.map(str::to_string),
            token_type: "access".to_string(),
            jti: Some(Uuid::new_v4().to_string()),
            fid: request.fid.clone(),
            scope: request.scope.clone(),
            nonce: None,
            azp: None,
            cnf: request.dpop_jkt.as_deref().map(|jkt| CnfClaim {
                jkt: jkt.to_string(),
            }),
            roles: request.roles.to_vec(),
            groups: request.groups.to_vec(),
            org_groups: org_groups.clone(),
            permissions: request.permissions.to_vec(),
            act: None,
            amr: request.amr.clone(),
            custom: request.custom.clone(),
        };

        let refresh_claims = TokenClaims {
            sub: request.sub.to_string(),
            iss,
            aud,
            exp: iat + request.config.refresh_token_ttl_secs,
            iat,
            nbf: None,
            sid: request.sid.to_string(),
            tid: request.tid.to_string(),
            oid: request.oid.map(str::to_string),
            token_type: "refresh".to_string(),
            jti: None,
            fid: request.fid.clone(),
            scope: request.scope.clone(),
            nonce: None,
            azp: None,
            cnf: request.dpop_jkt.as_deref().map(|jkt| CnfClaim {
                jkt: jkt.to_string(),
            }),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr: Vec::new(),
            custom: CustomClaims::new(),
        };

        let access_token = self.issue_token(&access_claims)?;
        let refresh_token = self.issue_token(&refresh_claims)?;

        Ok(TokenPair {
            access_token,
            refresh_token,
        })
    }
}

#[derive(Debug)]
pub struct IssueTokenRequest<'a> {
    pub amr: Vec<String>,
    pub sub: &'a str,
    pub sid: &'a str,
    pub tid: &'a str,
    pub oid: Option<&'a str>,
    pub now: Timestamp,
    pub config: &'a TokenConfig,
    pub issuer_override: Option<String>,
    pub roles: &'a [String],
    pub groups: &'a [String],
    pub org_slug: Option<&'a str>,
    pub permissions: &'a [String],
    pub custom: CustomClaims,
    pub resource: Option<&'a Uri>,
    pub dpop_jkt: Option<String>,
    pub scope: Option<String>,
    pub fid: Option<String>,
}

pub fn verify_token_signature(
    token: &str,
    public_key_bytes: &[u8],
) -> Result<TokenClaims, IdentityError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::InvalidToken);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| IdentityError::InvalidToken)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| IdentityError::InvalidToken)?;

    if header.alg != JWT_ALGORITHM {
        return Err(IdentityError::InvalidToken);
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| IdentityError::InvalidToken)?;

    let public_key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key_bytes);
    public_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| IdentityError::InvalidToken)?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims: TokenClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidToken)?;

    if header.typ != header_type_for(&claims.token_type) {
        return Err(IdentityError::InvalidToken);
    }

    Ok(claims)
}

pub fn validate_token_with_time(
    token: &str,
    public_key_bytes: &[u8],
    now: Timestamp,
) -> Result<TokenClaims, IdentityError> {
    let claims = verify_token_signature(token, public_key_bytes)?;
    let now_secs = now.as_micros() / MICROS_PER_SEC;
    if now_secs >= claims.exp {
        return Err(IdentityError::TokenExpired);
    }
    if let Some(nbf) = claims.nbf {
        if now_secs < nbf - CLOCK_SKEW_SECS {
            return Err(IdentityError::InvalidToken);
        }
    }
    Ok(claims)
}

pub fn verify_assertion_signature(
    token: &str,
    public_key_bytes: &[u8],
) -> Result<JwtAssertionClaims, IdentityError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::InvalidToken);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| IdentityError::InvalidToken)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| IdentityError::InvalidToken)?;
    if header.alg != JWT_ALGORITHM {
        return Err(IdentityError::InvalidToken);
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| IdentityError::InvalidToken)?;
    let public_key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key_bytes);
    public_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| IdentityError::InvalidToken)?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims: JwtAssertionClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidToken)?;

    Ok(claims)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutTokenClaims {
    pub iss: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    pub aud: Audience,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub events: LogoutEvents,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogoutEvents {
    #[serde(rename = "http://schemas.openid.net/event/backchannel-logout")]
    pub backchannel_logout: BackchannelLogoutEvent,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackchannelLogoutEvent {}

impl LogoutTokenClaims {
    pub fn new(
        iss: String,
        sub: String,
        aud: Audience,
        sid: String,
        jti: String,
        iat: i64,
    ) -> Self {
        Self {
            iss,
            sub: Some(sub),
            aud,
            iat,
            exp: iat + LOGOUT_TOKEN_TTL_SECS,
            jti,
            sid: Some(sid),
            events: LogoutEvents::default(),
        }
    }
}

const LOGOUT_TOKEN_TTL_SECS: i64 = 120;

const LOGOUT_TOKEN_TYPE: &str = "logout+JWT";

pub fn decode_claims_unverified(token: &str) -> Result<TokenClaims, IdentityError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::InvalidToken);
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims: TokenClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidToken)?;

    Ok(claims)
}

fn compute_key_id(public_key_bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public_key_bytes);
    URL_SAFE_NO_PAD.encode(&digest.as_ref()[..16])
}

pub struct RsaSigningKey {
    pkcs8_doc: ZeroizingBytes,
    ring_key: ring::signature::RsaKeyPair,
    cert_der: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for RsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl RsaSigningKey {
    pub fn generate(
        subject_cn: &str,
        valid_days: u32,
        now: crate::core::Timestamp,
    ) -> Result<Self, IdentityError> {
        let (pkcs8_bytes, cert_der) = generate_rsa2048_self_signed(subject_cn, valid_days, now)?;
        Self::from_pkcs8_and_cert(&pkcs8_bytes, &cert_der)
    }

    pub fn from_pkcs8_and_cert(pkcs8_der: &[u8], cert_der: &[u8]) -> Result<Self, IdentityError> {
        let ring_key = ring::signature::RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|e| {
            IdentityError::SigningError {
                reason: format!("RSA PKCS#8 parse failed: {e}"),
            }
        })?;
        let key_id = compute_key_id(pkcs8_der);
        Ok(Self {
            pkcs8_doc: ZeroizingBytes(pkcs8_der.to_vec()),
            ring_key,
            cert_der: cert_der.to_vec(),
            key_id,
        })
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8_doc.0
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let mut sig = vec![0u8; self.ring_key.public().modulus_len()];
        let rng = ring::rand::SystemRandom::new();
        self.ring_key
            .sign(&ring::signature::RSA_PKCS1_SHA256, &rng, message, &mut sig)
            .map_err(|e| IdentityError::SigningError {
                reason: format!("RSA sign failed: {e}"),
            })?;
        Ok(sig)
    }

    pub fn to_jwk(&self) -> Result<Jwk, IdentityError> {
        let (n_bytes, e_bytes) = parse_pkcs1_rsa_public_key(self.ring_key.public().as_ref())?;

        Ok(Jwk {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: Some(URL_SAFE_NO_PAD.encode(&n_bytes)),
            e: Some(URL_SAFE_NO_PAD.encode(&e_bytes)),
            kid: self.key_id.clone(),
            use_: "sig".to_string(),
            alg: "RS256".to_string(),
            x_key_role: Some("saml-signing".to_string()),
        })
    }
}

pub struct EcdsaSigningKey {
    key_pair: ring::signature::EcdsaKeyPair,
    key_id: String,
    pkcs8_doc: ZeroizingBytes,
}

impl std::fmt::Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl EcdsaSigningKey {
    pub fn generate() -> Result<Self, IdentityError> {
        let rng = SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .map_err(|e| IdentityError::SigningError {
            reason: format!("P-256 key generation failed: {e}"),
        })?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, IdentityError> {
        let rng = SystemRandom::new();
        let key_pair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8_der,
            &rng,
        )
        .map_err(|e| IdentityError::SigningError {
            reason: format!("P-256 PKCS#8 parse failed: {e}"),
        })?;
        let key_id = compute_key_id(key_pair.public_key().as_ref());
        Ok(Self {
            key_pair,
            key_id,
            pkcs8_doc: ZeroizingBytes(pkcs8_der.to_vec()),
        })
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8_doc.0
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        use ring::signature::KeyPair as _;
        self.key_pair.public_key().as_ref()
    }

    pub fn to_jwk(&self) -> Jwk {
        let pub_key = self.public_key_bytes();
        let (x, y) = if pub_key.len() == 65 && pub_key[0] == 0x04 {
            (&pub_key[1..33], &pub_key[33..65])
        } else {
            (&pub_key[..0], &pub_key[..0])
        };
        Jwk {
            kty: "EC".to_string(),
            crv: Some("P-256".to_string()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
            n: None,
            e: None,
            kid: self.key_id.clone(),
            use_: "sig".to_string(),
            alg: "ES256".to_string(),
            x_key_role: Some("ecdsa-compat".to_string()),
        }
    }
}

pub struct RsaIdTokenSigningKey {
    key_pair: ring::signature::RsaKeyPair,
    key_id: String,
    pkcs8_doc: ZeroizingBytes,
}

impl std::fmt::Debug for RsaIdTokenSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaIdTokenSigningKey")
            .field("key_id", &self.key_id)
            .field("modulus_bits", &self.modulus_bits())
            .finish_non_exhaustive()
    }
}

impl RsaIdTokenSigningKey {
    pub fn generate() -> Result<Self, IdentityError> {
        use zeroize::Zeroize as _;
        let size = match RSA_ID_TOKEN_MODULUS_BITS {
            2048 => rcgen::RsaKeySize::_2048,
            3072 => rcgen::RsaKeySize::_3072,
            4096 => rcgen::RsaKeySize::_4096,
            bits => {
                return Err(IdentityError::SigningError {
                    reason: format!("unsupported RSA ID-token key size: {bits} bits"),
                })
            }
        };
        let mut key_pair = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, size)
            .map_err(|e| IdentityError::SigningError {
                reason: format!("RSA ID-token key generation failed: {e}"),
            })?;
        let pkcs8 = zeroize::Zeroizing::new(key_pair.serialize_der());
        key_pair.zeroize();
        Self::from_pkcs8(&pkcs8)
    }

    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, IdentityError> {
        let key_pair = ring::signature::RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|e| {
            IdentityError::SigningError {
                reason: format!("RSA ID-token key PKCS#8 parse failed: {e}"),
            }
        })?;
        let bits = key_pair.public().modulus_len() * 8;
        if bits < RSA_ID_TOKEN_MIN_MODULUS_BITS {
            return Err(IdentityError::SigningError {
                reason: format!(
                    "RSA ID-token key is {bits} bits; at least \
                     {RSA_ID_TOKEN_MIN_MODULUS_BITS} are required"
                ),
            });
        }
        let key_id = compute_key_id(key_pair.public().as_ref());
        Ok(Self {
            key_pair,
            key_id,
            pkcs8_doc: ZeroizingBytes(pkcs8_der.to_vec()),
        })
    }

    pub fn pkcs8_bytes(&self) -> &[u8] {
        &self.pkcs8_doc.0
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key_der(&self) -> &[u8] {
        self.key_pair.public().as_ref()
    }

    pub fn modulus_bits(&self) -> usize {
        self.key_pair.public().modulus_len() * 8
    }

    pub fn to_jwk(&self) -> Result<Jwk, IdentityError> {
        let (n_bytes, e_bytes) = parse_pkcs1_rsa_public_key(self.public_key_der())?;
        Ok(Jwk {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: Some(URL_SAFE_NO_PAD.encode(&n_bytes)),
            e: Some(URL_SAFE_NO_PAD.encode(&e_bytes)),
            kid: self.key_id.clone(),
            use_: "sig".to_string(),
            alg: RS256_ALGORITHM.to_string(),
            x_key_role: Some("id-token-signing".to_string()),
        })
    }

    pub fn issue_id_token(&self, claims: &TokenClaims) -> Result<String, IdentityError> {
        if claims.token_type != ID_TOKEN_TYPE {
            return Err(IdentityError::SigningError {
                reason: "the RSA ID-token key signs ID tokens only".to_string(),
            });
        }
        self.sign_jwt(JWT_TYPE, claims)
    }

    pub fn issue_logout_token(&self, claims: &LogoutTokenClaims) -> Result<String, IdentityError> {
        self.sign_jwt(LOGOUT_TOKEN_TYPE, claims)
    }

    fn sign_jwt<T: Serialize>(&self, typ: &str, claims: &T) -> Result<String, IdentityError> {
        let header = JwtHeader {
            alg: RS256_ALGORITHM.to_string(),
            typ: typ.to_string(),
            kid: self.key_id.clone(),
        };
        let header_json =
            serde_json::to_vec(&header).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let claims_json = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&claims_json)
        );
        let mut sig = vec![0u8; self.key_pair.public().modulus_len()];
        self.key_pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut sig,
            )
            .map_err(|e| IdentityError::SigningError {
                reason: format!("RS256 ID-token signing failed: {e}"),
            })?;
        Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig)))
    }
}

pub fn verify_rs256_id_token_signature(
    token: &str,
    public_key_der: &[u8],
) -> Result<TokenClaims, IdentityError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IdentityError::InvalidToken);
    };
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| IdentityError::InvalidToken)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| IdentityError::InvalidToken)?;
    if header.alg != RS256_ALGORITHM || header.typ != JWT_TYPE {
        return Err(IdentityError::InvalidToken);
    }
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| IdentityError::InvalidToken)?;
    let signing_input = &token[..header_b64.len() + 1 + claims_b64.len()];
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key_der)
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| IdentityError::InvalidToken)?;
    let claims: TokenClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| IdentityError::InvalidToken)?;
    if claims.token_type != ID_TOKEN_TYPE {
        return Err(IdentityError::InvalidToken);
    }
    Ok(claims)
}

fn generate_rsa2048_self_signed(
    subject_cn: &str,
    valid_days: u32,
    now: crate::core::Timestamp,
) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    let keypair = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).map_err(|e| {
        IdentityError::SigningError {
            reason: format!("RSA key generation failed: {e}"),
        }
    })?;
    let pkcs8_der = keypair.serialize_der();

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, subject_cn);

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    let days = i64::from(valid_days);
    let now = time::OffsetDateTime::from_unix_timestamp(now.as_secs()).map_err(|e| {
        IdentityError::SigningError {
            reason: format!("certificate validity start out of range: {e}"),
        }
    })?;
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(days);

    let cert = params
        .self_signed(&keypair)
        .map_err(|e| IdentityError::SigningError {
            reason: format!("rcgen self-sign failed: {e}"),
        })?;
    Ok((pkcs8_der, cert.der().to_vec()))
}

fn parse_pkcs1_rsa_public_key(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    let err = || IdentityError::SigningError {
        reason: "malformed RSA public key DER".to_string(),
    };
    let body = der_take_tag(der, 0x30).ok_or_else(err)?.0;
    let (n_raw, rest) = der_take_tag(body, 0x02).ok_or_else(err)?;
    let e_raw = der_take_tag(rest, 0x02).ok_or_else(err)?.0;
    Ok((
        strip_asn1_sign_byte(n_raw).to_vec(),
        strip_asn1_sign_byte(e_raw).to_vec(),
    ))
}

fn der_take_tag(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, rest) = input.split_first()?;
    if *tag != expected_tag {
        return None;
    }
    let (len, after_len) = der_take_length(rest)?;
    if after_len.len() < len {
        return None;
    }
    Some((&after_len[..len], &after_len[len..]))
}

fn der_take_length(input: &[u8]) -> Option<(usize, &[u8])> {
    let (b0, rest) = input.split_first()?;
    if *b0 & 0x80 == 0 {
        return Some((usize::from(*b0), rest));
    }
    let n = usize::from(*b0 & 0x7F);
    if n == 0 || n > 4 || rest.len() < n {
        return None;
    }
    let mut len: usize = 0;
    for byte in &rest[..n] {
        len = (len << 8) | usize::from(*byte);
    }
    Some((len, &rest[n..]))
}

fn strip_asn1_sign_byte(b: &[u8]) -> &[u8] {
    match b.split_first() {
        Some((0x00, rest)) if !rest.is_empty() => rest,
        _ => b,
    }
}

#[cfg(test)]
mod tests;
