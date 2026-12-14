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

const CLOCK_SKEW_SECS: i64 = 60;

const JWT_TYPE: &str = "JWT";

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

    pub fn contains(&self, candidate: &str) -> bool {
        match self {
            Self::Single(a) => a == candidate,
            Self::Multi(list) => list.iter().any(|a| a == candidate),
        }
    }

    pub(crate) fn resource(&self) -> Option<&str> {
        match self {
            Self::Single(_) => None,
            Self::Multi(list) => list.get(1).map(String::as_str),
        }
    }

    pub(crate) fn base(&self) -> &str {
        match self {
            Self::Single(a) => a,
            Self::Multi(list) => list.first().map(String::as_str).unwrap_or(""),
        }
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
    pub sv: Option<u64>,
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

    pub(crate) fn insert_client_id(custom: &mut CustomClaims, client_id: &crate::core::ClientId) {
        custom.insert(
            CLIENT_ID_CLAIM,
            ClaimValue::text(issued_client_id(client_id)),
        );
    }
}

#[must_use]
pub(crate) fn issued_client_id(client_id: &crate::core::ClientId) -> String {
    client_id.as_uuid().to_string()
}

#[must_use]
pub(crate) fn parse_issued_client_id(raw: &str) -> Option<crate::core::ClientId> {
    let uuid = Uuid::parse_str(raw).ok()?;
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
            aud: aud.clone(),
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
            amr: Vec::new(),
            sv: request.sv,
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
            sv: None,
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
    pub sv: Option<u64>,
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
    if header.typ != JWT_TYPE {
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
            jti,
            sid: Some(sid),
            events: LogoutEvents::default(),
        }
    }
}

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
        let header = JwtHeader {
            alg: RS256_ALGORITHM.to_string(),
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
mod tests {
    use super::*;
    use crate::core::{Clock, SystemClock, Timestamp};

    #[test]
    fn a_logout_token_carries_the_backchannel_logout_event_as_an_empty_object() {
        let claims = LogoutTokenClaims::new(
            "https://issuer".to_string(),
            "user".to_string(),
            Audience::Single("client".to_string()),
            "sid".to_string(),
            "jti".to_string(),
            7,
        );
        let json = serde_json::to_string(&claims.events).expect("serialize");
        assert_eq!(
            json,
            r#"{"http://schemas.openid.net/event/backchannel-logout":{}}"#
        );
    }

    #[test]
    fn token_claims_keep_unknown_claims_and_read_the_client_id() {
        let json = r#"{"sub":"u","iss":"i","aud":"hearth","exp":2,"iat":1,"sid":"s","tid":"t","token_type":"access","client_id":"c-1","tier":"gold"}"#;
        let claims: TokenClaims = serde_json::from_str(json).expect("parse");
        assert_eq!(claims.client_id(), Some("c-1"));
        assert_eq!(claims.custom.text("tier"), Some("gold"));
        let out: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&claims).expect("serialize"))
                .expect("reparse");
        assert_eq!(out["tier"], "gold");
        assert_eq!(out["client_id"], "c-1");
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::generate().expect("key generation should succeed")
    }

    fn test_claims(now_secs: i64) -> TokenClaims {
        TokenClaims {
            sub: "user_550e8400-e29b-41d4-a716-446655440000".to_string(),
            iss: "hearth".to_string(),
            aud: Audience::single("hearth"),
            exp: now_secs + 900,
            iat: now_secs,
            nbf: None,
            sid: "session_660e8400-e29b-41d4-a716-446655440000".to_string(),
            tid: "realm_770e8400-e29b-41d4-a716-446655440000".to_string(),
            oid: None,
            token_type: "access".to_string(),
            jti: None,
            fid: None,
            scope: None,
            nonce: None,
            azp: None,
            cnf: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            custom: CustomClaims::new(),
            act: None,
            amr: Vec::new(),
            sv: None,
        }
    }

    #[test]
    fn issue_jwt_has_correct_standard_claims() {
        let key = test_signing_key();
        let now_secs = 1_700_000_000_i64;
        let claims = test_claims(now_secs);

        let token = key.issue_token(&claims).expect("issue should succeed");

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT must have 3 parts");

        let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("header decode");
        let header: JwtHeader = serde_json::from_slice(&header_bytes).expect("header parse");
        assert_eq!(header.alg, "EdDSA");
        assert_eq!(header.typ, "JWT");
        assert_eq!(header.kid, key.key_id());

        let decoded_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("claims decode");
        let decoded: TokenClaims = serde_json::from_slice(&decoded_bytes).expect("claims parse");
        assert_eq!(decoded.sub, claims.sub, "sub mismatch");
        assert_eq!(decoded.iss, "hearth", "iss mismatch");
        assert!(
            matches!(&decoded.aud, Audience::Single(a) if a == "hearth"),
            "aud mismatch"
        );
        assert_eq!(decoded.exp, now_secs + 900, "exp mismatch");
        assert_eq!(decoded.iat, now_secs, "iat mismatch");
        assert_eq!(decoded.sid, claims.sid, "sid mismatch");
        assert_eq!(decoded.tid, claims.tid, "tid mismatch");
    }

    #[test]
    fn validate_jwt_correct_signature_returns_claims() {
        let key = test_signing_key();
        let now_secs = 1_700_000_000_i64;
        let claims = test_claims(now_secs);

        let token = key.issue_token(&claims).expect("issue");

        let validated = verify_token_signature(&token, key.public_key_bytes())
            .expect("validation should succeed");

        assert_eq!(validated, claims);
    }

    #[test]
    fn reject_expired_jwt() {
        let key = test_signing_key();
        let past_secs = 1_600_000_000_i64;
        let claims = TokenClaims {
            exp: past_secs,
            ..test_claims(past_secs - 900)
        };

        let token = key.issue_token(&claims).expect("issue");

        let verified = verify_token_signature(&token, key.public_key_bytes());
        assert!(verified.is_ok(), "signature should be valid");

        let now = Timestamp::from_micros(past_secs * MICROS_PER_SEC + 1_000_000);
        let result = validate_token_with_time(&token, key.public_key_bytes(), now);
        assert!(
            matches!(result, Err(IdentityError::TokenExpired)),
            "expired token should be rejected, got: {result:?}"
        );
    }

    #[test]
    fn reject_tampered_payload() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let token = key.issue_token(&claims).expect("issue");

        let parts: Vec<&str> = token.split('.').collect();
        let mut tampered_claims = URL_SAFE_NO_PAD.decode(parts[1]).expect("decode");
        if let Some(byte) = tampered_claims.get_mut(10) {
            *byte = byte.wrapping_add(1);
        }
        let tampered_b64 = URL_SAFE_NO_PAD.encode(&tampered_claims);
        let tampered_token = format!("{}.{}.{}", parts[0], tampered_b64, parts[2]);

        let result = verify_token_signature(&tampered_token, key.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "tampered token should be rejected, got: {result:?}"
        );
    }

    #[test]
    fn reject_wrong_signing_key() {
        let key1 = test_signing_key();
        let key2 = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let token = key1.issue_token(&claims).expect("issue with key1");

        let result = verify_token_signature(&token, key2.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "wrong key should be rejected, got: {result:?}"
        );
    }

    #[test]
    fn token_pair_refresh_has_extended_expiration() {
        let key = test_signing_key();
        let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
        let now_secs = 1_700_000_000_i64;
        let config = TokenConfig {
            issuer: "hearth".to_string(),
            audience: "hearth".to_string(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 604_800,
            signing_key_rotation_grace_period_secs: 86_400,
            claims_cache_max: 65_536,
        };

        let pair = key
            .issue_token_pair(&IssueTokenRequest {
                sub: "user_abc",
                sid: "session_xyz",
                tid: "realm_123",
                oid: None,
                now,
                config: &config,
                issuer_override: None,
                roles: &[],
                groups: &[],
                org_slug: None,
                permissions: &[],
                custom: CustomClaims::new(),
                resource: None,
                dpop_jkt: None,
                sv: None,
                scope: None,
                fid: None,
            })
            .expect("issue pair");

        let access_claims = verify_token_signature(pair.access_token(), key.public_key_bytes())
            .expect("access token valid");
        assert_eq!(access_claims.exp, now_secs + config.access_token_ttl_secs);
        assert_eq!(access_claims.token_type, "access");

        let refresh_claims = verify_token_signature(pair.refresh_token(), key.public_key_bytes())
            .expect("refresh token valid");
        assert_eq!(refresh_claims.exp, now_secs + config.refresh_token_ttl_secs);
        assert_eq!(refresh_claims.token_type, "refresh");

        assert!(
            refresh_claims.exp > access_claims.exp,
            "refresh token should expire later than access token"
        );

        let later = Timestamp::from_micros((now_secs + 600) * MICROS_PER_SEC);
        let later_secs = now_secs + 600;
        let new_pair = key
            .issue_token_pair(&IssueTokenRequest {
                sub: "user_abc",
                sid: "session_xyz",
                tid: "realm_123",
                oid: None,
                now: later,
                config: &config,
                issuer_override: None,
                roles: &[],
                groups: &[],
                org_slug: None,
                permissions: &[],
                custom: CustomClaims::new(),
                resource: None,
                dpop_jkt: None,
                sv: None,
                scope: None,
                fid: None,
            })
            .expect("reissue pair");

        let new_access = verify_token_signature(new_pair.access_token(), key.public_key_bytes())
            .expect("new access valid");
        assert_eq!(new_access.exp, later_secs + config.access_token_ttl_secs);
        assert!(
            new_access.exp > access_claims.exp,
            "refreshed token should have later expiration"
        );
    }

    #[test]
    fn jwks_returns_correct_public_key_format() {
        let key = test_signing_key();
        let jwks = key.to_jwks();

        assert_eq!(jwks.keys.len(), 1, "should have exactly one key");

        let jwk = &jwks.keys[0];
        assert_eq!(jwk.kty, "OKP", "key type must be OKP");
        assert_eq!(jwk.crv.as_deref(), Some("Ed25519"), "curve must be Ed25519");
        assert_eq!(jwk.alg, "EdDSA", "algorithm must be EdDSA");
        assert_eq!(jwk.use_, "sig", "use must be sig");
        assert_eq!(jwk.kid, key.key_id(), "kid must match signing key id");

        let x_b64 = jwk.x.as_deref().expect("Ed25519 JWK must include x");
        let decoded_pub = URL_SAFE_NO_PAD
            .decode(x_b64)
            .expect("x should be valid base64url");
        assert_eq!(
            decoded_pub,
            key.public_key_bytes(),
            "JWK public key must match signing key"
        );

        let json = serde_json::to_string_pretty(&jwks).expect("JWKS should serialize");
        assert!(json.contains("\"keys\""), "JWKS must have keys array");
    }

    #[test]
    fn jwks_key_can_verify_issued_token() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);
        let token = key.issue_token(&claims).expect("issue");

        let jwks = key.to_jwks();
        let jwk = &jwks.keys[0];
        let x_b64 = jwk.x.as_deref().expect("Ed25519 JWK must include x");
        let pub_bytes = URL_SAFE_NO_PAD.decode(x_b64).expect("decode pub from JWKS");

        let validated = verify_token_signature(&token, &pub_bytes).expect("should verify");
        assert_eq!(validated, claims);
    }

    #[test]
    fn signing_key_debug_does_not_leak_key_material() {
        let key = test_signing_key();
        let debug = format!("{key:?}");
        assert!(debug.contains("SigningKey"), "should contain type name");
        assert!(debug.contains("key_id"), "should contain key_id field");
        assert!(!debug.contains("pkcs8"), "must not leak pkcs8");
    }

    #[test]
    fn key_id_is_deterministic_for_same_key() {
        let key = test_signing_key();
        let kid1 = key.key_id().to_string();
        let kid2 = compute_key_id(key.public_key_bytes());
        assert_eq!(kid1, kid2, "key ID must be deterministic");
    }

    #[test]
    fn different_keys_have_different_key_ids() {
        let key1 = test_signing_key();
        let key2 = test_signing_key();
        assert_ne!(
            key1.key_id(),
            key2.key_id(),
            "different keys should have different IDs"
        );
    }

    #[test]
    fn decode_claims_unverified_extracts_claims() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);
        let token = key.issue_token(&claims).expect("issue");

        let decoded = decode_claims_unverified(&token).expect("decode");
        assert_eq!(decoded, claims);
    }

    #[test]
    fn decode_claims_unverified_rejects_malformed() {
        assert!(matches!(
            decode_claims_unverified("not.a.valid.jwt"),
            Err(IdentityError::InvalidToken)
        ));
        assert!(matches!(
            decode_claims_unverified("onlytwoparts.here"),
            Err(IdentityError::InvalidToken)
        ));
        assert!(matches!(
            decode_claims_unverified(""),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn reject_alg_none_header() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let header = JwtHeader {
            alg: "none".to_string(),
            typ: "JWT".to_string(),
            kid: key.key_id().to_string(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("ser"));
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));
        let token = format!("{header_b64}.{claims_b64}.");

        let result = verify_token_signature(&token, key.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "alg=none must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn reject_unsupported_algorithm() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let header = JwtHeader {
            alg: "HS256".to_string(),
            typ: "JWT".to_string(),
            kid: key.key_id().to_string(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("ser"));
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));
        let token = format!("{header_b64}.{claims_b64}.fakesig");

        let result = verify_token_signature(&token, key.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "HS256 must be rejected, got: {result:?}"
        );
    }

    #[test]
    fn token_config_default_values() {
        let config = TokenConfig::default();
        assert_eq!(config.issuer, "hearth");
        assert_eq!(config.audience, "hearth");
        assert_eq!(config.access_token_ttl_secs, 900);
        assert_eq!(config.refresh_token_ttl_secs, 604_800);
    }

    #[test]
    fn adversarial_alg_none_with_valid_claims_rejected() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let token = key.issue_token(&claims).expect("issue");
        let parts: Vec<&str> = token.split('.').collect();

        let none_header = JwtHeader {
            alg: "none".to_string(),
            typ: "JWT".to_string(),
            kid: key.key_id().to_string(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&none_header).expect("ser"));
        let stripped = format!("{header_b64}.{}.", parts[1]);

        let result = verify_token_signature(&stripped, key.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "alg=none attack must be rejected even with valid claims"
        );
    }

    #[test]
    fn adversarial_hmac_key_confusion_rejected() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);

        let confused_header = JwtHeader {
            alg: "HS256".to_string(),
            typ: "JWT".to_string(),
            kid: key.key_id().to_string(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&confused_header).expect("ser"));
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("ser"));

        let fake_sig = URL_SAFE_NO_PAD.encode(key.public_key_bytes());
        let token = format!("{header_b64}.{claims_b64}.{fake_sig}");

        let result = verify_token_signature(&token, key.public_key_bytes());
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "HMAC key confusion attack must be rejected, got: {result:?}"
        );

        let rs_header = JwtHeader {
            alg: "RS256".to_string(),
            typ: "JWT".to_string(),
            kid: key.key_id().to_string(),
        };
        let rs_header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&rs_header).expect("ser"));
        let rs_token = format!("{rs_header_b64}.{claims_b64}.{fake_sig}");

        let rs_result = verify_token_signature(&rs_token, key.public_key_bytes());
        assert!(
            matches!(rs_result, Err(IdentityError::InvalidToken)),
            "RS256 confusion attack must be rejected, got: {rs_result:?}"
        );
    }

    #[test]
    fn adversarial_modified_claims_detected() {
        let key = test_signing_key();
        let claims = test_claims(1_700_000_000);
        let token = key.issue_token(&claims).expect("issue");
        let parts: Vec<&str> = token.split('.').collect();

        let mut modified = claims.clone();
        modified.exp = claims.exp + 86400;
        let mod_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified).expect("ser"));
        let tampered = format!("{}.{}.{}", parts[0], mod_b64, parts[2]);
        assert!(
            matches!(
                verify_token_signature(&tampered, key.public_key_bytes()),
                Err(IdentityError::InvalidToken)
            ),
            "modified exp must be rejected"
        );

        let mut modified_iss = claims.clone();
        modified_iss.iss = "evil-issuer".to_string();
        let iss_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_iss).expect("ser"));
        let tampered_iss = format!("{}.{}.{}", parts[0], iss_b64, parts[2]);
        assert!(
            matches!(
                verify_token_signature(&tampered_iss, key.public_key_bytes()),
                Err(IdentityError::InvalidToken)
            ),
            "modified iss must be rejected"
        );

        let mut modified_aud = claims.clone();
        modified_aud.aud = Audience::single("other-service");
        let aud_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_aud).expect("ser"));
        let tampered_aud = format!("{}.{}.{}", parts[0], aud_b64, parts[2]);
        assert!(
            matches!(
                verify_token_signature(&tampered_aud, key.public_key_bytes()),
                Err(IdentityError::InvalidToken)
            ),
            "modified aud must be rejected"
        );

        let mut modified_sub = claims;
        modified_sub.sub = "user_attacker".to_string();
        let sub_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&modified_sub).expect("ser"));
        let tampered_sub = format!("{}.{}.{}", parts[0], sub_b64, parts[2]);
        assert!(
            matches!(
                verify_token_signature(&tampered_sub, key.public_key_bytes()),
                Err(IdentityError::InvalidToken)
            ),
            "modified sub must be rejected"
        );
    }

    #[test]
    fn adversarial_garbage_input_never_panics() {
        let key = test_signing_key();
        let pub_key = key.public_key_bytes();

        let cases = [
            "",
            ".",
            "..",
            "...",
            "a.b.c",
            "not-base64.also-not.base64",
            "\0\0\0.\0\0\0.\0\0\0",
            &"A".repeat(10_000),
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30.",
        ];

        for input in &cases {
            let result = verify_token_signature(input, pub_key);
            assert!(result.is_err(), "should reject garbage: {input:?}");

            let result2 = decode_claims_unverified(input);
            assert!(
                result2.is_err(),
                "unverified should reject garbage: {input:?}"
            );

            let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
            let result3 = validate_token_with_time(input, pub_key, now);
            assert!(
                result3.is_err(),
                "timed validation should reject garbage: {input:?}"
            );
        }
    }

    #[test]
    fn audience_single_string_deserializes_from_old_tokens() {
        let json = r#"{
            "sub":"user_abc",
            "iss":"hearth",
            "aud":"hearth",
            "exp":2000000000,
            "iat":1700000000,
            "sid":"session_xyz",
            "tid":"realm_123",
            "token_type":"access",
            "permissions":[]
        }"#;
        let claims: TokenClaims =
            serde_json::from_str(json).expect("should deserialize old-format aud");
        assert!(
            matches!(&claims.aud, Audience::Single(a) if a == "hearth"),
            "old single-string aud should deserialize into Audience::Single"
        );
        assert!(claims.aud.contains("hearth"));
        assert!(!claims.aud.contains("other"));
    }

    #[test]
    fn sec27_nbf_in_future_is_rejected() {
        let key = test_signing_key();
        let base_secs = 1_700_000_000_i64;

        let mut claims = test_claims(base_secs);
        claims.nbf = Some(base_secs + 120);
        let token = key.issue_token(&claims).expect("issue");

        let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
        let result = validate_token_with_time(&token, key.public_key_bytes(), now);
        assert!(
            matches!(result, Err(IdentityError::InvalidToken)),
            "token with nbf 120 s ahead must be rejected; got: {result:?}"
        );
    }

    #[test]
    fn sec27_nbf_within_clock_skew_is_accepted() {
        let key = test_signing_key();
        let base_secs = 1_700_000_000_i64;

        let mut claims = test_claims(base_secs);
        claims.nbf = Some(base_secs + 30);
        let token = key.issue_token(&claims).expect("issue");

        let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
        let result = validate_token_with_time(&token, key.public_key_bytes(), now);
        assert!(
            result.is_ok(),
            "token with nbf within clock-skew must be accepted; got: {result:?}"
        );
    }

    #[test]
    fn sec27_nbf_in_past_is_accepted() {
        let key = test_signing_key();
        let base_secs = 1_700_000_000_i64;

        let mut claims = test_claims(base_secs);
        claims.nbf = Some(base_secs - 300);
        let token = key.issue_token(&claims).expect("issue");

        let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
        let result = validate_token_with_time(&token, key.public_key_bytes(), now);
        assert!(
            result.is_ok(),
            "token with past nbf must be accepted; got: {result:?}"
        );
    }

    #[test]
    fn sec27_absent_nbf_is_accepted() {
        let key = test_signing_key();
        let base_secs = 1_700_000_000_i64;

        let claims = test_claims(base_secs);
        let token = key.issue_token(&claims).expect("issue");

        let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);
        let result = validate_token_with_time(&token, key.public_key_bytes(), now);
        assert!(
            result.is_ok(),
            "token without nbf must be accepted for backward compat; got: {result:?}"
        );
    }

    #[test]
    fn sec27_issue_token_pair_access_always_has_jti() {
        let key = test_signing_key();
        let now = Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC);
        let config = TokenConfig::default();

        let pair = key
            .issue_token_pair(&IssueTokenRequest {
                sub: "user_abc",
                sid: "session_xyz",
                tid: "realm_123",
                oid: None,
                now,
                config: &config,
                issuer_override: None,
                roles: &[],
                groups: &[],
                org_slug: None,
                permissions: &[],
                custom: CustomClaims::new(),
                resource: None,
                dpop_jkt: None,
                sv: None,
                scope: None,
                fid: None,
            })
            .expect("issue pair");

        let access_claims =
            verify_token_signature(pair.access_token(), key.public_key_bytes()).expect("valid");
        assert!(
            access_claims.jti.is_some(),
            "access token must always carry a JTI (HEA-SEC-27)"
        );
        assert!(
            !access_claims.jti.as_deref().unwrap_or("").is_empty(),
            "access token JTI must not be empty"
        );

        let pair2 = key
            .issue_token_pair(&IssueTokenRequest {
                sub: "user_abc",
                sid: "session_xyz",
                tid: "realm_123",
                oid: None,
                now,
                config: &config,
                issuer_override: None,
                roles: &[],
                groups: &[],
                org_slug: None,
                permissions: &[],
                custom: CustomClaims::new(),
                resource: None,
                dpop_jkt: None,
                sv: None,
                scope: None,
                fid: None,
            })
            .expect("issue pair2");
        let second_access_claims =
            verify_token_signature(pair2.access_token(), key.public_key_bytes()).expect("valid");
        assert_ne!(
            access_claims.jti, second_access_claims.jti,
            "JTI must be unique across tokens with identical claims (collision would break revocation)"
        );
    }

    #[test]
    fn audience_multi_serializes_as_array() {
        let uri = Uri::try_from("https://api.example.com".to_string()).expect("valid URI");
        let aud = Audience::with_resource("hearth", &uri);
        let json = serde_json::to_string(&aud).expect("serialize");
        assert!(
            json.starts_with('['),
            "multi-audience should serialize as JSON array, got: {json}"
        );
        assert!(json.contains("hearth"));
        assert!(json.contains("https://api.example.com"));
    }

    #[test]
    fn rsa_signing_key_generates_and_round_trips() {
        let key = RsaSigningKey::generate("hearth-test", 30, SystemClock.now()).expect("generate");

        assert!(!key.pkcs8_bytes().is_empty(), "pkcs8 bytes empty");
        assert!(!key.cert_der().is_empty(), "cert DER empty");
        let reloaded =
            RsaSigningKey::from_pkcs8_and_cert(key.pkcs8_bytes(), key.cert_der()).expect("reload");
        assert_eq!(reloaded.key_id(), key.key_id(), "kid must be deterministic");

        let sig = key.sign(b"hello").expect("sign");
        assert_eq!(sig.len(), 256, "RSA-2048 produces 256-byte signatures");

        let jwk = key.to_jwk().expect("jwk");
        assert_eq!(jwk.kty, "RSA");
        assert_eq!(jwk.alg, "RS256");
        assert_eq!(jwk.kid, key.key_id());
        let n_b64 = jwk.n.as_deref().expect("modulus present");
        let e_b64 = jwk.e.as_deref().expect("exponent present");
        let n_raw = URL_SAFE_NO_PAD.decode(n_b64).expect("decode n");
        assert_eq!(n_raw.len(), 256, "RSA-2048 modulus is 256 bytes");
        assert_eq!(e_b64, "AQAB");
    }

    fn id_token_claims(now_secs: i64) -> TokenClaims {
        let mut claims = test_claims(now_secs);
        claims.token_type = ID_TOKEN_TYPE.to_string();
        claims.nonce = Some("n-0S6_WzA2Mj".to_string());
        claims.azp = Some("client-a".to_string());
        claims
    }

    fn jws_header(token: &str) -> serde_json::Value {
        let header_b64 = token.split('.').next().expect("header segment");
        let bytes = URL_SAFE_NO_PAD.decode(header_b64).expect("header b64");
        serde_json::from_slice(&bytes).expect("header json")
    }

    fn raw_rs256_jwt(key: &RsaIdTokenSigningKey, claims: &TokenClaims) -> String {
        let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": key.key_id()});
        raw_rs256_jwt_with_header(key, &header, claims)
    }

    fn raw_rs256_jwt_with_header(
        key: &RsaIdTokenSigningKey,
        header: &serde_json::Value,
        claims: &TokenClaims,
    ) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header"));
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims"));
        let signing_input = format!("{header_b64}.{claims_b64}");
        let pair = ring::signature::RsaKeyPair::from_pkcs8(key.pkcs8_bytes()).expect("pkcs8");
        let mut sig = vec![0u8; pair.public().modulus_len()];
        pair.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut sig,
        )
        .expect("sign");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    #[test]
    fn rsa_id_token_key_size_is_rsa_3072() {
        assert_eq!(RSA_ID_TOKEN_MODULUS_BITS, 3072);
    }

    #[test]
    fn rsa_id_token_key_follows_the_configured_size_and_publishes_an_rs256_jwk() {
        let key = RsaIdTokenSigningKey::generate().expect("generate");
        assert_eq!(
            key.modulus_bits(),
            RSA_ID_TOKEN_MODULUS_BITS,
            "new ID-token keys must have the configured modulus size"
        );

        let jwk = key.to_jwk().expect("jwk");
        assert_eq!(jwk.kty, "RSA");
        assert_eq!(jwk.alg, "RS256");
        assert_eq!(jwk.use_, "sig");
        assert_eq!(jwk.kid, key.key_id());
        assert_eq!(jwk.x_key_role.as_deref(), Some("id-token-signing"));
        assert!(jwk.crv.is_none() && jwk.x.is_none() && jwk.y.is_none());
        let n = URL_SAFE_NO_PAD
            .decode(jwk.n.as_deref().expect("n"))
            .expect("decode n");
        assert_eq!(
            n.len(),
            RSA_ID_TOKEN_MODULUS_BITS / 8,
            "n is the minimal big-endian modulus: no ASN.1 sign byte"
        );
        assert_eq!(jwk.e.as_deref(), Some("AQAB"));
    }

    #[test]
    fn rsa_id_token_key_round_trips_through_pkcs8_with_a_stable_kid() {
        let key = RsaIdTokenSigningKey::generate().expect("generate");
        let reloaded = RsaIdTokenSigningKey::from_pkcs8(key.pkcs8_bytes()).expect("reload");
        assert_eq!(reloaded.key_id(), key.key_id(), "kid must survive a reload");
        assert_eq!(reloaded.to_jwk().expect("jwk"), key.to_jwk().expect("jwk"));

        let other = RsaIdTokenSigningKey::generate().expect("generate");
        assert_ne!(other.key_id(), key.key_id(), "distinct keys, distinct kids");
    }

    #[test]
    fn rsa_id_token_key_refuses_non_rsa_material() {
        let ed25519 = test_signing_key();
        assert!(
            matches!(
                RsaIdTokenSigningKey::from_pkcs8(ed25519.pkcs8_bytes()),
                Err(IdentityError::SigningError { .. })
            ),
            "an Ed25519 PKCS#8 document must not load as an RSA ID-token key"
        );
        assert!(matches!(
            RsaIdTokenSigningKey::from_pkcs8(b"not a key"),
            Err(IdentityError::SigningError { .. })
        ));
    }

    #[test]
    fn rs256_id_token_carries_rs256_header_and_verifies_against_its_jwk() {
        let key = RsaIdTokenSigningKey::generate().expect("generate");
        let claims = id_token_claims(1_700_000_000);
        let token = key.issue_id_token(&claims).expect("issue");

        let header = jws_header(&token);
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"].as_str(), Some(key.key_id()));

        let verified =
            verify_rs256_id_token_signature(&token, key.public_key_der()).expect("verify");
        assert_eq!(verified, claims);

        let jwk = key.to_jwk().expect("jwk");
        let n = URL_SAFE_NO_PAD.decode(jwk.n.expect("n")).expect("n");
        let e = URL_SAFE_NO_PAD.decode(jwk.e.expect("e")).expect("e");
        let (signing_input, sig_b64) = token.rsplit_once('.').expect("jws");
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).expect("sig");
        ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                &sig,
            )
            .expect("the JWK alone must verify the ID token");
    }

    #[test]
    fn rsa_id_token_key_refuses_to_sign_anything_but_an_id_token() {
        let key = RsaIdTokenSigningKey::generate().expect("generate");
        for token_type in ["access", "refresh", ""] {
            let mut claims = id_token_claims(1_700_000_000);
            claims.token_type = token_type.to_string();
            assert!(
                matches!(
                    key.issue_id_token(&claims),
                    Err(IdentityError::SigningError { .. })
                ),
                "an RSA key must never sign a {token_type:?} token"
            );
        }
    }

    #[test]
    fn eddsa_verifiers_reject_an_rs256_id_token() {
        let rsa = RsaIdTokenSigningKey::generate().expect("generate");
        let ed = test_signing_key();
        let token = rsa
            .issue_id_token(&id_token_claims(1_700_000_000))
            .expect("issue");
        assert!(matches!(
            verify_token_signature(&token, ed.public_key_bytes()),
            Err(IdentityError::InvalidToken)
        ));
        assert!(matches!(
            validate_token_with_time(
                &token,
                ed.public_key_bytes(),
                Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC)
            ),
            Err(IdentityError::InvalidToken)
        ));
        assert!(matches!(
            verify_jwt_typed::<TokenClaims>(&token, ed.public_key_bytes(), Some("JWT")),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn rs256_verifier_rejects_eddsa_tampered_and_foreign_tokens() {
        let rsa = RsaIdTokenSigningKey::generate().expect("generate");
        let claims = id_token_claims(1_700_000_000);

        let ed_token = test_signing_key().issue_token(&claims).expect("issue");
        assert!(matches!(
            verify_rs256_id_token_signature(&ed_token, rsa.public_key_der()),
            Err(IdentityError::InvalidToken)
        ));

        let token = rsa.issue_id_token(&claims).expect("issue");
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut forged = claims.clone();
        forged.sub = "user_attacker".to_string();
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("claims"));
        assert!(matches!(
            verify_rs256_id_token_signature(&parts.join("."), rsa.public_key_der()),
            Err(IdentityError::InvalidToken)
        ));

        let other = RsaIdTokenSigningKey::generate().expect("generate");
        assert!(matches!(
            verify_rs256_id_token_signature(&token, other.public_key_der()),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn rs256_verifier_rejects_a_validly_signed_non_id_token() {
        let rsa = RsaIdTokenSigningKey::generate().expect("generate");
        let mut claims = id_token_claims(1_700_000_000);
        claims.token_type = "access".to_string();
        let token = raw_rs256_jwt(&rsa, &claims);
        assert!(matches!(
            verify_rs256_id_token_signature(&token, rsa.public_key_der()),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn validate_token_with_time_accepts_nbf_at_the_clock_skew_edge() {
        let key = test_signing_key();
        let base_secs = 1_700_000_000_i64;
        let now = Timestamp::from_micros(base_secs * MICROS_PER_SEC);

        let mut claims = test_claims(base_secs);
        claims.nbf = Some(base_secs + CLOCK_SKEW_SECS);
        let at_edge = key.issue_token(&claims).expect("issue");
        validate_token_with_time(&at_edge, key.public_key_bytes(), now)
            .expect("an nbf at the clock-skew edge must be accepted");

        claims.nbf = Some(base_secs + CLOCK_SKEW_SECS + 1);
        let past_edge = key.issue_token(&claims).expect("issue");
        assert!(matches!(
            validate_token_with_time(&past_edge, key.public_key_bytes(), now),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn delegation_chain_lists_sub_then_actors_earliest_first() {
        let act = ActClaim {
            sub: "agent:B".to_string(),
            act: Some(Box::new(ActClaim {
                sub: "agent:A".to_string(),
                act: None,
            })),
        };
        assert_eq!(
            delegation_chain("user:U", Some(&act)),
            vec!["user:U", "agent:A", "agent:B"]
        );
        assert_eq!(delegation_chain("user:U", None), vec!["user:U"]);
    }

    #[test]
    fn audience_resource_is_the_entry_after_the_base_audience() {
        assert_eq!(Audience::single("hearth").resource(), None);
        assert_eq!(Audience::Multi(vec!["hearth".to_string()]).resource(), None);
        assert_eq!(
            Audience::Multi(vec![
                "hearth".to_string(),
                "https://api.example/".to_string()
            ])
            .resource(),
            Some("https://api.example/")
        );
    }

    #[test]
    fn rsa_id_token_key_of_the_minimum_size_loads() {
        let pair =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .expect("generate RSA-2048");
        assert_eq!(RSA_ID_TOKEN_MIN_MODULUS_BITS, 2048);
        RsaIdTokenSigningKey::from_pkcs8(&pair.serialize_der())
            .expect("a key of exactly the minimum size must load");
    }

    #[test]
    fn rs256_verifier_refuses_a_header_with_another_typ() {
        let key = RsaIdTokenSigningKey::generate().expect("generate");
        let claims = id_token_claims(1_700_000_000);
        let control = raw_rs256_jwt_with_header(
            &key,
            &serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": key.key_id()}),
            &claims,
        );
        verify_rs256_id_token_signature(&control, key.public_key_der())
            .expect("control: the same token with typ JWT verifies");

        let other_typ = raw_rs256_jwt_with_header(
            &key,
            &serde_json::json!({"alg": "RS256", "typ": "at+jwt", "kid": key.key_id()}),
            &claims,
        );
        assert!(matches!(
            verify_rs256_id_token_signature(&other_typ, key.public_key_der()),
            Err(IdentityError::InvalidToken)
        ));
    }
}
