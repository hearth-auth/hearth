use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use ring::signature;
use serde::{Deserialize, Serialize};

use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;

const CHALLENGE_SIZE: usize = 32;

const CHALLENGE_EXPIRY_MICROS: i64 = 5 * 60 * 1_000_000;

const COSE_ALG_ES256: i64 = -7;

const COSE_ALG_EDDSA: i64 = -8;

const COSE_KTY_EC2: i64 = 2;

const COSE_KTY_OKP: i64 = 1;

const COSE_CRV_P256: i64 = 1;

const COSE_CRV_ED25519: i64 = 6;

const COSE_LABEL_KTY: i64 = 1;
const COSE_LABEL_ALG: i64 = 3;
const COSE_LABEL_CRV: i64 = -1;
const COSE_LABEL_X: i64 = -2;
const COSE_LABEL_Y: i64 = -3;

#[derive(Debug, Clone)]
pub(crate) struct PendingWebAuthnChallenge {
    pub challenge: Vec<u8>,
    pub realm_id: RealmId,
    pub rp_id: String,
    pub user_id: Option<UserId>,
    pub ceremony_type: CeremonyType,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeremonyType {
    Registration,
    Authentication,
}

#[derive(Debug, Clone)]
pub struct WebAuthnCredentialInfo {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) algorithm: i64,
    pub(crate) discoverable: bool,
    pub(crate) name: Option<String>,
}

impl WebAuthnCredentialInfo {
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn credential_id_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    pub fn algorithm(&self) -> i64 {
        self.algorithm
    }

    pub fn discoverable(&self) -> bool {
        self.discoverable
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredWebAuthnCredential {
    pub credential_id_b64: String,
    pub cose_public_key_b64: String,
    pub algorithm: i64,
    pub sign_count: u32,
    pub discoverable: bool,
    pub rp_id: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistrationOptions {
    pub rp_id: String,
    pub discoverable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClientExtensionResults {
    #[serde(default, rename = "largeBlob", skip_serializing_if = "Option::is_none")]
    pub large_blob: Option<LargeBlobOutputs>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct LargeBlobOutputs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported: Option<bool>,
}

impl ClientExtensionResults {
    #[must_use]
    pub fn large_blob_supported(&self) -> bool {
        self.large_blob
            .as_ref()
            .and_then(|lb| lb.supported)
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RegistrationExtensionInputs {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prf: Option<PrfInputs>,
    #[serde(rename = "largeBlob", skip_serializing_if = "Option::is_none")]
    pub large_blob: Option<LargeBlobInputs>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PrfInputs {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LargeBlobInputs {
    pub support: &'static str,
}

impl RegistrationExtensionInputs {
    #[must_use]
    pub fn for_policy(policy: Option<&crate::identity::WebAuthnAttestationPolicy>) -> Self {
        let Some(p) = policy else {
            return Self::default();
        };
        Self {
            prf: p.require_prf.then_some(PrfInputs {}),
            large_blob: p.require_large_blob.then_some(LargeBlobInputs {
                support: "required",
            }),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prf.is_none() && self.large_blob.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticationOptions {
    pub rp_id: String,
}

#[derive(Debug)]
pub struct CompleteAuthenticationParams<'a> {
    pub credential_id: &'a [u8],
    pub client_data_json: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
    pub user_handle: Option<&'a [u8]>,
    pub origin: &'a str,
}

#[derive(Debug, Clone)]
pub struct WebAuthnAuthResult {
    credential_id: Vec<u8>,
    user_id: UserId,
    sign_count: u32,
    user_verified: bool,
}

impl WebAuthnAuthResult {
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    pub fn user_verified(&self) -> bool {
        self.user_verified
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeRedemptionError {
    NotFound,
    RealmMismatch,
    CeremonyMismatch,
}

impl ChallengeRedemptionError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NotFound => "challenge not found or expired",
            Self::RealmMismatch => "challenge was issued for a different realm",
            Self::CeremonyMismatch => "challenge was issued for a different ceremony",
        }
    }
}

impl fmt::Display for ChallengeRedemptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

pub(crate) struct WebAuthnChallengeStore {
    challenges: Mutex<PendingChallenges>,
    #[cfg(test)]
    examined: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct PendingChallenges {
    by_key: HashMap<String, PendingWebAuthnChallenge>,
    by_age: VecDeque<(i64, String)>,
}

impl fmt::Debug for WebAuthnChallengeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnChallengeStore")
            .finish_non_exhaustive()
    }
}

impl WebAuthnChallengeStore {
    pub(crate) fn new() -> Self {
        Self {
            challenges: Mutex::new(PendingChallenges::default()),
            #[cfg(test)]
            examined: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn insert(&self, challenge: PendingWebAuthnChallenge) -> String {
        let key = URL_SAFE_NO_PAD.encode(&challenge.challenge);
        let mut pending = self.challenges.lock().expect("challenge store lock");
        pending
            .by_age
            .push_back((challenge.created_at, key.clone()));
        pending.by_key.insert(key.clone(), challenge);
        key
    }

    pub(crate) fn redeem(
        &self,
        key: &str,
        realm_id: &RealmId,
        ceremony_type: CeremonyType,
    ) -> Result<PendingWebAuthnChallenge, ChallengeRedemptionError> {
        let mut challenges = self.challenges.lock().expect("challenge store lock");
        let map = &mut challenges.by_key;
        let pending = map.get(key).ok_or(ChallengeRedemptionError::NotFound)?;
        if &pending.realm_id != realm_id {
            return Err(ChallengeRedemptionError::RealmMismatch);
        }
        if pending.ceremony_type != ceremony_type {
            return Err(ChallengeRedemptionError::CeremonyMismatch);
        }
        // INVARIANT: `get` above proved the key is present and the map is
        // still locked, so the removal cannot fail.
        map.remove(key).ok_or(ChallengeRedemptionError::NotFound)
    }

    pub(crate) fn cleanup_expired(&self, now_micros: i64) {
        let mut guard = self.challenges.lock().expect("challenge store lock");
        let pending = &mut *guard;
        while let Some(&(created_at, _)) = pending.by_age.front() {
            #[cfg(test)]
            self.examined
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if now_micros - created_at < CHALLENGE_EXPIRY_MICROS {
                break;
            }
            if let Some((_, key)) = pending.by_age.pop_front() {
                if pending
                    .by_key
                    .get(&key)
                    .is_some_and(|p| p.created_at == created_at)
                {
                    pending.by_key.remove(&key);
                }
            }
        }
    }
}

pub(crate) fn generate_challenge() -> Result<Vec<u8>, IdentityError> {
    let rng = ring::rand::SystemRandom::new();
    let mut buf = vec![0u8; CHALLENGE_SIZE];
    rng.fill(&mut buf)
        .map_err(|_| IdentityError::SigningError {
            reason: "failed to generate WebAuthn challenge".to_string(),
        })?;
    Ok(buf)
}

#[derive(Debug)]
struct ClientData {
    r#type: String,
    challenge: String,
    origin: String,
}

fn client_challenge_matches(received: &str, expected: &[u8]) -> bool {
    crate::core::ct_eq_secret_str(received, &URL_SAFE_NO_PAD.encode(expected))
}

fn parse_client_data_json(raw: &[u8]) -> Result<ClientData, IdentityError> {
    #[derive(Deserialize)]
    struct RawClientData {
        #[serde(rename = "type")]
        r#type: String,
        challenge: String,
        origin: String,
    }

    let parsed: RawClientData =
        serde_json::from_slice(raw).map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid clientDataJSON: {e}"),
        })?;

    Ok(ClientData {
        r#type: parsed.r#type,
        challenge: parsed.challenge,
        origin: parsed.origin,
    })
}

#[derive(Debug)]
struct AuthenticatorData {
    rp_id_hash: [u8; 32],
    flags: u8,
    sign_count: u32,
    attested_credential: Option<AttestedCredentialData>,
}

#[derive(Debug)]
struct AttestedCredentialData {
    aaguid: [u8; 16],
    credential_id: Vec<u8>,
    cose_public_key: Vec<u8>,
}

fn parse_authenticator_data(data: &[u8]) -> Result<AuthenticatorData, IdentityError> {
    if data.len() < 37 {
        return Err(IdentityError::InvalidInput {
            reason: format!(
                "authenticator data too short: {} bytes, need at least 37",
                data.len()
            ),
        });
    }

    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&data[..32]);

    let flags = data[32];
    let sign_count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);

    let attested_credential = if flags & 0x40 != 0 {
        if data.len() < 55 {
            return Err(IdentityError::InvalidInput {
                reason: "authenticator data too short for attested credential data".to_string(),
            });
        }

        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(&data[37..53]);

        let cred_id_len = u16::from_be_bytes([data[53], data[54]]) as usize;
        let cred_id_end = 55 + cred_id_len;

        if data.len() < cred_id_end {
            return Err(IdentityError::InvalidInput {
                reason: "authenticator data truncated in credential ID".to_string(),
            });
        }

        let credential_id = data[55..cred_id_end].to_vec();

        let cose_public_key = data[cred_id_end..].to_vec();

        Some(AttestedCredentialData {
            aaguid,
            credential_id,
            cose_public_key,
        })
    } else {
        None
    };

    Ok(AuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
        attested_credential,
    })
}

fn parse_extensions_has_prf(auth_data: &[u8]) -> bool {
    parse_extension_key_present(auth_data, "prf")
        || parse_extension_value(auth_data, "hmac-secret")
            .is_some_and(|v| v == ciborium::Value::Bool(true))
}

fn parse_extension_key_present(auth_data: &[u8], key: &str) -> bool {
    parse_extension_value(auth_data, key).is_some()
}

fn parse_extension_value(auth_data: &[u8], key: &str) -> Option<ciborium::Value> {
    if auth_data.len() < 37 {
        return None;
    }
    let flags = auth_data[32];
    if flags & 0x80 == 0 {
        return None;
    }

    let ext_offset = if flags & 0x40 != 0 {
        if auth_data.len() < 55 {
            return None;
        }
        let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let cose_key_start = 55 + cred_id_len;
        if auth_data.len() <= cose_key_start {
            return None;
        }
        let cose_bytes = &auth_data[cose_key_start..];
        let mut cursor = std::io::Cursor::new(cose_bytes);
        match ciborium::from_reader::<ciborium::Value, _>(&mut cursor) {
            Ok(_) => cose_key_start + cursor.position() as usize,
            Err(_) => return None,
        }
    } else {
        37
    };

    if auth_data.len() <= ext_offset {
        return None;
    }

    let ext_bytes = &auth_data[ext_offset..];
    match ciborium::from_reader::<ciborium::Value, _>(ext_bytes) {
        Ok(ciborium::Value::Map(entries)) => entries
            .into_iter()
            .find(|(k, _)| k.as_text().is_some_and(|t| t == key))
            .map(|(_, v)| v),
        _ => None,
    }
}

#[derive(Debug)]
struct AttestationObject {
    auth_data: Vec<u8>,
    att_stmt: AttestationStatement,
}

#[derive(Debug)]
enum AttestationStatement {
    None,
    PackedSelf { alg: i64, sig: Vec<u8> },
    PackedFull,
    Unsupported(String),
}

fn parse_attestation_object(raw: &[u8]) -> Result<AttestationObject, IdentityError> {
    let value: ciborium::Value =
        ciborium::from_reader(raw).map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid CBOR in attestation object: {e}"),
        })?;

    let map = value.as_map().ok_or_else(|| IdentityError::InvalidInput {
        reason: "attestation object is not a CBOR map".to_string(),
    })?;

    let mut fmt = None;
    let mut auth_data = None;
    let mut att_stmt_value = None;

    for (k, v) in map {
        let key = k.as_text().unwrap_or("");
        match key {
            "fmt" => {
                fmt = v.as_text().map(std::string::ToString::to_string);
            }
            "authData" => {
                auth_data = v.as_bytes().cloned();
            }
            "attStmt" => {
                att_stmt_value = Some(v.clone());
            }
            _ => {}
        }
    }

    let fmt = fmt.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing 'fmt' in attestation object".to_string(),
    })?;

    let auth_data = auth_data.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing 'authData' in attestation object".to_string(),
    })?;

    let att_stmt = match fmt.as_str() {
        "none" => AttestationStatement::None,
        "packed" => parse_packed_att_stmt(att_stmt_value.as_ref())?,
        other => AttestationStatement::Unsupported(other.to_string()),
    };

    Ok(AttestationObject {
        auth_data,
        att_stmt,
    })
}

fn parse_packed_att_stmt(
    value: Option<&ciborium::Value>,
) -> Result<AttestationStatement, IdentityError> {
    let map = value
        .and_then(|v| v.as_map())
        .ok_or_else(|| IdentityError::InvalidInput {
            reason: "missing or invalid attStmt in packed attestation".to_string(),
        })?;

    let mut alg = None;
    let mut sig = None;
    let mut has_x5c = false;

    for (k, v) in map {
        let key = k.as_text().unwrap_or("");
        match key {
            "alg" => {
                alg = v.as_integer().and_then(|i| i64::try_from(i).ok());
            }
            "sig" => {
                sig = v.as_bytes().cloned();
            }
            "x5c" => {
                has_x5c = true;
            }
            _ => {}
        }
    }

    if has_x5c {
        return Ok(AttestationStatement::PackedFull);
    }

    let alg = alg.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing 'alg' in packed attStmt".to_string(),
    })?;

    let sig = sig.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing 'sig' in packed attStmt".to_string(),
    })?;

    Ok(AttestationStatement::PackedSelf { alg, sig })
}

fn extract_cose_key_params(cose_bytes: &[u8]) -> Result<(i64, i64, i64), IdentityError> {
    let value: ciborium::Value =
        ciborium::from_reader(cose_bytes).map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid CBOR in COSE key: {e}"),
        })?;

    let map = value.as_map().ok_or_else(|| IdentityError::InvalidInput {
        reason: "COSE key is not a CBOR map".to_string(),
    })?;

    let mut kty = None;
    let mut alg = None;
    let mut crv = None;

    for (k, v) in map {
        if let Some(label) = k.as_integer().and_then(|i| i64::try_from(i).ok()) {
            match label {
                COSE_LABEL_KTY => kty = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                COSE_LABEL_ALG => alg = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                COSE_LABEL_CRV => crv = v.as_integer().and_then(|i| i64::try_from(i).ok()),
                _ => {}
            }
        }
    }

    let kty = kty.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing kty in COSE key".to_string(),
    })?;

    let alg = alg.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing alg in COSE key".to_string(),
    })?;

    let crv = crv.ok_or_else(|| IdentityError::InvalidInput {
        reason: "missing crv in COSE key".to_string(),
    })?;

    Ok((kty, alg, crv))
}

fn extract_public_key_bytes(cose_bytes: &[u8]) -> Result<(i64, Vec<u8>), IdentityError> {
    let value: ciborium::Value =
        ciborium::from_reader(cose_bytes).map_err(|e| IdentityError::InvalidInput {
            reason: format!("invalid CBOR in COSE key: {e}"),
        })?;

    let map = value.as_map().ok_or_else(|| IdentityError::InvalidInput {
        reason: "COSE key is not a CBOR map".to_string(),
    })?;

    let (kty, alg, crv) = extract_cose_key_params(cose_bytes)?;

    let mut x_bytes = None;
    let mut y_bytes = None;

    for (k, v) in map {
        if let Some(label) = k.as_integer().and_then(|i| i64::try_from(i).ok()) {
            match label {
                COSE_LABEL_X => x_bytes = v.as_bytes().cloned(),
                COSE_LABEL_Y => y_bytes = v.as_bytes().cloned(),
                _ => {}
            }
        }
    }

    match (kty, crv) {
        (COSE_KTY_EC2, COSE_CRV_P256) => {
            let x = x_bytes.ok_or_else(|| IdentityError::InvalidInput {
                reason: "missing x-coordinate in EC2 COSE key".to_string(),
            })?;
            let y = y_bytes.ok_or_else(|| IdentityError::InvalidInput {
                reason: "missing y-coordinate in EC2 COSE key".to_string(),
            })?;
            if x.len() != 32 || y.len() != 32 {
                return Err(IdentityError::InvalidInput {
                    reason: format!(
                        "invalid P-256 key coordinates: x={}, y={}",
                        x.len(),
                        y.len()
                    ),
                });
            }
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            Ok((alg, uncompressed))
        }
        (COSE_KTY_OKP, COSE_CRV_ED25519) => {
            let x = x_bytes.ok_or_else(|| IdentityError::InvalidInput {
                reason: "missing x (public key) in OKP COSE key".to_string(),
            })?;
            if x.len() != 32 {
                return Err(IdentityError::InvalidInput {
                    reason: format!("invalid Ed25519 key length: {}", x.len()),
                });
            }
            Ok((alg, x))
        }
        _ => Err(IdentityError::InvalidInput {
            reason: format!("unsupported COSE key type: kty={kty}, crv={crv}"),
        }),
    }
}

fn verify_signature(
    cose_public_key: &[u8],
    signed_data: &[u8],
    signature_bytes: &[u8],
) -> Result<(), IdentityError> {
    let (alg, raw_key) = extract_public_key_bytes(cose_public_key)?;

    match alg {
        COSE_ALG_ES256 => {
            let asn1_key =
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &raw_key);
            asn1_key
                .verify(signed_data, signature_bytes)
                .or_else(|_| {
                    let fixed_key = signature::UnparsedPublicKey::new(
                        &signature::ECDSA_P256_SHA256_FIXED,
                        &raw_key,
                    );
                    fixed_key.verify(signed_data, signature_bytes)
                })
                .map_err(|_| IdentityError::InvalidInput {
                    reason: "ES256 signature verification failed".to_string(),
                })
        }
        COSE_ALG_EDDSA => {
            let public_key = signature::UnparsedPublicKey::new(&signature::ED25519, &raw_key);
            public_key
                .verify(signed_data, signature_bytes)
                .map_err(|_| IdentityError::InvalidInput {
                    reason: "EdDSA signature verification failed".to_string(),
                })
        }
        _ => Err(IdentityError::InvalidInput {
            reason: format!("unsupported COSE algorithm: {alg}"),
        }),
    }
}

pub fn fuzz_parse_webauthn(data: &[u8]) {
    let _ = parse_attestation_object(data);
    let _ = parse_authenticator_data(data);
    let _ = parse_client_data_json(data);
    let _ = extract_cose_key_params(data);
    let _ = extract_public_key_bytes(data);
}

pub(crate) fn registration_user_verified(
    attestation_object_bytes: &[u8],
) -> Result<bool, IdentityError> {
    let att_obj = parse_attestation_object(attestation_object_bytes)?;
    let auth_data = parse_authenticator_data(&att_obj.auth_data)?;
    Ok(auth_data.flags & 0x04 != 0)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn complete_registration(
    pending: &PendingWebAuthnChallenge,
    client_data_json: &[u8],
    attestation_object_bytes: &[u8],
    origin: &str,
    now_micros: i64,
    policy: Option<&crate::identity::WebAuthnAttestationPolicy>,
    client_extensions: &ClientExtensionResults,
) -> Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError> {
    let client_data = parse_client_data_json(client_data_json)?;

    if client_data.r#type != "webauthn.create" {
        return Err(IdentityError::WebAuthnRegistrationFailed {
            reason: format!(
                "expected type 'webauthn.create', got '{}'",
                client_data.r#type
            ),
        });
    }

    if !client_challenge_matches(&client_data.challenge, &pending.challenge) {
        return Err(IdentityError::WebAuthnRegistrationFailed {
            reason: "challenge mismatch".to_string(),
        });
    }

    if client_data.origin != origin {
        return Err(IdentityError::WebAuthnRegistrationFailed {
            reason: format!(
                "origin mismatch: expected '{origin}', got '{}'",
                client_data.origin
            ),
        });
    }

    let att_obj = parse_attestation_object(attestation_object_bytes)?;

    let auth_data = parse_authenticator_data(&att_obj.auth_data)?;

    let expected_rp_id_hash = ring::digest::digest(&ring::digest::SHA256, pending.rp_id.as_bytes());
    if auth_data.rp_id_hash != expected_rp_id_hash.as_ref() {
        return Err(IdentityError::WebAuthnRegistrationFailed {
            reason: "RP ID hash mismatch".to_string(),
        });
    }

    if auth_data.flags & 0x01 == 0 {
        return Err(IdentityError::WebAuthnRegistrationFailed {
            reason: "user presence flag not set".to_string(),
        });
    }

    let cred_data =
        auth_data
            .attested_credential
            .ok_or_else(|| IdentityError::WebAuthnRegistrationFailed {
                reason: "no attested credential data in authenticator data".to_string(),
            })?;

    let (alg, _raw_key) = extract_public_key_bytes(&cred_data.cose_public_key)?;

    match &att_obj.att_stmt {
        AttestationStatement::None => {
            if let Some(p) = policy {
                if !p.allow_none {
                    return Err(IdentityError::AttestationPolicyViolation {
                        reason: "attestation format 'none' is not permitted by realm policy"
                            .to_string(),
                    });
                }
            }
        }
        AttestationStatement::PackedSelf { alg: stmt_alg, sig } => {
            if *stmt_alg != alg {
                return Err(IdentityError::InvalidAttestation {
                    reason: format!(
                        "packed self-attestation alg mismatch: stmt={stmt_alg}, key={alg}"
                    ),
                });
            }
            let client_data_hash = ring::digest::digest(&ring::digest::SHA256, client_data_json);
            let mut signed_data = att_obj.auth_data.clone();
            signed_data.extend_from_slice(client_data_hash.as_ref());
            verify_signature(&cred_data.cose_public_key, &signed_data, sig)?;
        }
        AttestationStatement::PackedFull => {
            return Err(IdentityError::InvalidAttestation {
                reason: "packed attestation with x5c certificate chain is not supported"
                    .to_string(),
            });
        }
        AttestationStatement::Unsupported(fmt) => {
            return Err(IdentityError::InvalidAttestation {
                reason: format!("unsupported attestation format: {fmt}"),
            });
        }
    }

    if let Some(p) = policy {
        if !p.aaguid_allowlist.is_empty() {
            let aaguid_uuid = uuid::Uuid::from_bytes(cred_data.aaguid);
            let aaguid_str = aaguid_uuid.hyphenated().to_string();
            if !p
                .aaguid_allowlist
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&aaguid_str))
            {
                return Err(IdentityError::AttestationPolicyViolation {
                    reason: format!(
                        "authenticator AAGUID '{aaguid_str}' is not in the realm allowlist"
                    ),
                });
            }
        }

        if p.require_prf && !parse_extensions_has_prf(&att_obj.auth_data) {
            return Err(IdentityError::AttestationPolicyViolation {
                reason: "realm policy requires PRF extension support; authenticator did not \
                         report it"
                    .to_string(),
            });
        }
        if p.require_large_blob && !client_extensions.large_blob_supported() {
            return Err(IdentityError::AttestationPolicyViolation {
                reason: "realm policy requires largeBlob extension support; the client did not \
                         report it"
                    .to_string(),
            });
        }
    }

    let credential_id = cred_data.credential_id;

    let info = WebAuthnCredentialInfo {
        credential_id: credential_id.clone(),
        algorithm: alg,
        discoverable: false,
        name: None,
    };

    let stored = StoredWebAuthnCredential {
        credential_id_b64: URL_SAFE_NO_PAD.encode(&credential_id),
        cose_public_key_b64: URL_SAFE_NO_PAD.encode(&cred_data.cose_public_key),
        algorithm: alg,
        sign_count: auth_data.sign_count,
        discoverable: false,
        rp_id: pending.rp_id.clone(),
        created_at: now_micros,
        name: None,
    };

    Ok((info, stored))
}

pub(crate) fn complete_authentication(
    pending: &PendingWebAuthnChallenge,
    stored: &StoredWebAuthnCredential,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature_bytes: &[u8],
    user_handle: Option<&[u8]>,
    origin: &str,
) -> Result<WebAuthnAuthResult, IdentityError> {
    let client_data = parse_client_data_json(client_data_json)?;

    if client_data.r#type != "webauthn.get" {
        return Err(IdentityError::WebAuthnAuthenticationFailed {
            reason: format!("expected type 'webauthn.get', got '{}'", client_data.r#type),
        });
    }

    if !client_challenge_matches(&client_data.challenge, &pending.challenge) {
        return Err(IdentityError::InvalidAssertion {
            reason: "challenge mismatch".to_string(),
        });
    }

    if client_data.origin != origin {
        return Err(IdentityError::InvalidAssertion {
            reason: format!(
                "origin mismatch: expected '{origin}', got '{}'",
                client_data.origin
            ),
        });
    }

    let auth_data = parse_authenticator_data(authenticator_data)?;

    let expected_rp_id_hash = ring::digest::digest(&ring::digest::SHA256, pending.rp_id.as_bytes());
    if auth_data.rp_id_hash != expected_rp_id_hash.as_ref() {
        return Err(IdentityError::InvalidAssertion {
            reason: "RP ID hash mismatch".to_string(),
        });
    }

    if auth_data.flags & 0x01 == 0 {
        return Err(IdentityError::InvalidAssertion {
            reason: "user presence flag not set".to_string(),
        });
    }

    if (auth_data.sign_count != 0 || stored.sign_count != 0)
        && auth_data.sign_count <= stored.sign_count
    {
        return Err(IdentityError::InvalidAssertion {
            reason: format!(
                "sign counter did not increment: stored={}, received={}",
                stored.sign_count, auth_data.sign_count
            ),
        });
    }

    let cose_key_bytes = URL_SAFE_NO_PAD
        .decode(&stored.cose_public_key_b64)
        .map_err(|e| IdentityError::InvalidAssertion {
            reason: format!("invalid stored COSE key: {e}"),
        })?;

    let client_data_hash = ring::digest::digest(&ring::digest::SHA256, client_data_json);
    let mut signed_data = authenticator_data.to_vec();
    signed_data.extend_from_slice(client_data_hash.as_ref());

    verify_signature(&cose_key_bytes, &signed_data, signature_bytes).map_err(|_| {
        IdentityError::InvalidAssertion {
            reason: "signature verification failed".to_string(),
        }
    })?;

    let user_id = if let Some(uid) = pending.user_id.as_ref() {
        uid.clone()
    } else if let Some(handle) = user_handle {
        let uuid = if handle.len() == 16 {
            uuid::Uuid::from_slice(handle).map_err(|_| IdentityError::InvalidAssertion {
                reason: "invalid 16-byte userHandle".to_string(),
            })?
        } else {
            let uuid_str =
                std::str::from_utf8(handle).map_err(|_| IdentityError::InvalidAssertion {
                    reason: "invalid userHandle encoding".to_string(),
                })?;
            uuid::Uuid::parse_str(uuid_str).map_err(|_| IdentityError::InvalidAssertion {
                reason: "invalid user UUID in userHandle".to_string(),
            })?
        };
        UserId::new(uuid)
    } else {
        return Err(IdentityError::InvalidAssertion {
            reason: "no user ID available (not discoverable and no user specified)".to_string(),
        });
    };

    let credential_id = URL_SAFE_NO_PAD
        .decode(&stored.credential_id_b64)
        .map_err(|e| IdentityError::InvalidAssertion {
            reason: format!("invalid stored credential ID: {e}"),
        })?;

    Ok(WebAuthnAuthResult {
        credential_id,
        user_id,
        sign_count: auth_data.sign_count,
        user_verified: auth_data.flags & 0x04 != 0,
    })
}

#[cfg(test)]
pub(crate) mod test_helper {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    #[allow(dead_code)]
    pub(crate) struct WebAuthnTestHelper {
        key_pair_pkcs8: Vec<u8>,
        pub credential_id: Vec<u8>,
        pub rp_id: String,
    }

    #[allow(dead_code)]
    impl WebAuthnTestHelper {
        pub fn new(rp_id: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("generate P-256 key");

            let mut cred_id = vec![0u8; 32];
            rng.fill(&mut cred_id).expect("random cred id");

            Self {
                key_pair_pkcs8: pkcs8.as_ref().to_vec(),
                credential_id: cred_id,
                rp_id: rp_id.to_string(),
            }
        }

        pub fn cose_public_key(&self) -> Vec<u8> {
            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.key_pair_pkcs8,
                &rng,
            )
            .expect("load key pair");

            let pub_key = key_pair.public_key().as_ref();
            assert_eq!(pub_key.len(), 65);
            let x = &pub_key[1..33];
            let y = &pub_key[33..65];

            let cose_map = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Integer(COSE_LABEL_KTY.into()),
                    ciborium::Value::Integer(COSE_KTY_EC2.into()),
                ),
                (
                    ciborium::Value::Integer(COSE_LABEL_ALG.into()),
                    ciborium::Value::Integer(COSE_ALG_ES256.into()),
                ),
                (
                    ciborium::Value::Integer(COSE_LABEL_CRV.into()),
                    ciborium::Value::Integer(COSE_CRV_P256.into()),
                ),
                (
                    ciborium::Value::Integer(COSE_LABEL_X.into()),
                    ciborium::Value::Bytes(x.to_vec()),
                ),
                (
                    ciborium::Value::Integer(COSE_LABEL_Y.into()),
                    ciborium::Value::Bytes(y.to_vec()),
                ),
            ]);

            let mut buf = Vec::new();
            ciborium::into_writer(&cose_map, &mut buf).expect("encode COSE key");
            buf
        }

        #[allow(clippy::cast_possible_truncation)]
        pub fn build_auth_data(&self, sign_count: u32, include_credential: bool) -> Vec<u8> {
            let rp_id_hash = ring::digest::digest(&ring::digest::SHA256, self.rp_id.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(rp_id_hash.as_ref());

            let flags: u8 = if include_credential { 0x41 } else { 0x01 };
            data.push(flags);

            data.extend_from_slice(&sign_count.to_be_bytes());

            if include_credential {
                data.extend_from_slice(&[0u8; 16]);
                let cred_id_len = self.credential_id.len() as u16;
                data.extend_from_slice(&cred_id_len.to_be_bytes());
                data.extend_from_slice(&self.credential_id);
                data.extend_from_slice(&self.cose_public_key());
            }

            data
        }

        pub fn build_client_data_json(
            ceremony_type: &str,
            challenge: &[u8],
            origin: &str,
        ) -> Vec<u8> {
            let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
            serde_json::to_vec(&serde_json::json!({
                "type": ceremony_type,
                "challenge": challenge_b64,
                "origin": origin,
            }))
            .expect("serialize clientDataJSON")
        }

        pub fn build_registration_response(
            &self,
            challenge: &[u8],
            origin: &str,
        ) -> (Vec<u8>, Vec<u8>) {
            self.build_registration_response_with_extensions(challenge, origin, &[])
        }

        pub fn build_registration_response_with_extensions(
            &self,
            challenge: &[u8],
            origin: &str,
            extensions: &[(&str, bool)],
        ) -> (Vec<u8>, Vec<u8>) {
            let client_data_json =
                Self::build_client_data_json("webauthn.create", challenge, origin);
            let mut auth_data = self.build_auth_data(0, true);
            if !extensions.is_empty() {
                auth_data[32] |= 0x80;
                let map = ciborium::Value::Map(
                    extensions
                        .iter()
                        .map(|(k, v)| {
                            (
                                ciborium::Value::Text((*k).to_string()),
                                ciborium::Value::Bool(*v),
                            )
                        })
                        .collect(),
                );
                ciborium::into_writer(&map, &mut auth_data).expect("encode extensions");
            }

            let att_obj = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("fmt".to_string()),
                    ciborium::Value::Text("none".to_string()),
                ),
                (
                    ciborium::Value::Text("attStmt".to_string()),
                    ciborium::Value::Map(vec![]),
                ),
                (
                    ciborium::Value::Text("authData".to_string()),
                    ciborium::Value::Bytes(auth_data),
                ),
            ]);

            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode attestation");

            (client_data_json, att_bytes)
        }

        pub fn build_packed_registration_response(
            &self,
            challenge: &[u8],
            origin: &str,
        ) -> (Vec<u8>, Vec<u8>) {
            let client_data_json =
                Self::build_client_data_json("webauthn.create", challenge, origin);
            let auth_data = self.build_auth_data(0, true);

            let client_data_hash = ring::digest::digest(&ring::digest::SHA256, &client_data_json);
            let mut signed_data = auth_data.clone();
            signed_data.extend_from_slice(client_data_hash.as_ref());

            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.key_pair_pkcs8,
                &rng,
            )
            .expect("load key pair for signing");
            let sig = key_pair.sign(&rng, &signed_data).expect("sign");

            let att_obj = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("fmt".to_string()),
                    ciborium::Value::Text("packed".to_string()),
                ),
                (
                    ciborium::Value::Text("attStmt".to_string()),
                    ciborium::Value::Map(vec![
                        (
                            ciborium::Value::Text("alg".to_string()),
                            ciborium::Value::Integer(COSE_ALG_ES256.into()),
                        ),
                        (
                            ciborium::Value::Text("sig".to_string()),
                            ciborium::Value::Bytes(sig.as_ref().to_vec()),
                        ),
                    ]),
                ),
                (
                    ciborium::Value::Text("authData".to_string()),
                    ciborium::Value::Bytes(auth_data),
                ),
            ]);

            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode attestation");

            (client_data_json, att_bytes)
        }

        pub fn build_authentication_response(
            &self,
            challenge: &[u8],
            origin: &str,
            sign_count: u32,
            user_handle: Option<&str>,
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
            let client_data_json = Self::build_client_data_json("webauthn.get", challenge, origin);
            let auth_data = self.build_auth_data(sign_count, false);

            let client_data_hash = ring::digest::digest(&ring::digest::SHA256, &client_data_json);
            let mut signed_data = auth_data.clone();
            signed_data.extend_from_slice(client_data_hash.as_ref());

            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.key_pair_pkcs8,
                &rng,
            )
            .expect("load key pair");
            let sig = key_pair.sign(&rng, &signed_data).expect("sign");

            let handle = user_handle.map(|h| h.as_bytes().to_vec());

            (client_data_json, auth_data, sig.as_ref().to_vec(), handle)
        }

        pub fn build_auth_data_custom_rp(rp_id: &str, sign_count: u32) -> Vec<u8> {
            let rp_id_hash = ring::digest::digest(&ring::digest::SHA256, rp_id.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(rp_id_hash.as_ref());
            data.push(0x01);
            data.extend_from_slice(&sign_count.to_be_bytes());
            data
        }

        pub fn sign(&self, data: &[u8]) -> Vec<u8> {
            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.key_pair_pkcs8,
                &rng,
            )
            .expect("load key pair");
            let sig = key_pair.sign(&rng, data).expect("sign");
            sig.as_ref().to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_helper::WebAuthnTestHelper;
    use super::*;

    fn test_realm() -> RealmId {
        RealmId::new(uuid::Uuid::nil())
    }

    #[test]
    fn challenge_generation_produces_32_bytes() {
        let challenge = generate_challenge().expect("generate");
        assert_eq!(challenge.len(), CHALLENGE_SIZE);
    }

    #[test]
    fn challenge_store_insert_and_remove() {
        let store = WebAuthnChallengeStore::new();
        let challenge = generate_challenge().expect("generate");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let key = store.insert(pending);
        assert!(store
            .redeem(&key, &test_realm(), CeremonyType::Registration)
            .is_ok());
        assert!(matches!(
            store.redeem(&key, &test_realm(), CeremonyType::Registration),
            Err(ChallengeRedemptionError::NotFound)
        ));
    }

    #[test]
    fn challenge_store_refuses_a_foreign_realm_without_consuming_the_entry() {
        let store = WebAuthnChallengeStore::new();
        let realm_a = RealmId::generate();
        let realm_b = RealmId::generate();
        let key = store.insert(PendingWebAuthnChallenge {
            challenge: generate_challenge().expect("generate"),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: realm_a.clone(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        });

        assert!(matches!(
            store.redeem(&key, &realm_b, CeremonyType::Registration),
            Err(ChallengeRedemptionError::RealmMismatch)
        ));
        assert!(
            store
                .redeem(&key, &realm_a, CeremonyType::Registration)
                .is_ok(),
            "the minting realm must still be able to redeem its own challenge"
        );
    }

    #[test]
    fn challenge_store_refuses_the_other_ceremony() {
        let store = WebAuthnChallengeStore::new();
        let realm = RealmId::generate();
        let reg_key = store.insert(PendingWebAuthnChallenge {
            challenge: generate_challenge().expect("generate"),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: realm.clone(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        });
        let auth_key = store.insert(PendingWebAuthnChallenge {
            challenge: generate_challenge().expect("generate"),
            rp_id: "example.com".to_string(),
            user_id: None,
            realm_id: realm.clone(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 1_000_000,
        });

        assert!(matches!(
            store.redeem(&reg_key, &realm, CeremonyType::Authentication),
            Err(ChallengeRedemptionError::CeremonyMismatch)
        ));
        assert!(matches!(
            store.redeem(&auth_key, &realm, CeremonyType::Registration),
            Err(ChallengeRedemptionError::CeremonyMismatch)
        ));
        assert!(store
            .redeem(&reg_key, &realm, CeremonyType::Registration)
            .is_ok());
        assert!(store
            .redeem(&auth_key, &realm, CeremonyType::Authentication)
            .is_ok());
    }

    #[test]
    fn challenge_store_cleanup_expired() {
        let store = WebAuthnChallengeStore::new();
        let challenge = generate_challenge().expect("generate");
        let key = URL_SAFE_NO_PAD.encode(&challenge);
        let pending = PendingWebAuthnChallenge {
            challenge,
            rp_id: "example.com".to_string(),
            user_id: None,
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 1_000_000,
        };

        store.insert(pending);
        store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS + 1);
        assert!(matches!(
            store.redeem(&key, &test_realm(), CeremonyType::Authentication),
            Err(ChallengeRedemptionError::NotFound)
        ));
    }

    fn pending_at(created_at: i64) -> PendingWebAuthnChallenge {
        PendingWebAuthnChallenge {
            challenge: generate_challenge().expect("generate"),
            rp_id: "example.com".to_string(),
            user_id: None,
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at,
        }
    }

    #[test]
    fn a_sweep_examines_only_the_expired_challenges() {
        let store = WebAuthnChallengeStore::new();
        let expired = store.insert(pending_at(1_000_000));
        let live: Vec<String> = (0..1_000)
            .map(|_| store.insert(pending_at(2_000_000)))
            .collect();

        store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS);

        let examined = store.examined.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            examined <= 2,
            "the sweep examined {examined} of 1,001 challenges; one had expired"
        );
        assert!(matches!(
            store.redeem(&expired, &test_realm(), CeremonyType::Authentication),
            Err(ChallengeRedemptionError::NotFound)
        ));
        for key in &live {
            store
                .redeem(key, &test_realm(), CeremonyType::Authentication)
                .expect("a live challenge stays");
        }
    }

    #[test]
    fn a_sweep_keeps_a_newer_challenge_under_an_expired_key() {
        let store = WebAuthnChallengeStore::new();
        let old = pending_at(1_000_000);
        let newer = PendingWebAuthnChallenge {
            created_at: 2_000_000,
            ..old.clone()
        };
        let key = store.insert(old);
        store.insert(newer);

        store.cleanup_expired(1_000_000 + CHALLENGE_EXPIRY_MICROS);

        let kept = store
            .redeem(&key, &test_realm(), CeremonyType::Authentication)
            .expect("the newer challenge stays");
        assert_eq!(kept.created_at, 2_000_000);
    }

    #[test]
    fn test_helper_produces_valid_cose_key() {
        let helper = WebAuthnTestHelper::new("example.com");
        let cose = helper.cose_public_key();
        let (alg, raw) = extract_public_key_bytes(&cose).expect("parse COSE");
        assert_eq!(alg, COSE_ALG_ES256);
        assert_eq!(raw.len(), 65);
        assert_eq!(raw[0], 0x04);
    }

    #[test]
    fn parse_authenticator_data_too_short() {
        let result = parse_authenticator_data(&[0u8; 10]);
        assert!(result.is_err());
    }

    #[test]
    fn parse_client_data_json_valid() {
        let json = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": "dGVzdA",
            "origin": "https://example.com",
        }))
        .expect("json");
        let cd = parse_client_data_json(&json).expect("parse");
        assert_eq!(cd.r#type, "webauthn.create");
        assert_eq!(cd.challenge, "dGVzdA");
        assert_eq!(cd.origin, "https://example.com");
    }

    #[test]
    fn parse_client_data_json_invalid() {
        let result = parse_client_data_json(b"not json");
        assert!(result.is_err());
    }

    #[test]
    fn registration_ceremony_none_attestation() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_registration_response(&challenge, origin);

        let (info, stored) = complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration should succeed");

        assert_eq!(info.credential_id(), helper.credential_id);
        assert_eq!(info.algorithm(), COSE_ALG_ES256);
        assert_eq!(stored.sign_count, 0);
        assert_eq!(stored.rp_id, "example.com");
    }

    #[test]
    fn registration_ceremony_packed_self_attestation() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_packed_registration_response(&challenge, origin);

        let (info, stored) = complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("packed self-attestation registration should succeed");

        assert_eq!(info.credential_id(), helper.credential_id);
        assert_eq!(info.algorithm(), COSE_ALG_ES256);
        assert_eq!(stored.algorithm, COSE_ALG_ES256);
    }

    #[test]
    fn client_challenge_match_is_accepted() {
        let challenge = generate_challenge().expect("generate");
        let encoded = URL_SAFE_NO_PAD.encode(&challenge);
        assert!(client_challenge_matches(&encoded, &challenge));
    }

    #[test]
    fn client_challenge_same_length_mismatch_is_rejected() {
        let challenge = generate_challenge().expect("generate");
        let mut other = challenge.clone();
        other[CHALLENGE_SIZE - 1] ^= 0x01;
        let encoded = URL_SAFE_NO_PAD.encode(&other);
        assert_eq!(encoded.len(), URL_SAFE_NO_PAD.encode(&challenge).len());
        assert!(!client_challenge_matches(&encoded, &challenge));
    }

    #[test]
    fn client_challenge_different_length_is_rejected() {
        let challenge = generate_challenge().expect("generate");
        let encoded = URL_SAFE_NO_PAD.encode(&challenge);
        assert!(!client_challenge_matches(
            &encoded[..encoded.len() - 1],
            &challenge
        ));
        assert!(!client_challenge_matches(
            &format!("{encoded}A"),
            &challenge
        ));
        assert!(!client_challenge_matches("", &challenge));
    }

    #[test]
    fn registration_rejects_a_mismatched_challenge_of_any_length() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let mut same_len = challenge.clone();
        same_len[0] ^= 0x80;
        let shorter = challenge[..CHALLENGE_SIZE - 1].to_vec();
        for wrong in [same_len, shorter] {
            let (cdj, att) = helper.build_registration_response(&wrong, origin);
            let err = complete_registration(
                &pending,
                &cdj,
                &att,
                origin,
                1_000_000,
                None,
                &ClientExtensionResults::default(),
            )
            .expect_err("a mismatched challenge must be refused");
            assert!(
                matches!(
                    &err,
                    IdentityError::WebAuthnRegistrationFailed { reason }
                        if reason == "challenge mismatch"
                ),
                "unexpected error: {err:?}"
            );
        }
    }

    #[test]
    fn authentication_rejects_a_mismatched_challenge_of_any_length() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();
        let reg_challenge = generate_challenge().expect("generate");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let auth_challenge = generate_challenge().expect("generate");
        let auth_pending = PendingWebAuthnChallenge {
            challenge: auth_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let mut same_len = auth_challenge.clone();
        same_len[CHALLENGE_SIZE - 1] ^= 0x01;
        let shorter = auth_challenge[..CHALLENGE_SIZE - 1].to_vec();
        for wrong in [same_len, shorter] {
            let (cdj, auth_data, sig, _handle) =
                helper.build_authentication_response(&wrong, origin, 1, None);
            let err = complete_authentication(
                &auth_pending,
                &stored,
                &cdj,
                &auth_data,
                &sig,
                None,
                origin,
            )
            .expect_err("a mismatched challenge must be refused");
            assert!(
                matches!(
                    &err,
                    IdentityError::InvalidAssertion { reason } if reason == "challenge mismatch"
                ),
                "unexpected error: {err:?}"
            );
        }
    }

    #[test]
    fn authentication_ceremony_roundtrip() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let auth_challenge = generate_challenge().expect("generate");
        let auth_pending = PendingWebAuthnChallenge {
            challenge: auth_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let (cdj, auth_data, sig, _handle) =
            helper.build_authentication_response(&auth_challenge, origin, 1, None);

        let result =
            complete_authentication(&auth_pending, &stored, &cdj, &auth_data, &sig, None, origin)
                .expect("authentication should succeed");

        assert_eq!(result.user_id(), &user_id);
        assert_eq!(result.sign_count(), 1);
        assert_eq!(result.credential_id(), helper.credential_id);
    }

    #[test]
    fn authentication_counter_updates() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (cdj, att) = helper.build_registration_response(&challenge, origin);
        let (_info, mut stored) = complete_registration(
            &reg_pending,
            &cdj,
            &att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("reg");

        let c1 = generate_challenge().expect("gen");
        let p1 = PendingWebAuthnChallenge {
            challenge: c1.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };
        let (cdj1, ad1, sig1, _) = helper.build_authentication_response(&c1, origin, 1, None);
        let r1 = complete_authentication(&p1, &stored, &cdj1, &ad1, &sig1, None, origin)
            .expect("auth 1");
        assert_eq!(r1.sign_count(), 1);
        stored.sign_count = r1.sign_count();

        let c2 = generate_challenge().expect("gen");
        let p2 = PendingWebAuthnChallenge {
            challenge: c2.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 3_000_000,
        };
        let (cdj2, ad2, sig2, _) = helper.build_authentication_response(&c2, origin, 5, None);
        let r2 = complete_authentication(&p2, &stored, &cdj2, &ad2, &sig2, None, origin)
            .expect("auth 2");
        assert_eq!(r2.sign_count(), 5);
    }

    #[test]
    fn multi_credential_both_authenticate() {
        let helper1 = WebAuthnTestHelper::new("example.com");
        let helper2 = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let c1 = generate_challenge().expect("gen");
        let p1 = PendingWebAuthnChallenge {
            challenge: c1.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (cdj1, att1) = helper1.build_registration_response(&c1, origin);
        let (info1, stored1) = complete_registration(
            &p1,
            &cdj1,
            &att1,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("reg1");

        let c2 = generate_challenge().expect("gen");
        let p2 = PendingWebAuthnChallenge {
            challenge: c2.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (cdj2, att2) = helper2.build_registration_response(&c2, origin);
        let (info2, stored2) = complete_registration(
            &p2,
            &cdj2,
            &att2,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("reg2");

        assert_ne!(info1.credential_id(), info2.credential_id());

        {
            let challenge = generate_challenge().expect("gen");
            let pending = PendingWebAuthnChallenge {
                challenge: challenge.clone(),
                rp_id: "example.com".to_string(),
                user_id: Some(user_id.clone()),
                realm_id: test_realm(),
                ceremony_type: CeremonyType::Authentication,
                created_at: 2_000_000,
            };
            let (cdj, auth_data, sig, _) =
                helper1.build_authentication_response(&challenge, origin, 1, None);
            let result =
                complete_authentication(&pending, &stored1, &cdj, &auth_data, &sig, None, origin)
                    .expect("auth with credential 1");
            assert_eq!(result.credential_id(), helper1.credential_id);
        }

        {
            let challenge = generate_challenge().expect("gen");
            let pending = PendingWebAuthnChallenge {
                challenge: challenge.clone(),
                rp_id: "example.com".to_string(),
                user_id: Some(user_id.clone()),
                realm_id: test_realm(),
                ceremony_type: CeremonyType::Authentication,
                created_at: 2_000_000,
            };
            let (cdj, auth_data, sig, _) =
                helper2.build_authentication_response(&challenge, origin, 1, None);
            let result =
                complete_authentication(&pending, &stored2, &cdj, &auth_data, &sig, None, origin)
                    .expect("auth with credential 2");
            assert_eq!(result.credential_id(), helper2.credential_id);
        }
    }

    #[test]
    fn discoverable_credential_username_less_auth() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let auth_challenge = generate_challenge().expect("gen");
        let auth_pending = PendingWebAuthnChallenge {
            challenge: auth_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: None,
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let user_handle_str = user_id.as_uuid().to_string();
        let (cdj, ad, sig, handle) = helper.build_authentication_response(
            &auth_challenge,
            origin,
            1,
            Some(&user_handle_str),
        );

        let result = complete_authentication(
            &auth_pending,
            &stored,
            &cdj,
            &ad,
            &sig,
            handle.as_deref(),
            origin,
        )
        .expect("discoverable auth should succeed");

        assert_eq!(result.user_id(), &user_id);
        assert_eq!(result.sign_count(), 1);
    }

    #[test]
    fn discoverable_auth_without_user_handle_fails() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_c = generate_challenge().expect("gen");
        let reg_p = PendingWebAuthnChallenge {
            challenge: reg_c.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (cdj, att) = helper.build_registration_response(&reg_c, origin);
        let (_info, stored) = complete_registration(
            &reg_p,
            &cdj,
            &att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("reg");

        let auth_c = generate_challenge().expect("gen");
        let auth_p = PendingWebAuthnChallenge {
            challenge: auth_c.clone(),
            rp_id: "example.com".to_string(),
            user_id: None,
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };
        let (acdj, aad, asig, _) = helper.build_authentication_response(&auth_c, origin, 1, None);

        let result = complete_authentication(&auth_p, &stored, &acdj, &aad, &asig, None, origin);
        let err = result.expect_err("should fail without userHandle");
        assert!(err.to_string().contains("no user ID available"));
    }

    #[test]
    fn unsupported_attestation_format_rejected() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("gen");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let client_data_json =
            WebAuthnTestHelper::build_client_data_json("webauthn.create", &challenge, origin);
        let auth_data = helper.build_auth_data(0, true);

        let att_obj = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".to_string()),
                ciborium::Value::Text("tpm".to_string()),
            ),
            (
                ciborium::Value::Text("attStmt".to_string()),
                ciborium::Value::Map(vec![]),
            ),
            (
                ciborium::Value::Text("authData".to_string()),
                ciborium::Value::Bytes(auth_data),
            ),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode");

        let err = complete_registration(
            &pending,
            &client_data_json,
            &att_bytes,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect_err("tpm should be rejected");
        assert!(err.to_string().contains("unsupported attestation format"));
    }

    #[test]
    fn packed_attestation_with_x5c_rejected() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("gen");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let client_data_json =
            WebAuthnTestHelper::build_client_data_json("webauthn.create", &challenge, origin);
        let auth_data = helper.build_auth_data(0, true);

        let att_obj = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".to_string()),
                ciborium::Value::Text("packed".to_string()),
            ),
            (
                ciborium::Value::Text("attStmt".to_string()),
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("alg".to_string()),
                        ciborium::Value::Integer((-7).into()),
                    ),
                    (
                        ciborium::Value::Text("sig".to_string()),
                        ciborium::Value::Bytes(vec![0u8; 64]),
                    ),
                    (
                        ciborium::Value::Text("x5c".to_string()),
                        ciborium::Value::Array(vec![ciborium::Value::Bytes(vec![0u8; 32])]),
                    ),
                ]),
            ),
            (
                ciborium::Value::Text("authData".to_string()),
                ciborium::Value::Bytes(auth_data),
            ),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode");

        let err = complete_registration(
            &pending,
            &client_data_json,
            &att_bytes,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect_err("packed with x5c should be rejected");
        assert!(err
            .to_string()
            .contains("x5c certificate chain is not supported"));
    }

    #[test]
    fn sign_counter_replay_rejected() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, mut stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        {
            let challenge = generate_challenge().expect("gen");
            let pending = PendingWebAuthnChallenge {
                challenge: challenge.clone(),
                rp_id: "example.com".to_string(),
                user_id: Some(user_id.clone()),
                realm_id: test_realm(),
                ceremony_type: CeremonyType::Authentication,
                created_at: 2_000_000,
            };
            let (cdj, auth_data, sig, _) =
                helper.build_authentication_response(&challenge, origin, 1, None);
            let result =
                complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
                    .expect("first auth");
            assert_eq!(result.sign_count(), 1);
            stored.sign_count = result.sign_count();
        }

        {
            let challenge = generate_challenge().expect("gen");
            let pending = PendingWebAuthnChallenge {
                challenge: challenge.clone(),
                rp_id: "example.com".to_string(),
                user_id: Some(user_id.clone()),
                realm_id: test_realm(),
                ceremony_type: CeremonyType::Authentication,
                created_at: 3_000_000,
            };
            let (cdj, auth_data, sig, _) =
                helper.build_authentication_response(&challenge, origin, 1, None);
            let err =
                complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
                    .expect_err("replay should be rejected");
            assert!(err.to_string().contains("sign counter did not increment"));
        }
    }

    #[test]
    fn sign_counter_zero_to_zero_accepted() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");
        assert_eq!(stored.sign_count, 0);

        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };
        let (cdj, auth_data, sig, _) =
            helper.build_authentication_response(&challenge, origin, 0, None);
        complete_authentication(&pending, &stored, &cdj, &auth_data, &sig, None, origin)
            .expect("zero-to-zero should be accepted");
    }

    #[test]
    fn rp_id_mismatch_rejected_on_authentication() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let challenge = generate_challenge().expect("gen");
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let evil_auth_data = WebAuthnTestHelper::build_auth_data_custom_rp("evil.com", 1);
        let client_data_json =
            WebAuthnTestHelper::build_client_data_json("webauthn.get", &challenge, origin);

        let client_data_hash = ring::digest::digest(&ring::digest::SHA256, &client_data_json);
        let mut signed_data = evil_auth_data.clone();
        signed_data.extend_from_slice(client_data_hash.as_ref());
        let sig = helper.sign(&signed_data);

        let err = complete_authentication(
            &pending,
            &stored,
            &client_data_json,
            &evil_auth_data,
            &sig,
            None,
            origin,
        )
        .expect_err("RP ID mismatch should be rejected");
        assert!(err.to_string().contains("RP ID hash mismatch"));
    }

    #[test]
    fn tampered_challenge_in_client_data_rejected() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let real_challenge = generate_challenge().expect("gen");
        let (legit_cdj, auth_data, sig, _) =
            helper.build_authentication_response(&real_challenge, origin, 1, None);

        let fake_challenge = generate_challenge().expect("gen");
        let tampered_cdj =
            WebAuthnTestHelper::build_client_data_json("webauthn.get", &fake_challenge, origin);

        let pending = PendingWebAuthnChallenge {
            challenge: fake_challenge,
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let _ = legit_cdj;
        let err = complete_authentication(
            &pending,
            &stored,
            &tampered_cdj,
            &auth_data,
            &sig,
            None,
            origin,
        )
        .expect_err("tampered clientDataJSON should fail signature verification");
        assert!(err.to_string().contains("signature verification failed"));
    }

    #[test]
    fn tampered_origin_in_client_data_rejected() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_challenge = generate_challenge().expect("gen");
        let reg_pending = PendingWebAuthnChallenge {
            challenge: reg_challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_challenge, origin);
        let (_info, stored) = complete_registration(
            &reg_pending,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration");

        let challenge = generate_challenge().expect("gen");
        let evil_cdj = WebAuthnTestHelper::build_client_data_json(
            "webauthn.get",
            &challenge,
            "https://evil.com",
        );

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let auth_data = WebAuthnTestHelper::build_auth_data_custom_rp("example.com", 1);
        let client_data_hash = ring::digest::digest(&ring::digest::SHA256, &evil_cdj);
        let mut signed_data = auth_data.clone();
        signed_data.extend_from_slice(client_data_hash.as_ref());
        let sig = helper.sign(&signed_data);

        let err =
            complete_authentication(&pending, &stored, &evil_cdj, &auth_data, &sig, None, origin)
                .expect_err("wrong origin should be rejected");
        assert!(err.to_string().contains("origin mismatch"));
    }

    #[test]
    fn conformance_registration_enforces_all_fields() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("gen");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        assert!(challenge.len() >= 16, "challenge must be at least 16 bytes");

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (cdj, att) = helper.build_registration_response(&challenge, origin);

        let client_data: serde_json::Value = serde_json::from_slice(&cdj).expect("parse cdj");
        assert_eq!(client_data["type"], "webauthn.create");
        assert_eq!(client_data["challenge"], URL_SAFE_NO_PAD.encode(&challenge));
        assert_eq!(client_data["origin"], origin);

        let (info, stored) = complete_registration(
            &pending,
            &cdj,
            &att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("conformant registration");

        assert_ne!(info.credential_id(), [] as [u8; 0]);
        assert_eq!(info.algorithm(), COSE_ALG_ES256);
        assert_eq!(stored.rp_id, "example.com");

        let wrong_type_cdj = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": origin,
        }))
        .expect("json");
        let err = complete_registration(
            &pending,
            &wrong_type_cdj,
            &att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        );
        assert!(err.is_err());
    }

    #[test]
    fn conformance_authentication_enforces_all_fields() {
        let helper = WebAuthnTestHelper::new("example.com");
        let origin = "https://example.com";
        let user_id = UserId::generate();

        let reg_c = generate_challenge().expect("gen");
        let reg_p = PendingWebAuthnChallenge {
            challenge: reg_c.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (reg_cdj, reg_att) = helper.build_registration_response(&reg_c, origin);
        let (_info, stored) = complete_registration(
            &reg_p,
            &reg_cdj,
            &reg_att,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("reg");

        let auth_c = generate_challenge().expect("gen");
        assert!(auth_c.len() >= 16);

        let auth_p = PendingWebAuthnChallenge {
            challenge: auth_c.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(user_id.clone()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Authentication,
            created_at: 2_000_000,
        };

        let (cdj, ad, sig, _) = helper.build_authentication_response(&auth_c, origin, 1, None);

        let client_data: serde_json::Value = serde_json::from_slice(&cdj).expect("parse cdj");
        assert_eq!(client_data["type"], "webauthn.get");
        assert_eq!(client_data["challenge"], URL_SAFE_NO_PAD.encode(&auth_c));

        let result = complete_authentication(&auth_p, &stored, &cdj, &ad, &sig, None, origin)
            .expect("conformant authentication");
        assert_eq!(result.user_id(), &user_id);
        assert_eq!(result.sign_count(), 1);

        let wrong_type_cdj = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": URL_SAFE_NO_PAD.encode(&auth_c),
            "origin": origin,
        }))
        .expect("json");
        let err =
            complete_authentication(&auth_p, &stored, &wrong_type_cdj, &ad, &sig, None, origin);
        assert!(err.is_err());
    }

    #[allow(clippy::cast_possible_truncation)]
    fn build_auth_data_with_extensions(extensions: &[(&str, bool)]) -> Vec<u8> {
        let mut data = vec![0u8; 37];
        data[32] = 0x01 | 0x80;

        let entries: Vec<(ciborium::Value, ciborium::Value)> = extensions
            .iter()
            .map(|(k, v)| {
                (
                    ciborium::Value::Text((*k).to_string()),
                    ciborium::Value::Bool(*v),
                )
            })
            .collect();
        let ext_map = ciborium::Value::Map(entries);
        ciborium::into_writer(&ext_map, &mut data).expect("encode extensions");
        data
    }

    #[test]
    fn extension_key_present_no_ed_flag() {
        let mut data = vec![0u8; 37];
        data[32] = 0x01;
        assert!(!parse_extension_key_present(&data, "prf"));
        assert!(!parse_extension_key_present(&data, "largeBlob"));
    }

    #[test]
    fn extension_key_present_prf_in_map() {
        let data = build_auth_data_with_extensions(&[("prf", true)]);
        assert!(parse_extension_key_present(&data, "prf"));
        assert!(!parse_extension_key_present(&data, "largeBlob"));
    }

    #[test]
    fn extension_key_present_large_blob_in_map() {
        let data = build_auth_data_with_extensions(&[("largeBlob", true)]);
        assert!(!parse_extension_key_present(&data, "prf"));
        assert!(parse_extension_key_present(&data, "largeBlob"));
    }

    #[test]
    fn extension_key_present_both_in_map() {
        let data = build_auth_data_with_extensions(&[("prf", true), ("largeBlob", true)]);
        assert!(parse_extension_key_present(&data, "prf"));
        assert!(parse_extension_key_present(&data, "largeBlob"));
    }

    #[test]
    fn extension_key_present_too_short() {
        assert!(!parse_extension_key_present(&[0u8; 10], "prf"));
    }

    #[test]
    fn registration_rejects_none_attestation_when_policy_forbids_it() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_registration_response(&challenge, origin);

        let policy = crate::identity::WebAuthnAttestationPolicy {
            allow_none: false,
            aaguid_allowlist: vec![],
            require_prf: false,
            require_large_blob: false,
        };

        let err = complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            Some(&policy),
            &ClientExtensionResults::default(),
        )
        .expect_err("should reject none attestation");

        assert!(
            matches!(err, IdentityError::AttestationPolicyViolation { .. }),
            "expected AttestationPolicyViolation, got: {err:?}"
        );
    }

    #[test]
    fn registration_rejects_aaguid_not_in_allowlist() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_registration_response(&challenge, origin);

        let policy = crate::identity::WebAuthnAttestationPolicy {
            allow_none: true,
            aaguid_allowlist: vec!["d8522d9f-575b-4866-88a9-ba99fa02f35b".to_string()],
            require_prf: false,
            require_large_blob: false,
        };

        let err = complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            Some(&policy),
            &ClientExtensionResults::default(),
        )
        .expect_err("should reject AAGUID not in allowlist");

        assert!(
            matches!(err, IdentityError::AttestationPolicyViolation { .. }),
            "expected AttestationPolicyViolation, got: {err:?}"
        );
    }

    #[test]
    fn registration_passes_aaguid_in_allowlist() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_registration_response(&challenge, origin);

        let policy = crate::identity::WebAuthnAttestationPolicy {
            allow_none: true,
            aaguid_allowlist: vec!["00000000-0000-0000-0000-000000000000".to_string()],
            require_prf: false,
            require_large_blob: false,
        };

        complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            Some(&policy),
            &ClientExtensionResults::default(),
        )
        .expect("registration should pass for AAGUID in allowlist");
    }

    #[test]
    fn registration_passes_with_no_policy() {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";

        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };

        let (client_data_json, attestation_object) =
            helper.build_registration_response(&challenge, origin);

        complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            None,
            &ClientExtensionResults::default(),
        )
        .expect("registration should succeed with no policy");
    }

    fn register_under_extension_policy(
        require_prf: bool,
        require_large_blob: bool,
        authenticator_extensions: &[(&str, bool)],
        client_extensions: &ClientExtensionResults,
    ) -> Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError> {
        let helper = WebAuthnTestHelper::new("example.com");
        let challenge = generate_challenge().expect("generate");
        let origin = "https://example.com";
        let pending = PendingWebAuthnChallenge {
            challenge: challenge.clone(),
            rp_id: "example.com".to_string(),
            user_id: Some(UserId::generate()),
            realm_id: test_realm(),
            ceremony_type: CeremonyType::Registration,
            created_at: 1_000_000,
        };
        let (client_data_json, attestation_object) = helper
            .build_registration_response_with_extensions(
                &challenge,
                origin,
                authenticator_extensions,
            );
        let policy = crate::identity::WebAuthnAttestationPolicy {
            allow_none: true,
            aaguid_allowlist: vec![],
            require_prf,
            require_large_blob,
        };
        complete_registration(
            &pending,
            &client_data_json,
            &attestation_object,
            origin,
            1_000_000,
            Some(&policy),
            client_extensions,
        )
    }

    fn large_blob(supported: bool) -> ClientExtensionResults {
        ClientExtensionResults {
            large_blob: Some(LargeBlobOutputs {
                supported: Some(supported),
            }),
        }
    }

    fn assert_policy_violation(
        res: Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError>,
        case: &str,
    ) {
        assert!(
            matches!(res, Err(IdentityError::AttestationPolicyViolation { .. })),
            "{case}: expected AttestationPolicyViolation, got {res:?}"
        );
    }

    #[test]
    fn require_prf_is_not_satisfied_by_large_blob() {
        assert_policy_violation(
            register_under_extension_policy(true, false, &[("largeBlob", true)], &large_blob(true)),
            "largeBlob in authData and client results",
        );
        assert_policy_violation(
            register_under_extension_policy(true, false, &[], &ClientExtensionResults::default()),
            "no extension",
        );
        assert_policy_violation(
            register_under_extension_policy(
                true,
                false,
                &[("hmac-secret", false)],
                &ClientExtensionResults::default(),
            ),
            "hmac-secret: false",
        );
    }

    #[test]
    fn require_prf_accepts_prf_or_hmac_secret() {
        for ext in ["prf", "hmac-secret"] {
            register_under_extension_policy(
                true,
                false,
                &[(ext, true)],
                &ClientExtensionResults::default(),
            )
            .unwrap_or_else(|e| panic!("{ext}: PRF evidence must satisfy require_prf: {e:?}"));
        }
    }

    #[test]
    fn require_large_blob_reads_client_extension_results() {
        assert_policy_violation(
            register_under_extension_policy(
                false,
                true,
                &[("hmac-secret", true)],
                &ClientExtensionResults::default(),
            ),
            "PRF only",
        );
        assert_policy_violation(
            register_under_extension_policy(false, true, &[], &large_blob(false)),
            "largeBlob.supported = false",
        );
        register_under_extension_policy(false, true, &[], &large_blob(true))
            .expect("largeBlob.supported = true satisfies require_large_blob");
    }

    #[test]
    fn require_prf_and_large_blob_each_checked() {
        assert_policy_violation(
            register_under_extension_policy(
                true,
                true,
                &[("hmac-secret", true)],
                &ClientExtensionResults::default(),
            ),
            "PRF without largeBlob",
        );
        assert_policy_violation(
            register_under_extension_policy(true, true, &[], &large_blob(true)),
            "largeBlob without PRF",
        );
        register_under_extension_policy(true, true, &[("hmac-secret", true)], &large_blob(true))
            .expect("both satisfied");
    }

    #[test]
    fn registration_extension_inputs_follow_the_policy() {
        let policy = |require_prf, require_large_blob| crate::identity::WebAuthnAttestationPolicy {
            allow_none: true,
            aaguid_allowlist: vec![],
            require_prf,
            require_large_blob,
        };
        assert!(RegistrationExtensionInputs::for_policy(None).is_empty());
        assert!(RegistrationExtensionInputs::for_policy(Some(&policy(false, false))).is_empty());
        let json = |p| {
            serde_json::to_value(RegistrationExtensionInputs::for_policy(Some(&p)))
                .expect("serialize")
        };
        assert_eq!(json(policy(true, false)), serde_json::json!({ "prf": {} }));
        assert_eq!(
            json(policy(false, true)),
            serde_json::json!({ "largeBlob": { "support": "required" } })
        );
        assert_eq!(
            json(policy(true, true)),
            serde_json::json!({ "prf": {}, "largeBlob": { "support": "required" } })
        );
    }

    #[test]
    fn client_extension_results_parse_large_blob_and_ignore_other_outputs() {
        let parsed: ClientExtensionResults = serde_json::from_value(serde_json::json!({
            "largeBlob": { "supported": true },
            "credProps": { "rk": true },
            "prf": { "enabled": true }
        }))
        .expect("parse client extension results");
        assert!(parsed.large_blob_supported());
        assert!(!ClientExtensionResults::default().large_blob_supported());
    }
}
