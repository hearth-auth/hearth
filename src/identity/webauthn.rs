use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;
use ring::signature;
use serde::{Deserialize, Serialize};

use crate::core::{LockUnpoisoned, RealmId, UserId};
use crate::identity::error::IdentityError;

mod registration_checks;

const CHALLENGE_SIZE: usize = 32;

const CHALLENGE_EXPIRY_MICROS: i64 = 5 * 60 * 1_000_000;

const MAX_PENDING_CHALLENGES: usize = 100_000;

const COSE_ALG_ES256: i64 = -7;

const COSE_ALG_EDDSA: i64 = -8;

pub const PASSKEY_ALGORITHMS: [i64; 2] = [COSE_ALG_ES256, COSE_ALG_EDDSA];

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
pub struct StoredWebAuthnCredential {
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

#[must_use]
pub fn user_of_handle(handle: &[u8]) -> Option<UserId> {
    std::str::from_utf8(handle)
        .ok()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .or_else(|| uuid::Uuid::from_slice(handle).ok())
        .map(UserId::new)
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
    access_generation: uuid::Uuid,
}

impl WebAuthnAuthResult {
    pub fn access_generation(&self) -> uuid::Uuid {
        self.access_generation
    }

    pub(crate) fn with_access_generation(mut self, access_generation: uuid::Uuid) -> Self {
        self.access_generation = access_generation;
        self
    }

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
    by_age: HashMap<RealmId, VecDeque<(i64, String)>>,
    waiting: usize,
}

impl PendingChallenges {
    fn pop_oldest(&mut self, realm: &RealmId) -> Option<(i64, String)> {
        let queue = self.by_age.get_mut(realm)?;
        let oldest = queue.pop_front()?;
        if queue.is_empty() {
            self.by_age.remove(realm);
        }
        self.waiting -= 1;
        Some(oldest)
    }

    fn drop_oldest_of_the_busiest_realm(&mut self) {
        let busiest = self.by_age.iter().max_by_key(|(_, queue)| queue.len());
        let Some(realm) = busiest.map(|(realm, _)| realm.clone()) else {
            return;
        };
        if let Some((_, oldest)) = self.pop_oldest(&realm) {
            self.by_key.remove(&oldest);
        }
    }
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
        let mut guard = self.challenges.lock_unpoisoned();
        let pending = &mut *guard;
        if pending.waiting >= MAX_PENDING_CHALLENGES {
            pending.drop_oldest_of_the_busiest_realm();
        }
        pending
            .by_age
            .entry(challenge.realm_id.clone())
            .or_default()
            .push_back((challenge.created_at, key.clone()));
        pending.waiting += 1;
        pending.by_key.insert(key.clone(), challenge);
        key
    }

    pub(crate) fn redeem(
        &self,
        key: &str,
        realm_id: &RealmId,
        ceremony_type: CeremonyType,
    ) -> Result<PendingWebAuthnChallenge, ChallengeRedemptionError> {
        let mut challenges = self.challenges.lock_unpoisoned();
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
        let mut guard = self.challenges.lock_unpoisoned();
        let pending = &mut *guard;
        let realms: Vec<RealmId> = pending.by_age.keys().cloned().collect();
        for realm in realms {
            while let Some(&(created_at, _)) = pending.by_age.get(&realm).and_then(VecDeque::front)
            {
                #[cfg(test)]
                self.examined
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if now_micros - created_at < CHALLENGE_EXPIRY_MICROS {
                    break;
                }
                if let Some((_, key)) = pending.pop_oldest(&realm) {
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
            Ok(_) => cose_key_start + usize::try_from(cursor.position()).ok()?,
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

pub(crate) fn complete_registration(
    pending: &PendingWebAuthnChallenge,
    client_data_json: &[u8],
    attestation_object_bytes: &[u8],
    origin: &str,
    now_micros: i64,
    policy: Option<&crate::identity::WebAuthnAttestationPolicy>,
    client_extensions: &ClientExtensionResults,
) -> Result<(WebAuthnCredentialInfo, StoredWebAuthnCredential), IdentityError> {
    registration_checks::check_registration_client_data(pending, client_data_json, origin)?;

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

    registration_checks::check_attestation_statement(
        &att_obj,
        &cred_data,
        alg,
        client_data_json,
        policy,
    )?;

    registration_checks::check_registration_policy(
        policy,
        &cred_data,
        &att_obj.auth_data,
        client_extensions,
    )?;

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
        access_generation: uuid::Uuid::nil(),
    })
}

#[cfg(test)]
pub(crate) mod test_helper;

#[cfg(test)]
mod tests;
