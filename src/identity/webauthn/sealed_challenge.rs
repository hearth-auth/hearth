use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use super::{CeremonyType, ChallengeRedemptionError, PendingWebAuthnChallenge};
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::storage::kek::{unwrap_key_strict, wrap_key};

const KEY_LABEL: &[u8] = b"hearth-webauthn-challenge-v1";

fn sealing_key(server_secret: &[u8; 32]) -> [u8; 32] {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, server_secret);
    let mut derived = [0u8; 32];
    derived.copy_from_slice(aws_lc_rs::hmac::sign(&key, KEY_LABEL).as_ref());
    derived
}

pub(crate) fn seal_challenge(
    server_secret: &[u8; 32],
    pending: &PendingWebAuthnChallenge,
) -> Result<Vec<u8>, IdentityError> {
    let plaintext = serde_json::to_vec(pending).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })?;
    Ok(wrap_key(&plaintext, Some(&sealing_key(server_secret)))?)
}

pub(crate) fn open_challenge(
    server_secret: &[u8; 32],
    encoded: &str,
    realm_id: &RealmId,
    ceremony_type: CeremonyType,
) -> Result<PendingWebAuthnChallenge, ChallengeRedemptionError> {
    let challenge = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ChallengeRedemptionError::NotFound)?;
    let plaintext = unwrap_key_strict(&challenge, Some(&sealing_key(server_secret)))
        .map_err(|_| ChallengeRedemptionError::NotFound)?;
    let mut pending: PendingWebAuthnChallenge =
        serde_json::from_slice(&plaintext).map_err(|_| ChallengeRedemptionError::NotFound)?;
    if &pending.realm_id != realm_id {
        return Err(ChallengeRedemptionError::RealmMismatch);
    }
    if pending.ceremony_type != ceremony_type {
        return Err(ChallengeRedemptionError::CeremonyMismatch);
    }
    pending.challenge = challenge;
    Ok(pending)
}
