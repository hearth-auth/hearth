use super::attestation_certificate::{check_fido_u2f, check_packed};
use super::{
    client_challenge_matches, parse_client_data_json, parse_extensions_has_prf, verify_signature,
    AttestationObject, AttestationStatement, AttestedCredentialData, ClientExtensionResults,
    PendingWebAuthnChallenge,
};
use crate::identity::error::IdentityError;

pub(super) fn check_registration_client_data(
    pending: &PendingWebAuthnChallenge,
    client_data_json: &[u8],
    origin: &str,
) -> Result<(), IdentityError> {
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
    Ok(())
}

pub(super) fn check_attestation_statement(
    att_obj: &AttestationObject,
    cred_data: &AttestedCredentialData,
    (alg, raw_key): (i64, &[u8]),
    client_data_json: &[u8],
    policy: Option<&crate::identity::WebAuthnAttestationPolicy>,
) -> Result<(), IdentityError> {
    let client_data_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, client_data_json);
    let client_data_hash = client_data_hash.as_ref();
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
            let signed_data = [&att_obj.auth_data, client_data_hash].concat();
            verify_signature(&cred_data.cose_public_key, &signed_data, sig)?;
        }
        AttestationStatement::PackedFull { alg, sig, chain } => {
            let signed_data = [&att_obj.auth_data, client_data_hash].concat();
            check_packed(chain, *alg, cred_data.aaguid, &signed_data, sig)?;
        }
        AttestationStatement::FidoU2f { sig, chain } => {
            let signed_data = [
                &[0],
                &att_obj.auth_data[..32],
                client_data_hash,
                &cred_data.credential_id,
                raw_key,
            ]
            .concat();
            check_fido_u2f(chain, cred_data.aaguid, &signed_data, sig)?;
        }
        AttestationStatement::Unsupported(fmt) => {
            return Err(IdentityError::InvalidAttestation {
                reason: format!("unsupported attestation format: {fmt}"),
            });
        }
    }
    Ok(())
}

pub(super) fn check_registration_policy(
    policy: Option<&crate::identity::WebAuthnAttestationPolicy>,
    cred_data: &AttestedCredentialData,
    auth_data: &[u8],
    client_extensions: &ClientExtensionResults,
) -> Result<(), IdentityError> {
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

        if p.require_prf && !parse_extensions_has_prf(auth_data) {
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
    Ok(())
}
