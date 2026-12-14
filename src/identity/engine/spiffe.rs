use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::parse_x509_certificate;

use crate::audit::AuditAction;
use crate::core::{AgentId, RealmId};
use crate::identity::prelude::*;
use crate::identity::types::{RegisterSpiffeIdRequest, SpiffeIdentityMapping};
use crate::identity::{keys, IdentityError};

use super::EmbeddedIdentityEngine;

const SPIFFE_SCHEME: &str = "spiffe://";
const SPIFFE_AGENT_PATH_SEGMENT: &str = "/agent/";

impl EmbeddedIdentityEngine {
    pub(super) fn register_spiffe_mapping_inner(
        &self,
        realm_id: &RealmId,
        request: &RegisterSpiffeIdRequest,
    ) -> Result<SpiffeIdentityMapping, IdentityError> {
        let (trust_domain, _agent_uuid) = parse_spiffe_id(&request.spiffe_id)?;

        let agent = self
            .get_agent(realm_id, &request.agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() != crate::identity::AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }

        let primary_key = keys::encode_spiffe_mapping(&request.spiffe_id);
        if let Ok(Some(_)) = self.storage.get(realm_id, &primary_key) {
            return Err(IdentityError::SpiffeMappingConflict);
        }

        let agent_index_key = keys::encode_spiffe_agent_index(&request.agent_id);
        if let Ok(Some(_)) = self.storage.get(realm_id, &agent_index_key) {
            return Err(IdentityError::SpiffeMappingConflict);
        }

        let now = self.clock.now();
        let mapping = SpiffeIdentityMapping {
            spiffe_id: request.spiffe_id.clone(),
            agent_id: request.agent_id.clone(),
            trust_domain: trust_domain.to_string(),
            created_at: now,
        };
        let mapping_bytes =
            serde_json::to_vec(&mapping).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        self.storage
            .put_batch(
                realm_id,
                &[
                    (primary_key, mapping_bytes),
                    (agent_index_key, request.spiffe_id.as_bytes().to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::SpiffeIdMapped,
            "spiffe_mapping",
            &request.spiffe_id,
        )?;

        Ok(mapping)
    }

    pub(super) fn lookup_agent_by_spiffe_id_inner(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> Result<Option<AgentId>, IdentityError> {
        let key = keys::encode_spiffe_mapping(spiffe_id);
        match self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        {
            None => Ok(None),
            Some(bytes) => {
                let mapping: SpiffeIdentityMapping =
                    serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?;
                Ok(Some(mapping.agent_id))
            }
        }
    }

    pub(super) fn delete_spiffe_mapping_inner(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        let agent_index_key = keys::encode_spiffe_agent_index(agent_id);
        let spiffe_id_bytes = self
            .storage
            .get(realm_id, &agent_index_key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::SpiffeMappingNotFound)?;

        let spiffe_id =
            String::from_utf8(spiffe_id_bytes).map_err(|_| IdentityError::Serialization {
                reason: "invalid UTF-8 in stored SPIFFE ID".to_string(),
            })?;

        let primary_key = keys::encode_spiffe_mapping(&spiffe_id);

        self.storage
            .delete(realm_id, &primary_key)
            .map_err(Self::storage_err)?;
        let _ = self.storage.delete(realm_id, &agent_index_key);

        Ok(())
    }

    pub(super) fn validate_spiffe_svid_inner(
        &self,
        realm_id: &RealmId,
        der_cert: &[u8],
    ) -> Result<AgentId, IdentityError> {
        let spiffe_id = extract_spiffe_id_from_der(der_cert)?;

        parse_spiffe_id(&spiffe_id)?;

        check_cert_not_expired(der_cert, self.clock.now())?;

        let agent_id = self
            .lookup_agent_by_spiffe_id_inner(realm_id, &spiffe_id)?
            .ok_or(IdentityError::SpiffeMappingNotFound)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::SpiffeAuthSuccess,
            "spiffe_auth",
            &spiffe_id,
        )?;

        Ok(agent_id)
    }
}

pub(super) fn parse_spiffe_id(spiffe_id: &str) -> Result<(&str, &str), IdentityError> {
    let rest =
        spiffe_id
            .strip_prefix(SPIFFE_SCHEME)
            .ok_or_else(|| IdentityError::SpiffeIdInvalid {
                reason: format!("must start with '{SPIFFE_SCHEME}'"),
            })?;

    let agent_path_pos =
        rest.find(SPIFFE_AGENT_PATH_SEGMENT)
            .ok_or_else(|| IdentityError::SpiffeIdInvalid {
                reason: format!("must contain '{SPIFFE_AGENT_PATH_SEGMENT}'"),
            })?;

    let trust_domain = &rest[..agent_path_pos];
    if trust_domain.is_empty() {
        return Err(IdentityError::SpiffeIdInvalid {
            reason: "trust domain must not be empty".to_string(),
        });
    }

    let agent_uuid = &rest[agent_path_pos + SPIFFE_AGENT_PATH_SEGMENT.len()..];
    if agent_uuid.is_empty() {
        return Err(IdentityError::SpiffeIdInvalid {
            reason: "agent UUID segment must not be empty".to_string(),
        });
    }

    Ok((trust_domain, agent_uuid))
}

fn extract_spiffe_id_from_der(der: &[u8]) -> Result<String, IdentityError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| IdentityError::SpiffeCertInvalid {
        reason: "failed to parse DER certificate".to_string(),
    })?;

    let mut spiffe_uris: Vec<String> = Vec::new();

    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    if uri.starts_with(SPIFFE_SCHEME) {
                        spiffe_uris.push((*uri).to_string());
                    }
                }
            }
        }
    }

    match spiffe_uris.len() {
        0 => Err(IdentityError::SpiffeCertInvalid {
            reason: "no SPIFFE URI SAN found in certificate".to_string(),
        }),
        n if n > 1 => Err(IdentityError::SpiffeCertInvalid {
            reason: format!("certificate contains {n} SPIFFE URI SANs; exactly one is required"),
        }),
        _ => {
            #[allow(clippy::unwrap_used)]
            // INVARIANT: len == 1 checked in the arm above.
            Ok(spiffe_uris.into_iter().next().unwrap())
        }
    }
}

fn check_cert_not_expired(der: &[u8], now: crate::core::Timestamp) -> Result<(), IdentityError> {
    let (_, cert) = parse_x509_certificate(der).map_err(|_| IdentityError::SpiffeCertInvalid {
        reason: "failed to parse DER certificate for expiry check".to_string(),
    })?;

    let not_after_unix = cert.validity().not_after.timestamp();

    let now_unix = now.as_micros() / 1_000_000;

    if now_unix > not_after_unix {
        return Err(IdentityError::SpiffeCertExpired);
    }

    Ok(())
}
