use crate::audit::AuditAction;
use crate::core::{CustomClaims, RealmId};
use crate::identity::tokens::verify_jwt_typed;
use crate::identity::types::{
    AatClaims, AatConstraints, AatResponse, AatToolPermission, DeriveAatRequest, IssueAatRequest,
};

use crate::identity::prelude::*;
use crate::identity::{keys, IdentityError};

use super::EmbeddedIdentityEngine;

const MAX_AAT_TTL_SECS: i64 = 3_600;
const MAX_AAT_CHAIN_DEPTH: usize = 5;
const AAT_TYP: &str = "aat+jwt";

impl EmbeddedIdentityEngine {
    pub(super) fn mint_aat(
        &self,
        realm_id: &RealmId,
        request: &IssueAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        let agent = self
            .get_agent(realm_id, &request.agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() != crate::identity::AgentStatus::Active {
            return Err(IdentityError::AgentRevoked);
        }

        for tool_perm in &request.tools {
            validate_constraint_type(&tool_perm.constraints)?;
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        let ttl = request
            .expires_in_secs
            .unwrap_or(MAX_AAT_TTL_SECS)
            .clamp(1, MAX_AAT_TTL_SECS);
        let exp = now_secs + ttl;

        let jti = uuid::Uuid::new_v4().to_string();
        let issuer = self
            .realm_oidc_discovery(realm_id)
            .map_or_else(|_| format!("hearth:{}", realm_id.as_uuid()), |d| d.issuer);

        let sub = crate::core::TokenSubject::Agent(request.agent_id.clone()).to_string();

        let claims = AatClaims {
            jti: jti.clone(),
            iss: issuer,
            sub,
            aud: request.aud.clone(),
            exp,
            iat: now_secs,
            tools: request.tools.clone(),
            scope: request.scope.clone(),
            aat_parent: None,
            aat_chain: vec![jti.clone()],
        };

        self.store_aat_record(realm_id, &claims)?;
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let aat = signing_key.sign_jwt(&claims, AAT_TYP)?;

        self.record_audit(realm_id, None, AuditAction::AatIssued, "aat", &jti)?;

        Ok(AatResponse {
            aat,
            expires_in_secs: ttl,
        })
    }

    pub(super) fn mint_derived_aat(
        &self,
        realm_id: &RealmId,
        request: &DeriveAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        let parent = self.parse_and_validate_aat(realm_id, &request.parent_aat, None)?;

        if parent.aat_chain.len() >= MAX_AAT_CHAIN_DEPTH {
            return Err(IdentityError::AatChainBroken {
                reason: format!(
                    "chain depth {} would exceed maximum {}",
                    parent.aat_chain.len(),
                    MAX_AAT_CHAIN_DEPTH
                ),
            });
        }

        for scope in &request.scope {
            if !parent.scope.contains(scope) {
                return Err(IdentityError::AatScopeEscalation);
            }
        }

        validate_tools_subset(&request.tools, &parent.tools)?;

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;

        let parent_remaining = parent.exp.saturating_sub(now_secs);
        if parent_remaining < 1 {
            return Err(IdentityError::AatExpired);
        }
        let ttl = request
            .expires_in_secs
            .unwrap_or(parent_remaining)
            .clamp(1, parent_remaining);
        let exp = now_secs + ttl;

        let jti = uuid::Uuid::new_v4().to_string();
        let mut chain = parent.aat_chain.clone();
        chain.push(jti.clone());

        let claims = AatClaims {
            jti: jti.clone(),
            iss: parent.iss.clone(),
            sub: parent.sub.clone(),
            aud: request.aud.clone().or(parent.aud.clone()),
            exp,
            iat: now_secs,
            tools: request.tools.clone(),
            scope: request.scope.clone(),
            aat_parent: Some(parent.jti.clone()),
            aat_chain: chain,
        };

        self.store_aat_record(realm_id, &claims)?;
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let aat = signing_key.sign_jwt(&claims, AAT_TYP)?;

        self.record_audit(realm_id, None, AuditAction::AatIssued, "aat", &jti)?;

        Ok(AatResponse {
            aat,
            expires_in_secs: ttl,
        })
    }

    pub(super) fn parse_and_validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<AatClaims, IdentityError> {
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let public_key_bytes = signing_key.public_key_bytes().to_vec();

        let claims: AatClaims = verify_jwt_typed(aat, &public_key_bytes, Some(AAT_TYP))?;

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::AatExpired);
        }

        if let Some(aud) = expected_aud {
            if claims.aud.as_deref() != Some(aud) {
                return Err(IdentityError::AatAudienceMismatch);
            }
        }

        require_active_subject_agent(self, realm_id, &claims.sub)?;

        check_chain_structure(&claims)?;

        let mut records = Vec::with_capacity(claims.aat_chain.len());
        for jti in &claims.aat_chain {
            let rev_key = keys::encode_aat_revoked_jti(jti);
            if self
                .storage
                .get(realm_id, &rev_key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                return Err(IdentityError::AatRevoked);
            }
            records.push(self.load_aat_record(realm_id, jti)?);
        }
        check_chain_records(&claims, &records)?;

        Ok(claims)
    }

    fn store_aat_record(
        &self,
        realm_id: &RealmId,
        claims: &AatClaims,
    ) -> Result<(), IdentityError> {
        let bytes = serde_json::to_vec(claims).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &keys::encode_aat_record(&claims.jti), &bytes)
            .map_err(Self::storage_err)
    }

    fn load_aat_record(&self, realm_id: &RealmId, jti: &str) -> Result<AatClaims, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_aat_record(jti))
            .map_err(Self::storage_err)?
            .ok_or_else(|| chain_broken("a chain link has no record"))?;
        serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    pub(super) fn mark_aat_revoked(
        &self,
        realm_id: &RealmId,
        jti: &str,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let key = keys::encode_aat_revoked_jti(jti);
        self.storage
            .put(realm_id, &key, b"1")
            .map_err(Self::storage_err)?;

        self.record_audit(realm_id, None, AuditAction::AatRevoked, "aat", jti)?;
        Ok(())
    }
}

fn chain_broken(reason: &str) -> IdentityError {
    IdentityError::AatChainBroken {
        reason: reason.to_string(),
    }
}

fn check_chain_structure(claims: &AatClaims) -> Result<(), IdentityError> {
    let chain = &claims.aat_chain;
    if chain.is_empty() || chain.len() > MAX_AAT_CHAIN_DEPTH {
        return Err(chain_broken("chain length out of range"));
    }
    if chain.last() != Some(&claims.jti) {
        return Err(chain_broken("chain does not end with the token"));
    }
    if chain
        .iter()
        .enumerate()
        .any(|(i, jti)| chain[..i].contains(jti))
    {
        return Err(chain_broken("chain repeats a link"));
    }
    let expected_parent = chain.len().checked_sub(2).map(|i| &chain[i]);
    if claims.aat_parent.as_ref() != expected_parent {
        return Err(chain_broken("parent is not the previous link"));
    }
    Ok(())
}

fn check_chain_records(claims: &AatClaims, records: &[AatClaims]) -> Result<(), IdentityError> {
    if records.last() != Some(claims) {
        return Err(chain_broken("token does not match its record"));
    }
    for (i, record) in records.iter().enumerate() {
        if record.aat_chain.as_slice() != &claims.aat_chain[..=i] {
            return Err(chain_broken("a link's record names another chain"));
        }
        let Some(parent) = i.checked_sub(1).map(|p| &records[p]) else {
            continue;
        };
        validate_tools_subset(&record.tools, &parent.tools)?;
        if record.scope.iter().any(|s| !parent.scope.contains(s)) {
            return Err(IdentityError::AatScopeEscalation);
        }
    }
    Ok(())
}

fn require_active_subject_agent(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    sub: &str,
) -> Result<(), IdentityError> {
    let raw = sub.strip_prefix("agt_").unwrap_or(sub);
    let uuid = uuid::Uuid::parse_str(raw).map_err(|_| IdentityError::AgentNotFound)?;
    let agent_id = crate::core::AgentId::new(uuid);
    let agent = engine
        .get_agent(realm_id, &agent_id)?
        .ok_or(IdentityError::AgentNotFound)?;
    if agent.status() == crate::identity::AgentStatus::Active {
        Ok(())
    } else {
        Err(IdentityError::AgentRevoked)
    }
}

fn validate_constraint_type(constraints: &AatConstraints) -> Result<(), IdentityError> {
    if let AatConstraints::NotAnObject(_) = constraints {
        return Err(IdentityError::AatScopeEscalation);
    }
    Ok(())
}

fn validate_tools_subset(
    child_tools: &[AatToolPermission],
    parent_tools: &[AatToolPermission],
) -> Result<(), IdentityError> {
    for child_perm in child_tools {
        let parent_perm = parent_tools
            .iter()
            .find(|p| p.tool == child_perm.tool)
            .ok_or(IdentityError::AatScopeEscalation)?;

        for action in &child_perm.actions {
            if !parent_perm.actions.contains(action) {
                return Err(IdentityError::AatScopeEscalation);
            }
        }

        validate_constraint_type(&child_perm.constraints)?;
        validate_constraint_type(&parent_perm.constraints)?;

        if let AatConstraints::Limits(parent_limits) = &parent_perm.constraints {
            let no_constraints = CustomClaims::new();
            let child_limits = match &child_perm.constraints {
                AatConstraints::Limits(child_limits) => child_limits,
                _ => &no_constraints,
            };
            if child_limits
                .iter()
                .any(|(name, _)| !parent_limits.contains(name))
            {
                return Err(IdentityError::AatScopeEscalation);
            }
            for (name, parent_limit) in parent_limits.iter() {
                let child_limit = child_limits
                    .get(name)
                    .ok_or(IdentityError::AatScopeEscalation)?;
                if !child_limit.is_within(parent_limit) {
                    return Err(IdentityError::AatScopeEscalation);
                }
            }
        } else if !child_perm.constraints.is_unconstrained() {
            return Err(IdentityError::AatScopeEscalation);
        }
    }
    Ok(())
}
