use crate::audit::AuditAction;
use crate::core::RealmId;
use crate::identity::tokens::verify_jwt_typed;
use crate::identity::types::{
    AatClaims, AatResponse, AatToolPermission, DeriveAatRequest, IssueAatRequest,
};

use crate::identity::{keys, IdentityEngine, IdentityError};

use super::EmbeddedIdentityEngine;

const MAX_AAT_TTL_SECS: i64 = 3_600;
const MAX_AAT_CHAIN_DEPTH: usize = 5;
const AAT_TYP: &str = "aat+jwt";

impl EmbeddedIdentityEngine {
    pub(super) fn issue_aat_inner(
        &self,
        realm_id: &RealmId,
        request: &IssueAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        let agent = IdentityEngine::get_agent(self, realm_id, &request.agent_id)?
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
        let issuer = IdentityEngine::realm_oidc_discovery(self, realm_id)
            .map(|d| d.issuer)
            .unwrap_or_else(|_| format!("hearth:{}", realm_id.as_uuid()));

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

    pub(super) fn derive_aat_inner(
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

        let parent_remaining = parent.exp.saturating_sub(now_secs).max(0);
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

    pub(super) fn revoke_aat_inner(
        &self,
        realm_id: &RealmId,
        jti: &str,
    ) -> Result<(), IdentityError> {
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
    let agent = IdentityEngine::get_agent(engine, realm_id, &agent_id)?
        .ok_or(IdentityError::AgentNotFound)?;
    if agent.status() == crate::identity::AgentStatus::Active {
        Ok(())
    } else {
        Err(IdentityError::AgentRevoked)
    }
}

fn validate_constraint_type(v: &serde_json::Value) -> Result<(), IdentityError> {
    if !v.is_null() && !v.is_object() {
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

        if let serde_json::Value::Object(parent_obj) = &parent_perm.constraints {
            let no_constraints = serde_json::Map::new();
            let child_obj = match &child_perm.constraints {
                serde_json::Value::Object(child_obj) => child_obj,
                _ => &no_constraints,
            };
            if child_obj.keys().any(|k| !parent_obj.contains_key(k)) {
                return Err(IdentityError::AatScopeEscalation);
            }
            for (k, parent_val) in parent_obj {
                let child_val = child_obj.get(k).ok_or(IdentityError::AatScopeEscalation)?;
                if let (Some(cv), Some(pv)) = (child_val.as_f64(), parent_val.as_f64()) {
                    if cv > pv {
                        return Err(IdentityError::AatScopeEscalation);
                    }
                } else if child_val != parent_val {
                    return Err(IdentityError::AatScopeEscalation);
                }
            }
        } else if !child_perm.constraints.is_null() {
            return Err(IdentityError::AatScopeEscalation);
        }
    }
    Ok(())
}
