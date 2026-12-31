use crate::audit::AuditAction;
use crate::core::{AgentId, CustomClaims, RealmId};
use crate::identity::tokens::{verify_jwt_typed, TokenClaims};
use crate::identity::types::{
    AatClaims, AatConstraints, AatResponse, AatToolPermission, AgentAatRequest, DeriveAatRequest,
    IssueAatRequest, ToolCaller,
};

use crate::identity::prelude::*;
use crate::identity::{keys, IdentityError};
use crate::rbac::tool_permissions::ToolAccessDecision;

use super::EmbeddedIdentityEngine;

const MAX_AAT_TTL_SECS: i64 = 3_600;
const MAX_AAT_CHAIN_DEPTH: usize = 5;
const MAX_AAT_BYTES: usize = 16 * 1024;
const AAT_TYP: &str = "aat+jwt";

impl EmbeddedIdentityEngine {
    pub(super) fn mint_aat(
        &self,
        realm_id: &RealmId,
        request: &IssueAatRequest,
        source: Option<&TokenClaims>,
    ) -> Result<AatResponse, IdentityError> {
        self.serve_agent(realm_id, &request.agent_id)?;
        self.refuse_agent_not_ready(realm_id, &request.agent_id)?;

        for tool_perm in &request.tools {
            validate_constraint_type(&tool_perm.constraints)?;
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        let ttl = request
            .expires_in_secs
            .unwrap_or(MAX_AAT_TTL_SECS)
            .clamp(1, MAX_AAT_TTL_SECS);
        let ttl = match source.map(|token| token.exp.saturating_sub(now_secs)) {
            Some(left) if left < 1 => return Err(IdentityError::TokenExpired),
            Some(left) => ttl.min(left),
            None => ttl,
        };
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
            on_behalf_of: source
                .filter(|token| token.act.is_some())
                .map(|token| token.sub.clone()),
            cnf: source.and_then(|token| token.cnf.clone()),
        };

        let mut rows = vec![record_row(&claims.jti, &claims)?];
        rows.extend(
            source
                .map(|token| source_row(&jti, exp, token))
                .transpose()?,
        );
        self.storage
            .put_batch(realm_id, &rows)
            .map_err(Self::storage_err)?;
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
        self.derive_from(realm_id, &parent, request)
    }

    fn derive_from(
        &self,
        realm_id: &RealmId,
        parent: &AatClaims,
        request: &DeriveAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        if parent.aud.is_some() && request.aud.is_some() && request.aud != parent.aud {
            return Err(IdentityError::AatAudienceMismatch);
        }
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
            on_behalf_of: parent.on_behalf_of.clone(),
            cnf: parent.cnf.clone(),
        };

        let (key, record) = record_row(&claims.jti, &claims)?;
        self.storage
            .put(realm_id, &key, &record)
            .map_err(Self::storage_err)?;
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
        let (claims, agent_id) = self.checked_aat(realm_id, aat, expected_aud)?;
        self.count_agent_request(realm_id, &agent_id)?;
        Ok(claims)
    }

    pub(super) fn checked_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<(AatClaims, AgentId), IdentityError> {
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

        let agent_id = subject_agent(&claims.sub)?;
        self.require_active_agent(realm_id, &agent_id)?;
        if self.agent_token_is_cut_off(realm_id, &agent_id, claims.iat) {
            return Err(IdentityError::AatRevoked);
        }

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
        self.require_live_source_of_aat(realm_id, &claims)?;
        self.require_active_agent(realm_id, &agent_id)?;
        Ok((claims, agent_id))
    }

    pub(super) fn mint_aat_of_agent(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &AgentAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        let agent_id = self.agent_of_live_token(realm_id, token)?;
        if request.agent_id.as_ref().is_some_and(|id| *id != agent_id) {
            return Err(IdentityError::InvalidInput {
                reason: "an agent asks only for itself: agent_id is not the agent of this token"
                    .to_string(),
            });
        }
        let held = token.scope.as_deref().unwrap_or_default();
        if request
            .scope
            .iter()
            .any(|scope| !held.split_whitespace().any(|h| h == scope))
        {
            return Err(IdentityError::AatScopeEscalation);
        }
        for permission in &request.tools {
            self.require_allowed_tool(realm_id, token, &permission.tool)?;
        }
        let mut request = request.clone().for_agent(agent_id);
        if !token.aud.contains(&self.config.token.audience) {
            let asked = request.aud.take();
            request.aud = token
                .aud
                .members()
                .iter()
                .find(|aud| asked.as_ref().is_none_or(|asked| *aud == asked))
                .cloned();
            if request.aud.is_none() {
                return Err(IdentityError::AatAudienceMismatch);
            }
        }
        self.mint_aat(realm_id, &request, Some(token))
    }

    fn require_allowed_tool(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        tool: &str,
    ) -> Result<(), IdentityError> {
        let tool = tool.to_string();
        match self.tool_access(realm_id, token, &tool)? {
            ToolAccessDecision::Allow => Ok(()),
            ToolAccessDecision::RequireApproval => {
                Err(IdentityError::ToolApprovalRequired { tool })
            }
            ToolAccessDecision::Deny => Err(IdentityError::ToolAccessDenied { tool }),
        }
    }

    pub(super) fn agent_of_live_token(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
    ) -> Result<AgentId, IdentityError> {
        self.require_active_realm(realm_id)?;
        if !self.introspected_token_is_live(realm_id, token)? {
            return Err(IdentityError::InvalidToken);
        }
        match self.tool_caller(realm_id, token)? {
            Some(ToolCaller::Agent(id)) => Ok(id),
            _ => Err(IdentityError::Unauthorized),
        }
    }

    pub(super) fn mint_derived_aat_for_agent(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &DeriveAatRequest,
    ) -> Result<AatResponse, IdentityError> {
        self.agent_of_live_token(realm_id, token)?;
        let (parent, _) = self.checked_aat(realm_id, &request.parent_aat, None)?;
        if parent.cnf.is_some() && parent.cnf != token.cnf {
            return Err(IdentityError::DPopBindingMismatch);
        }
        self.derive_from(realm_id, &parent, request)
    }

    pub(super) fn mark_own_aat_revoked(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        jti: &str,
    ) -> Result<bool, IdentityError> {
        let agent_id = self.agent_of_live_token(realm_id, token)?;
        if uuid::Uuid::parse_str(jti).is_err() {
            return Ok(false);
        }
        let own = match self.load_aat_record(realm_id, jti) {
            Ok(record) => subject_agent(&record.sub)? == agent_id,
            Err(IdentityError::AatChainBroken { .. }) => false,
            Err(e) => return Err(e),
        };
        if own {
            self.mark_aat_revoked(realm_id, jti)?;
        }
        Ok(own)
    }

    fn require_live_source_of_aat(
        &self,
        realm_id: &RealmId,
        claims: &AatClaims,
    ) -> Result<(), IdentityError> {
        let root = claims.aat_chain.first().unwrap_or(&claims.jti);
        let Some(token) = self.source_of(realm_id, root)? else {
            return if claims.on_behalf_of.is_none() {
                Ok(())
            } else {
                Err(IdentityError::AatRevoked)
            };
        };
        if !self.introspected_token_is_live(realm_id, &token)? {
            return Err(IdentityError::AatRevoked);
        }
        for permission in &claims.tools {
            self.require_allowed_tool(realm_id, &token, &permission.tool)?;
        }
        Ok(())
    }

    pub(super) fn source_of(
        &self,
        realm_id: &RealmId,
        jti: &str,
    ) -> Result<Option<TokenClaims>, IdentityError> {
        let row = self
            .storage
            .get(realm_id, &source_key(jti))
            .map_err(Self::storage_err)?;
        row.map(|bytes| serde_json::from_slice::<SourceToken>(&bytes))
            .transpose()
            .map(|source| source.map(|source| source.token))
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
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

#[derive(serde::Serialize, serde::Deserialize)]
struct SourceToken {
    exp: i64,
    token: TokenClaims,
}

fn source_key(jti: &str) -> Vec<u8> {
    keys::encode_aat_record(&format!("source:{jti}"))
}

pub(super) fn source_row(
    jti: &str,
    exp: i64,
    token: &TokenClaims,
) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    let source = SourceToken {
        exp,
        token: token.clone(),
    };
    Ok((source_key(jti), encoded(&source)?))
}

fn record_row(jti: &str, claims: &AatClaims) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    let record = encoded(claims)?;
    if record.len() > MAX_AAT_BYTES {
        return Err(IdentityError::InvalidInput {
            reason: "the claims of an AAT must not exceed 16 KiB".to_string(),
        });
    }
    Ok((keys::encode_aat_record(jti), record))
}

fn encoded(row: &impl serde::Serialize) -> Result<Vec<u8>, IdentityError> {
    serde_json::to_vec(row).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })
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

fn subject_agent(sub: &str) -> Result<AgentId, IdentityError> {
    let raw = sub.strip_prefix("agt_").unwrap_or(sub);
    uuid::Uuid::parse_str(raw)
        .map(AgentId::new)
        .map_err(|_| IdentityError::AgentNotFound)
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
