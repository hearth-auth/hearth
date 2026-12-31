use crate::audit::AuditAction;
use crate::core::{AgentId, RealmId, TokenSubject};
use crate::identity::cleanup::transaction_id_is_free;
use crate::identity::prelude::*;
use crate::identity::tokens::{delegation_chain, verify_jwt_typed, TokenClaims};
use crate::identity::types::{
    AgentTransactionRequest, CreateTransactionTokenRequest, TransactionTokenClaims,
    TransactionTokenResponse,
};
use crate::identity::{keys, IdentityError};

use super::aat::source_row;
use super::EmbeddedIdentityEngine;

const TXN_TOKEN_TTL_SECS: i64 = 60;
const TXN_TYP: &str = "txn+jwt";
const MAX_TXN_ID_BYTES: usize = 256;
#[derive(serde::Serialize)]
struct DelegationContext<'a> {
    on_behalf_of: &'a str,
    delegation_chain: Vec<String>,
    scope: Option<&'a str>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn mint_transaction_token_of_agent(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &AgentTransactionRequest,
    ) -> Result<TransactionTokenResponse, IdentityError> {
        let agent_id = self.agent_of_live_token(realm_id, token)?;
        let refused = |reason: &str| {
            Err(IdentityError::InvalidInput {
                reason: reason.to_string(),
            })
        };
        if request
            .requesting_agent_id
            .as_ref()
            .is_some_and(|id| *id != agent_id)
        {
            return refused(
                "an agent asks only for itself: requesting_agent_id is not the agent of this token",
            );
        }
        if request.delegation_context.is_some() {
            return refused(
                "an agent cannot write delegation_context: Hearth takes it from the delegated token",
            );
        }
        let mut request = request.clone().from_agent(agent_id);
        if token.act.is_some() {
            let context = DelegationContext {
                on_behalf_of: &token.sub,
                delegation_chain: delegation_chain(&token.sub, token.act.as_ref()),
                scope: token.scope.as_deref(),
            };
            request.delegation_context = serde_json::to_vec(&context)
                .and_then(|bytes| serde_json::from_slice(&bytes))
                .map(Some)
                .map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
        }
        self.mint_transaction_token(realm_id, &request, Some(token))
    }

    pub(super) fn mint_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &CreateTransactionTokenRequest,
        source: Option<&TokenClaims>,
    ) -> Result<TransactionTokenResponse, IdentityError> {
        if request.txn_id.is_empty() || request.txn_id.len() > MAX_TXN_ID_BYTES {
            return Err(IdentityError::InvalidInput {
                reason: "txn_id must have 1 to 256 bytes".to_string(),
            });
        }
        let lock = self.txn_advisory_lock(realm_id, &request.txn_id);
        let _guard = lock.hold();

        let used_key = keys::encode_txn_token_used(&request.txn_id);
        self.serve_agent(realm_id, &request.requesting_agent_id)?;
        self.require_active_agent(realm_id, &request.target_agent_id)?;
        for party in [&request.requesting_agent_id, &request.target_agent_id] {
            self.refuse_agent_not_ready(realm_id, party)?;
        }

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        let exp = now_secs + TXN_TOKEN_TTL_SECS;

        let jti = uuid::Uuid::new_v4().to_string();
        let issuer = self
            .realm_oidc_discovery(realm_id)
            .map_or_else(|_| format!("hearth:{}", realm_id.as_uuid()), |d| d.issuer);

        let sub = crate::core::TokenSubject::Agent(request.requesting_agent_id.clone()).to_string();
        let aud = crate::core::TokenSubject::Agent(request.target_agent_id.clone()).to_string();

        let claims = TransactionTokenClaims {
            jti: jti.clone(),
            iss: issuer,
            sub,
            aud,
            exp,
            iat: now_secs,
            txn: request.txn_id.clone(),
            act: request.delegation_context.clone(),
        };

        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let token = signing_key.sign_jwt(&claims, TXN_TYP)?;

        let as_read = self.row_as_seen(realm_id, used_key.clone())?;
        if as_read
            .expected
            .as_deref()
            .is_some_and(|mark| !transaction_id_is_free(mark, now_secs))
        {
            return Err(IdentityError::TransactionTokenReplayed);
        }
        let mut rows = vec![(used_key, exp.to_string().into_bytes())];
        rows.extend(
            source
                .map(|token| source_row(&jti, exp, token))
                .transpose()?,
        );
        let written = self
            .storage
            .write_batch_if(realm_id, &[as_read], &rows, &[])
            .map_err(Self::storage_err)?;
        if !written {
            return Err(IdentityError::TransactionTokenReplayed);
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::TransactionTokenIssued,
            "txn_token",
            &jti,
        )?;

        Ok(TransactionTokenResponse {
            token,
            txn_id: request.txn_id.clone(),
            expires_in_secs: TXN_TOKEN_TTL_SECS,
        })
    }

    pub(super) fn redeem_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        by: Option<&AgentId>,
    ) -> Result<TransactionTokenClaims, IdentityError> {
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let pub_key = signing_key.public_key_bytes().to_vec();

        let claims: TransactionTokenClaims = verify_jwt_typed(token, &pub_key, Some(TXN_TYP))?;

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
        }
        if by.is_some_and(|agent| TokenSubject::Agent(agent.clone()).to_string() != claims.aud) {
            return Err(IdentityError::AatAudienceMismatch);
        }
        if let Some(source) = self.source_of(realm_id, &claims.jti)? {
            if !self.introspected_token_is_live(realm_id, &source)? {
                return Err(IdentityError::InvalidToken);
            }
        }

        let lock = self.txn_advisory_lock(realm_id, &claims.txn);
        let _guard = lock.hold();

        let used_key = keys::encode_txn_token_used(&claims.txn);
        if self
            .storage
            .get(realm_id, &used_key)
            .map_err(Self::storage_err)?
            .is_none()
        {
            return Err(IdentityError::InvalidToken);
        }

        for (party, counts) in [(&claims.sub, false), (&claims.aud, true)] {
            let Some(TokenSubject::Agent(agent_id)) = TokenSubject::parse(party) else {
                continue;
            };
            self.require_active_agent(realm_id, &agent_id)?;
            if self.agent_token_is_cut_off(realm_id, &agent_id, claims.iat) {
                return Err(IdentityError::InvalidToken);
            }
            if counts {
                self.serve_agent(realm_id, &agent_id)?;
            }
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_txn(&claims.jti),
            crate::core::Timestamp::from_micros(claims.exp.saturating_mul(1_000_000)),
        )? {
            return Err(IdentityError::TransactionTokenReplayed);
        }

        Ok(claims)
    }
}
