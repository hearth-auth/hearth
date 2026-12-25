use crate::audit::AuditAction;
use crate::core::{RealmId, TokenSubject};
use crate::identity::cleanup::transaction_id_is_free;
use crate::identity::prelude::*;
use crate::identity::tokens::verify_jwt_typed;
use crate::identity::types::{
    CreateTransactionTokenRequest, TransactionTokenClaims, TransactionTokenResponse,
};
use crate::identity::{keys, IdentityError};

use super::EmbeddedIdentityEngine;

const TXN_TOKEN_TTL_SECS: i64 = 60;
const TXN_TYP: &str = "txn+jwt";

impl EmbeddedIdentityEngine {
    pub(super) fn mint_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &CreateTransactionTokenRequest,
    ) -> Result<TransactionTokenResponse, IdentityError> {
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
        let mark = (used_key, exp.to_string().into_bytes());
        let written = self
            .storage
            .write_batch_if(realm_id, &[as_read], &[mark], &[])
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
    ) -> Result<TransactionTokenClaims, IdentityError> {
        let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
        let pub_key = signing_key.public_key_bytes().to_vec();

        let claims: TransactionTokenClaims = verify_jwt_typed(token, &pub_key, Some(TXN_TYP))?;

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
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
