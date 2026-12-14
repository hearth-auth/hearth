use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::{Rfc8693Request, Rfc8693Response};
use crate::identity::IdentityEngine as _;

use super::{audit_metadata, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    #[allow(clippy::too_many_lines)]
    pub(super) fn rfc8693_token_exchange_inner(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
    ) -> Result<Rfc8693Response, IdentityError> {
        use crate::identity::mcp::intersect_three;
        use crate::identity::tokens::ActClaim;

        self.require_active_realm(realm_id)?;

        self.require_token_exchange_client(realm_id, &request.client_id)?;

        let now_micros = self.clock.now().as_micros();
        let now_secs = now_micros / 1_000_000;

        const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
        if request.subject_token_type != ACCESS_TOKEN_TYPE {
            return Err(IdentityError::TokenExchangeRejected {
                reason: format!(
                    "subject_token_type must be {ACCESS_TOKEN_TYPE} (got {})",
                    request.subject_token_type
                ),
                oauth_error: "invalid_request",
            });
        }

        self.require_serving_reads()?;
        let subject_claims = self
            .validate_token(realm_id, &request.subject_token)
            .map_err(|_| IdentityError::TokenExchangeRejected {
                reason: "invalid or expired subject_token".into(),
                oauth_error: "invalid_grant",
            })?;
        let subject_remaining = subject_claims.exp.saturating_sub(now_secs);

        if let Some(ref subject_cnf) = subject_claims.cnf {
            match request.dpop_jkt {
                Some(ref presented_jkt) if *presented_jkt == subject_cnf.jkt => {}
                _ => {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "subject_token is DPoP-bound; a DPoP proof matching \
                                 cnf.jkt is required to exchange it"
                            .to_string(),
                        oauth_error: "invalid_grant",
                    });
                }
            }
        }
        if let Some(ref jti) = request.dpop_jti {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        let (actor_sub, actor_scope_owned, actor_permissions_owned) =
            if let Some(ref actor_jwt) = request.actor_token {
                const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
                if request.actor_token_type.as_deref() != Some(JWT_TOKEN_TYPE) {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: format!("actor_token_type must be {JWT_TOKEN_TYPE}"),
                        oauth_error: "invalid_request",
                    });
                }

                let actor_claims = self
                    .verify_token_signature_for_realm(realm_id, actor_jwt)
                    .map_err(|_| IdentityError::TokenExchangeRejected {
                        reason: "actor_token signature verification failed".to_string(),
                        oauth_error: "invalid_grant",
                    })?;

                if actor_claims.token_type != "access" {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token must be an access token".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if actor_claims.exp <= now_secs {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token has expired".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                if crate::core::TokenSubject::parse(&actor_claims.sub)
                    != Some(crate::core::TokenSubject::Client(request.client_id.clone()))
                {
                    return Err(IdentityError::TokenExchangeRejected {
                        reason: "actor_token.sub does not match client_id".to_string(),
                        oauth_error: "invalid_grant",
                    });
                }

                let actor_jti = actor_claims.jti.clone().ok_or_else(|| {
                    IdentityError::TokenExchangeRejected {
                        reason: "actor_token missing jti".to_string(),
                        oauth_error: "invalid_grant",
                    }
                })?;
                let actor_exp = actor_claims.exp;
                self.check_and_record_actor_jti(realm_id, &actor_jti, now_secs, actor_exp)?;

                let scope = actor_claims
                    .scope
                    .unwrap_or_else(|| subject_claims.scope.clone().unwrap_or_default());

                (
                    crate::identity::tokens::issued_client_id(&request.client_id),
                    scope,
                    actor_claims.permissions.clone(),
                )
            } else {
                let actor_sub = crate::identity::tokens::issued_client_id(&request.client_id);
                let actor_scope = subject_claims.scope.clone().unwrap_or_default();
                (actor_sub, actor_scope, Vec::new())
            };

        if self.agent_sub_is_not_active(realm_id, &actor_sub)? {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "actor is not an active agent".to_string(),
                oauth_error: "invalid_grant",
            });
        }
        let mut chain_entry = subject_claims.act.as_ref();
        while let Some(act) = chain_entry {
            if self.agent_sub_is_not_active(realm_id, &act.sub)? {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "act chain contains an agent that is not active".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
            chain_entry = act.act.as_deref();
        }

        let existing_depth = subject_claims.act.as_ref().map_or(0, |a| {
            a.depth_up_to(usize::from(self.config.max_act_chain_depth))
        });
        let new_depth = existing_depth + 1;

        let actor_ceiling = self.actor_depth_ceiling(realm_id, &actor_sub)?;
        let chain_ceiling =
            self.chain_depth_ceiling(realm_id, subject_claims.act.as_ref(), actor_ceiling)?;

        if new_depth as u8 > chain_ceiling {
            return Err(IdentityError::DelegationDepthExceeded {
                max: chain_ceiling,
                attempted: new_depth as u8,
            });
        }

        let subject_scope = subject_claims.scope.as_deref().unwrap_or("");
        let effective_scope =
            intersect_three(subject_scope, &actor_scope_owned, request.scope.as_deref());
        if effective_scope.is_empty() {
            return Err(IdentityError::EmptyScopeIntersection);
        }

        let ttl = subject_remaining.min(self.config.token.access_token_ttl_secs);
        let exp = now_secs + ttl;

        let new_act = ActClaim {
            sub: actor_sub.clone(),
            act: subject_claims.act.clone().map(Box::new),
        };

        let resource_target = request
            .resource
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let audience_target = request
            .audience
            .as_deref()
            .map(|t| self.resolve_exchange_target(realm_id, &subject_claims.aud, t))
            .transpose()?;
        let aud = if let Some(resource_uri) = resource_target {
            crate::identity::tokens::Audience::Multi(vec![
                subject_claims.aud.base().to_string(),
                resource_uri,
            ])
        } else if let Some(audience) = audience_target {
            crate::identity::tokens::Audience::Single(audience)
        } else {
            subject_claims.aud.clone()
        };

        let permissions: Vec<String> = {
            let actor_perm_set: std::collections::HashSet<&str> =
                actor_permissions_owned.iter().map(|s| s.as_str()).collect();
            subject_claims
                .permissions
                .iter()
                .filter(|p| actor_perm_set.contains(p.as_str()))
                .cloned()
                .collect()
        };

        let extra_claims = self.fire_pre_token_webhook(
            realm_id,
            &subject_claims.sub,
            &crate::identity::tokens::issued_client_id(&request.client_id),
            "urn:ietf:params:oauth:grant-type:token-exchange",
            Some(effective_scope.as_str()),
            (!subject_claims.sid.is_empty()).then_some(subject_claims.sid.as_str()),
            &[],
            &[],
            &permissions,
            &subject_claims.custom,
        )?;
        let custom = crate::identity::pre_token_webhook::merge_extra_claims(
            subject_claims.custom.clone(),
            extra_claims,
        );

        let signing_key = self.get_signing_key_or_default(realm_id);
        let jti = uuid::Uuid::new_v4().to_string();
        let issued_claims = crate::identity::tokens::TokenClaims {
            sub: subject_claims.sub.clone(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp,
            iat: now_secs,
            sid: subject_claims.sid.clone(),
            tid: realm_id.to_string(),
            oid: subject_claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(jti.clone()),
            fid: subject_claims.fid.clone(),
            scope: Some(effective_scope.clone()),
            nonce: None,
            azp: None,
            cnf: request
                .dpop_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions,
            act: Some(new_act),
            amr: subject_claims.amr.clone(),
            sv: subject_claims.sv,
            custom,
        };
        let access_token = signing_key.issue_token(&issued_claims)?;

        let audit_ctx = AuditContext {
            actor: Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::TokenExchanged {
                actor: &actor_sub,
                on_behalf_of: &subject_claims.sub,
                delegation_chain: crate::identity::tokens::delegation_chain(
                    &subject_claims.sub,
                    issued_claims.act.as_ref(),
                ),
                delegation_depth: new_depth,
                effective_scope: &effective_scope,
                token_jti: &jti,
                dpop_jkt: request.dpop_jkt.as_deref(),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&audit_ctx),
            AuditAction::AgentDelegation,
            "token",
            &jti,
        )?;

        let delegation_id = uuid::Uuid::new_v4().to_string();
        let now_ts = self.clock.now();
        let expires_ts = crate::core::Timestamp::from_micros(exp * 1_000_000);
        let grant = crate::identity::types::StoredDelegationGrant {
            delegation_id,
            actor_sub: actor_sub.clone(),
            user_sub: subject_claims.sub.clone(),
            granted_scope: effective_scope.clone(),
            created_at: now_ts,
            expires_at: expires_ts,
            revoked: false,
            token_jti: jti.clone(),
            parent_token_jti: subject_claims.jti.clone(),
        };
        self.store_delegation_grant_inner(realm_id, &grant)?;
        if let Some(parent_jti) = &grant.parent_token_jti {
            if self.jti_revoked_in_storage(realm_id, parent_jti)? {
                self.revoke_delegation_tree(realm_id, grant, "parent_revoked")?;
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "the subject token was revoked".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
        }

        Ok(Rfc8693Response {
            access_token,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            token_type: if request.dpop_jkt.is_some() {
                "DPoP"
            } else {
                "Bearer"
            }
            .to_string(),
            expires_in: ttl,
            scope: effective_scope,
        })
    }

    pub(super) fn check_and_record_actor_jti_inner(
        &self,
        realm_id: &RealmId,
        jti: &str,
        _now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_actor_jti(jti);
        let fresh = self
            .storage
            .put_if_absent(realm_id, &key, &exp_secs.to_le_bytes())
            .map_err(Self::storage_err)?;
        if !fresh {
            return Err(IdentityError::ActorTokenReplayed);
        }
        Ok(())
    }
}
