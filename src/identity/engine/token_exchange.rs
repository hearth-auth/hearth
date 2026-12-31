use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{ClientId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::tokens::{parse_issued_client_id, TokenClaims};
use crate::identity::types::{Rfc8693Request, Rfc8693Response};

use crate::rbac::tool_permissions::{is_tool_permission, remove_denied_tools};

use super::{audit_metadata, AuditGap, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(super) fn exchange_rfc8693_token(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
    ) -> Result<Rfc8693Response, IdentityError> {
        use crate::identity::mcp::intersect_three;

        self.require_active_realm(realm_id)?;

        self.require_token_exchange_client(
            realm_id,
            &request.client_id,
            request.dpop_jkt.as_deref(),
        )?;

        let now_micros = self.clock.now().as_micros();
        let now_secs = now_micros / 1_000_000;

        let subject_claims = self.exchange_subject_claims(realm_id, request, now_secs)?;
        let subject_remaining = subject_claims.exp.saturating_sub(now_secs);

        let (actor_sub, actor_scope_owned) =
            self.exchange_actor(realm_id, request, &subject_claims, now_secs)?;

        let new_depth = self.check_exchange_chain(realm_id, &actor_sub, &subject_claims)?;

        let subject_scope = subject_claims.scope.as_deref().unwrap_or("");
        let effective_scope =
            intersect_three(subject_scope, &actor_scope_owned, request.scope.as_deref());
        if effective_scope.is_empty() {
            return Err(IdentityError::EmptyScopeIntersection);
        }

        let (access_ttl, _) = self.effective_token_ttl_secs(realm_id)?;
        let ttl = subject_remaining.min(access_ttl);
        let exp = now_secs + ttl;

        let aud = self.exchange_audience(realm_id, request, &subject_claims)?;

        let signing_key = self.issuing_key(realm_id)?;
        let jti = uuid::Uuid::new_v4().to_string();
        let mut issued_claims = self.exchanged_token_claims(
            realm_id,
            request,
            &subject_claims,
            &actor_sub,
            aud,
            (now_secs, exp),
            &jti,
            &effective_scope,
            subject_claims.custom.clone(),
        );
        let (effective_scope, permissions) =
            self.delegated_authority(realm_id, &subject_claims, &issued_claims)?;
        issued_claims.scope = Some(effective_scope.clone());
        issued_claims.permissions = permissions;
        let access_token = signing_key.issue_token(&issued_claims)?;

        self.audit_token_exchange(
            realm_id,
            request,
            &subject_claims,
            &issued_claims,
            &actor_sub,
            new_depth,
            &effective_scope,
            &jti,
        )?;

        self.store_exchange_grant(
            realm_id,
            &subject_claims,
            &actor_sub,
            &effective_scope,
            &jti,
            exp,
        )?;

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

    fn exchange_subject_claims(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
        now_secs: i64,
    ) -> Result<std::sync::Arc<TokenClaims>, IdentityError> {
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
        if let Some(kind) = request.requested_token_type.as_deref() {
            if kind != ACCESS_TOKEN_TYPE {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: format!("requested_token_type must be {ACCESS_TOKEN_TYPE}"),
                    oauth_error: "invalid_request",
                });
            }
        }

        self.require_serving_reads()?;
        let subject_claims = self
            .validate_resource_token(realm_id, &request.subject_token)
            .map_err(|_| IdentityError::TokenExchangeRejected {
                reason: "invalid or expired subject_token".into(),
                oauth_error: "invalid_grant",
            })?;
        Self::require_proof_of_bound_token("subject_token", &subject_claims, request)?;
        self.require_exchange_allowed(realm_id, &request.client_id, &subject_claims)?;
        self.check_subject_mfa_policy(realm_id, &subject_claims, &request.client_id)?;
        if let Some(ref jti) = request.dpop_jti {
            self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
        }

        Ok(subject_claims)
    }

    fn require_proof_of_bound_token(
        name: &str,
        claims: &TokenClaims,
        request: &Rfc8693Request,
    ) -> Result<(), IdentityError> {
        match &claims.cnf {
            Some(cnf) if request.dpop_jkt.as_ref() != Some(&cnf.jkt) => {
                Err(IdentityError::TokenExchangeRejected {
                    reason: format!(
                        "{name} is DPoP-bound; a DPoP proof matching cnf.jkt is required to \
                         exchange it"
                    ),
                    oauth_error: "invalid_grant",
                })
            }
            _ => Ok(()),
        }
    }

    fn check_subject_mfa_policy(
        &self,
        realm_id: &RealmId,
        subject: &TokenClaims,
        exchanger: &ClientId,
    ) -> Result<(), IdentityError> {
        let Some(session_id) = Self::parse_session_id_claim(subject)? else {
            return Ok(());
        };
        let session = self
            .get_session_arc(realm_id, &session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        let issued_to = subject.client_id().and_then(parse_issued_client_id);
        for app in [issued_to.as_ref(), Some(exchanger)] {
            self.check_grant_mfa_policy(realm_id, session.user_id(), app, session.mfa_proof())?;
        }
        Ok(())
    }

    fn require_exchange_allowed(
        &self,
        realm_id: &RealmId,
        exchanger: &ClientId,
        subject: &TokenClaims,
    ) -> Result<(), IdentityError> {
        let refuse = |reason: &str, oauth_error| {
            Err(IdentityError::TokenExchangeRejected {
                reason: reason.to_string(),
                oauth_error,
            })
        };
        let issued_to = subject
            .act
            .as_ref()
            .map(|act| act.sub.as_str())
            .or_else(|| subject.client_id())
            .and_then(parse_issued_client_id);
        let Some(issued_to) = issued_to else {
            return refuse("subject_token names no client", "invalid_grant");
        };
        if subject.jti.is_none() {
            return refuse("subject_token has no jti", "invalid_grant");
        }
        if issued_to != *exchanger
            && !self
                .get_client(realm_id, &issued_to)?
                .is_some_and(|c| c.token_exchange_clients().contains(exchanger))
        {
            tracing::warn!(
                app = %issued_to,
                client = %exchanger,
                "token exchange refused: add the client to token_exchange_clients of the app"
            );
            return refuse(
                "the client of the subject_token does not list this client in \
                 token_exchange_clients",
                "unauthorized_client",
            );
        }
        if self.delegation_was_revoked(realm_id, exchanger, subject)? {
            return refuse("the user revoked this delegation", "invalid_grant");
        }
        Ok(())
    }

    fn exchange_actor(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
        subject_claims: &TokenClaims,
        now_secs: i64,
    ) -> Result<(String, String), IdentityError> {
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
            self.check_token_alive(realm_id, &actor_claims)
                .map_err(|_| IdentityError::TokenExchangeRejected {
                    reason: "actor_token is no longer valid".to_string(),
                    oauth_error: "invalid_grant",
                })?;

            if actor_claims.token_type != "access" {
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "actor_token must be an access token".to_string(),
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
            Self::require_proof_of_bound_token("actor_token", &actor_claims, request)?;

            let actor_jti =
                actor_claims
                    .jti
                    .clone()
                    .ok_or_else(|| IdentityError::TokenExchangeRejected {
                        reason: "actor_token missing jti".to_string(),
                        oauth_error: "invalid_grant",
                    })?;
            let actor_exp = actor_claims.exp;
            self.check_and_record_actor_jti(realm_id, &actor_jti, now_secs, actor_exp)?;

            Ok((
                crate::identity::tokens::issued_client_id(&request.client_id),
                actor_claims.scope.unwrap_or_default(),
            ))
        } else {
            let actor_sub = crate::identity::tokens::issued_client_id(&request.client_id);
            let actor_scope = subject_claims.scope.clone().unwrap_or_default();
            Ok((actor_sub, actor_scope))
        }
    }

    fn check_exchange_chain(
        &self,
        realm_id: &RealmId,
        actor_sub: &str,
        subject_claims: &TokenClaims,
    ) -> Result<usize, IdentityError> {
        if self.agent_sub_is_not_active(realm_id, actor_sub)? {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "actor is not an active agent".to_string(),
                oauth_error: "invalid_grant",
            });
        }
        if self.agent_sub_is_not_active(realm_id, &subject_claims.sub)? {
            return Err(IdentityError::TokenExchangeRejected {
                reason: "subject is not an active agent".to_string(),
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

        let actor_ceiling = self.actor_depth_ceiling(realm_id, actor_sub)?;
        let chain_ceiling =
            self.chain_depth_ceiling(realm_id, subject_claims.act.as_ref(), actor_ceiling)?;

        let attempted = u8::try_from(new_depth).unwrap_or(u8::MAX);
        if attempted > chain_ceiling {
            return Err(IdentityError::DelegationDepthExceeded {
                max: chain_ceiling,
                attempted,
            });
        }
        Ok(new_depth)
    }

    fn exchange_audience(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
        subject_claims: &TokenClaims,
    ) -> Result<crate::identity::tokens::Audience, IdentityError> {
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
        match (resource_target, audience_target) {
            (Some(resource), Some(audience)) if resource != audience => {
                Err(IdentityError::TokenExchangeRejected {
                    reason: "resource and audience name different targets; ask for one token each"
                        .to_string(),
                    oauth_error: "invalid_target",
                })
            }
            (Some(target), _) | (None, Some(target)) => {
                Ok(crate::identity::tokens::Audience::Single(target))
            }
            (None, None) => Ok(subject_claims.aud.clone()),
        }
    }

    pub(super) fn delegated_authority(
        &self,
        realm_id: &RealmId,
        subject: &TokenClaims,
        delegated: &TokenClaims,
    ) -> Result<(String, Vec<String>), IdentityError> {
        let org_id = self.active_org_of_token(realm_id, subject);
        let mut delegated = TokenClaims {
            permissions: subject.permissions.clone(),
            ..delegated.clone()
        };
        if delegated.aud != subject.aud {
            delegated.scope = Some(self.scopes_at_target(realm_id, &delegated, org_id.as_ref())?);
        }
        let mut permissions = self
            .live_token_authority(realm_id, &delegated, org_id.as_ref(), None)?
            .permissions;
        permissions.retain(|p| is_tool_permission(p));
        permissions.sort_unstable();
        permissions.dedup();
        remove_denied_tools(&mut permissions, &self.tool_groups(realm_id)?);
        Ok((delegated.scope.unwrap_or_default(), permissions))
    }

    fn exchanged_token_claims(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
        subject_claims: &TokenClaims,
        actor_sub: &str,
        aud: crate::identity::tokens::Audience,
        (now_secs, exp): (i64, i64),
        jti: &str,
        effective_scope: &str,
        custom: crate::core::CustomClaims,
    ) -> TokenClaims {
        use crate::identity::tokens::ActClaim;

        crate::identity::tokens::TokenClaims {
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
            jti: Some(jti.to_string()),
            fid: subject_claims.fid.clone(),
            scope: Some(effective_scope.to_string()),
            nonce: None,
            azp: None,
            cnf: request
                .dpop_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: Some(ActClaim {
                sub: actor_sub.to_string(),
                act: subject_claims.act.clone().map(Box::new),
            }),
            amr: subject_claims.amr.clone(),
            custom,
        }
    }

    fn audit_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
        subject_claims: &TokenClaims,
        issued_claims: &TokenClaims,
        actor_sub: &str,
        new_depth: usize,
        effective_scope: &str,
        jti: &str,
    ) -> Result<(), IdentityError> {
        let audit_ctx = AuditContext {
            actor: Actor::Client(request.client_id.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::TokenExchanged {
                actor: actor_sub,
                on_behalf_of: &subject_claims.sub,
                delegation_chain: crate::identity::tokens::delegation_chain(
                    &subject_claims.sub,
                    issued_claims.act.as_ref(),
                ),
                delegation_depth: new_depth,
                effective_scope,
                token_jti: jti,
                dpop_jkt: request.dpop_jkt.as_deref(),
            })),
        };
        self.record_audit_before_change(
            realm_id,
            Some(&audit_ctx),
            AuditAction::AgentDelegation,
            "token",
            jti,
        )
        .map_err(AuditGap::before_change)
    }

    fn store_exchange_grant(
        &self,
        realm_id: &RealmId,
        subject_claims: &TokenClaims,
        actor_sub: &str,
        effective_scope: &str,
        jti: &str,
        exp: i64,
    ) -> Result<(), IdentityError> {
        let delegation_id = uuid::Uuid::new_v4().to_string();
        let now_ts = self.clock.now();
        let expires_ts = crate::core::Timestamp::from_micros(exp * 1_000_000);
        let grant = crate::identity::types::StoredDelegationGrant {
            delegation_id,
            actor_sub: actor_sub.to_string(),
            user_sub: subject_claims.sub.clone(),
            granted_scope: effective_scope.to_string(),
            created_at: now_ts,
            expires_at: expires_ts,
            revoked: false,
            token_jti: jti.to_string(),
            parent_token_jti: subject_claims.jti.clone(),
            parent_token_expires_at: Some(crate::core::Timestamp::from_micros(
                subject_claims.exp.saturating_mul(1_000_000),
            )),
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
        if let Some(actor) = parse_issued_client_id(actor_sub) {
            if self.actor_was_revoked(realm_id, &actor, subject_claims)? {
                self.revoke_delegation_tree(realm_id, grant, "self")?;
                return Err(IdentityError::TokenExchangeRejected {
                    reason: "the user revoked this delegation".to_string(),
                    oauth_error: "invalid_grant",
                });
            }
        }
        Ok(())
    }

    pub(super) fn claim_actor_jti(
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
