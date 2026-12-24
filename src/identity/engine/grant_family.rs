use std::collections::BTreeSet;

use crate::core::{ClientId, CustomClaims, RealmId, SessionId, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{
    AccessTokenAuthorization, OAuthClient, RefreshBindContext, StoredGrantFamily, StoredRefresh,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{Audience, TokenClaims, TokenPair};
use crate::identity::types::{ConsentKey, Session, UserStatus};
use crate::storage::Precondition;

use super::oauth::stored_row;
use super::refresh_commit::RotationCommit;
use super::write_if::ATTEMPTS_ON_UNCHANGED_ROWS;
use super::{scope_grant, validate_claim_payload, EmbeddedIdentityEngine};

const REPEAT_WINDOW_MICROS: i64 = 10_000_000;

struct FamilyToRefresh {
    row: Precondition,
    family: StoredGrantFamily,
    client_proves_itself: bool,
    successor: Option<String>,
}

#[derive(Clone)]
struct RefreshedClaims {
    scope: Option<String>,
    roles: Vec<String>,
    groups: Vec<String>,
    org_groups: Vec<String>,
    permissions: Vec<String>,
    custom: CustomClaims,
}

impl EmbeddedIdentityEngine {
    pub(super) fn rotate_grant_family(
        &self,
        realm_id: &RealmId,
        fid: &str,
        refresh_token: &str,
        session_id: &SessionId,
        user_id: &UserId,
        now_secs: i64,
        claims: &TokenClaims,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
        resource: Option<&str>,
        scope: Option<&str>,
    ) -> Result<TokenPair, IdentityError> {
        let rotation_lock = self.grant_family_lock(realm_id, fid);
        // INVARIANT: guard held only across the sync rotation window; no .await in scope.
        let _rotation = rotation_lock.hold();

        let presented_hash = Self::sha256_hex(refresh_token.as_bytes());
        let mut refused: Option<Precondition> = None;
        let mut rounds = 0;
        loop {
            let seen = self.family_to_refresh(
                realm_id,
                fid,
                refresh_token,
                session_id,
                dpop_jkt,
                bind_ctx,
            )?;
            if refused.as_ref() == Some(&seen.row) {
                rounds += 1;
                if rounds == ATTEMPTS_ON_UNCHANGED_ROWS {
                    return Err(Self::rows_differ_from_leader());
                }
            }
            let mut family = seen.family;
            Self::check_bound_key(&family, dpop_jkt)?;
            if refused.is_none() {
                if let Some(jti) = bind_ctx.and_then(|c| c.dpop_jti.as_deref()) {
                    self.check_and_record_dpop_jti(realm_id, jti, now_secs)?;
                }
            }
            let session =
                self.session_to_refresh(realm_id, session_id, seen.successor.is_none())?;
            if family.bound_jkt.is_none() && !seen.client_proves_itself {
                family.bound_jkt = dpop_jkt.map(str::to_string);
            }

            let narrower = Self::narrower_grant(claims, &family, scope)?;
            let refreshed = self.refreshed_claims(realm_id, user_id, claims, &family, resource)?;
            let access = match narrower {
                Some(ref claims) => {
                    self.refreshed_claims(realm_id, user_id, claims, &family, resource)?
                }
                None => refreshed.clone(),
            };

            let signing_key = self.issuing_key(realm_id)?;
            let ttl = self.token_ttl_within(realm_id, &session, self.clock.now());
            let (new_access_claims, new_refresh_claims) = self.rotated_token_claims(
                realm_id, fid, session_id, user_id, now_secs, claims, &family, dpop_jkt, ttl,
                access, refreshed,
            );
            let new_access = signing_key.issue_token(&new_access_claims)?;

            let (new_refresh, commit) = if let Some(successor) = seen.successor {
                let commit = self.commit_repeated_refresh(realm_id, session_id, &seen.row)?;
                (successor, commit)
            } else {
                let new_refresh = signing_key.issue_token(&new_refresh_claims)?;
                let last_refresh = StoredRefresh {
                    spent_hash: presented_hash.clone(),
                    at: self.clock.now(),
                    signed_by: signing_key.key_id().to_string(),
                    successor: new_refresh_claims,
                };
                let updated =
                    self.rotated_family_bytes(&family, &new_refresh, ttl.1, last_refresh)?;
                let commit = self.commit_refresh_rotation(
                    realm_id,
                    session_id,
                    &keys::encode_consumed_refresh(&presented_hash),
                    crate::core::Timestamp::from_micros(claims.exp.saturating_mul(1_000_000)),
                    &(seen.row.key.clone(), updated),
                )?;
                (new_refresh, commit)
            };
            match commit {
                RotationCommit::Committed => return Ok(TokenPair::new(new_access, new_refresh)),
                RotationCommit::AlreadyClaimed => refused = Some(seen.row),
            }
        }
    }

    fn family_to_refresh(
        &self,
        realm_id: &RealmId,
        fid: &str,
        refresh_token: &str,
        session_id: &SessionId,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<FamilyToRefresh, IdentityError> {
        loop {
            let row = self.row_as_seen(realm_id, keys::encode_grant_family(fid))?;
            let bytes = row.expected.as_ref().ok_or(IdentityError::TokenRevoked)?;
            let family: StoredGrantFamily = stored_row(bytes)?;
            if self.grant_family_is_revoked(realm_id, &family)? {
                return Err(IdentityError::TokenRevoked);
            }
            let client_proves_itself = match family.client_id {
                Some(ref client_id) => {
                    self.check_refresh_client(realm_id, client_id, dpop_jkt, bind_ctx)?
                }
                None => false,
            };
            let newest =
                Self::refresh_token_matches_hash(refresh_token, &family.current_refresh_hash);
            let successor = if newest {
                None
            } else {
                self.successor_of_repeated(realm_id, &family, refresh_token)?
            };
            if newest || successor.is_some() {
                return Ok(FamilyToRefresh {
                    row,
                    family,
                    client_proves_itself,
                    successor,
                });
            }
            if self.revoke_family_as_seen(realm_id, fid, row)?.is_some() {
                return Err(self.end_replayed_session(realm_id, session_id));
            }
        }
    }

    fn successor_of_repeated(
        &self,
        realm_id: &RealmId,
        family: &StoredGrantFamily,
        refresh_token: &str,
    ) -> Result<Option<String>, IdentityError> {
        let now = self.clock.now();
        let Some(last) = family.last_refresh.as_ref().filter(|last| {
            now.as_micros() - last.at.as_micros() <= REPEAT_WINDOW_MICROS
                && Self::refresh_token_matches_hash(refresh_token, &last.spent_hash)
        }) else {
            return Ok(None);
        };
        let issuing = self.issuing_key(realm_id)?;
        let successor = if issuing.key_id() == last.signed_by {
            issuing.issue_token(&last.successor)?
        } else {
            let retiring = self.get_or_load_realm_retiring_keys(realm_id);
            let Some(retired) = retiring.iter().find(|retired| {
                retired.key.key_id() == last.signed_by && retired.deadline_secs > now.as_unix_secs()
            }) else {
                return Ok(None);
            };
            retired.key.issue_token(&last.successor)?
        };
        Ok(
            Self::refresh_token_matches_hash(&successor, &family.current_refresh_hash)
                .then_some(successor),
        )
    }

    fn narrower_grant(
        claims: &TokenClaims,
        family: &StoredGrantFamily,
        scope: Option<&str>,
    ) -> Result<Option<TokenClaims>, IdentityError> {
        let requested = scope_grant::scope_list(scope);
        if requested.is_empty() {
            return Ok(None);
        }
        let granted =
            scope_grant::scope_list(family.granted_scope.as_deref().or(claims.scope.as_deref()));
        if let Some(extra) = requested.iter().find(|s| !granted.contains(s)) {
            return Err(IdentityError::InvalidScope {
                reason: format!("scope '{extra}' is not part of the grant"),
            });
        }
        Ok(Some(TokenClaims {
            scope: Some(requested.join(" ")),
            ..claims.clone()
        }))
    }

    fn check_refresh_client(
        &self,
        realm_id: &RealmId,
        client_id: &ClientId,
        dpop_jkt: Option<&str>,
        bind_ctx: Option<&RefreshBindContext>,
    ) -> Result<bool, IdentityError> {
        let Some(client) = self.get_client(realm_id, client_id)? else {
            return Err(IdentityError::TokenRevoked);
        };
        Self::refuse_inactive_client(&client)?;
        if !client.allows_refresh_token() {
            return Err(IdentityError::UnsupportedGrantType);
        }
        Self::require_dpop_for_bound_client(Some(&client), dpop_jkt)?;

        let authenticated = bind_ctx.and_then(|c| c.authenticated_client_id.as_ref());
        if authenticated.is_some_and(|presented| presented != client_id) {
            return Err(IdentityError::InvalidGrant {
                reason: "the refresh token was issued to another client".to_string(),
            });
        }
        if !client.is_public() && authenticated.is_none() {
            return Err(IdentityError::InvalidClient);
        }
        Ok(!client.is_public())
    }

    fn check_bound_key(
        family: &StoredGrantFamily,
        dpop_jkt: Option<&str>,
    ) -> Result<(), IdentityError> {
        match family.bound_jkt.as_deref() {
            Some(bound) if dpop_jkt != Some(bound) => Err(IdentityError::DPopBindingMismatch),
            _ => Ok(()),
        }
    }

    fn session_to_refresh(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        slides: bool,
    ) -> Result<Session, IdentityError> {
        let row_lock = self.session_row_lock(realm_id, session_id);
        // INVARIANT: guard held only across the sync load + check; no .await in scope.
        let _row = row_lock.hold();
        let (mut session, _) = self.refreshable_session_locked(realm_id, session_id)?;
        if slides {
            session.refresh(
                self.clock.now(),
                self.session_limits(realm_id),
                self.config.session.ttl_micros,
            );
        }
        Ok(session)
    }

    fn refreshed_claims(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        claims: &TokenClaims,
        family: &StoredGrantFamily,
        resource: Option<&str>,
    ) -> Result<RefreshedClaims, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        if user.status() != UserStatus::Active || !user.required_actions().is_empty() {
            return Err(IdentityError::InvalidGrant {
                reason: "the user has to sign in again first".to_string(),
            });
        }
        self.require_grant_resource(realm_id, resource, family.resources.first())?;

        let resolved_client = if let Some(ref cid) = family.client_id {
            self.get_client(realm_id, cid)?
        } else {
            None
        };
        let resolved = self.refreshed_grant_scopes(
            realm_id,
            user_id,
            claims,
            family,
            resolved_client.as_ref(),
        )?;
        let refreshed_scope = claims
            .scope
            .as_ref()
            .map(|_| resolved.granted_scopes.join(" "));
        let sentinel_client = OAuthClient::new(
            ClientId::generate(),
            "session".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let effective_client = resolved_client.as_ref().unwrap_or(&sentinel_client);
        let authz_mode = effective_client.access_token_authorization();
        let access_resolved = if authz_mode == AccessTokenAuthorization::Embedded {
            &resolved
        } else {
            &crate::rbac::ResolvedPermissions::default()
        };

        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();
        let (roles, groups, permissions, mut custom) = self.apply_claim_profile(
            realm_id,
            &user,
            effective_client,
            access_resolved,
            &granted_scopes,
            claims.oid.as_deref(),
            ClaimTarget::AccessToken,
        )?;
        validate_claim_payload(ClaimTarget::AccessToken, &roles, &groups, &permissions)?;

        if let Some(ref cid) = family.client_id {
            let issued = resolved_client.as_ref().map_or_else(
                || crate::identity::tokens::issued_client_id(cid),
                OAuthClient::issued_client_id,
            );
            crate::identity::tokens::TokenClaims::insert_client_id(&mut custom, issued);
        }

        let embedded = authz_mode == AccessTokenAuthorization::Embedded;
        let effective_perms: Vec<String> = if embedded { permissions } else { Vec::new() };
        let effective_roles = if embedded { roles } else { Vec::new() };
        let effective_groups = if embedded { groups } else { Vec::new() };
        let org_groups = self.refreshed_org_groups(realm_id, claims, &effective_groups);

        Ok(RefreshedClaims {
            scope: refreshed_scope,
            roles: effective_roles,
            groups: effective_groups,
            org_groups,
            permissions: effective_perms,
            custom,
        })
    }

    fn refreshed_grant_scopes(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        claims: &TokenClaims,
        family: &StoredGrantFamily,
        resolved_client: Option<&OAuthClient>,
    ) -> Result<crate::rbac::ResolvedPermissions, IdentityError> {
        let org_id = claims
            .oid
            .as_deref()
            .map(str::parse::<crate::core::OrganizationId>)
            .transpose()
            .map_err(|_| IdentityError::InvalidGrant {
                reason: "the grant names an invalid organization".to_string(),
            })?;
        if let Some(ref org) = org_id {
            if !self.org_context_holds(realm_id, org, user_id)? {
                return Err(IdentityError::InvalidGrant {
                    reason: "the organization of the grant is no longer available".to_string(),
                });
            }
        }
        let grant_scopes = scope_grant::scope_list(claims.scope.as_deref());
        let consent_key = resolved_client.map(|c| ConsentKey {
            user_id: user_id.clone(),
            client_id: c.client_id().clone(),
            org_id: org_id.clone(),
            resource: family.resources.first().cloned(),
        });
        if let (Some(client), Some(key)) = (resolved_client, consent_key.as_ref()) {
            self.require_refresh_scopes_defined(realm_id, client, key, &grant_scopes)?;
        }
        let resolved = self.grant_scopes(
            realm_id,
            &scope_grant::ScopeGrant {
                user_id: Some(user_id),
                client: resolved_client,
                requested: &grant_scopes,
                resource: family.resources.first(),
                org_id: org_id.as_ref(),
                mode: crate::rbac::ScopeMode::Reissue,
                narrowed: family.scope_narrowed,
                issuing: true,
            },
        )?;
        if let (Some(client), Some(key)) = (resolved_client, consent_key.as_ref()) {
            self.require_refresh_disclosure(realm_id, client, key, &resolved.granted_scopes)?;
        }
        Ok(resolved)
    }

    fn refreshed_org_groups(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        effective_groups: &[String],
    ) -> Vec<String> {
        let org_slug: Option<String> = claims.oid.as_deref().and_then(|oid_str| {
            let org_id = oid_str.parse::<crate::core::OrganizationId>().ok()?;
            if let Ok(Some(org)) = self.get_organization(realm_id, &org_id) {
                Some(org.slug().to_string())
            } else {
                tracing::warn!(
                    oid = oid_str,
                    "org unresolved on refresh; org_groups omitted"
                );
                None
            }
        });
        match org_slug {
            Some(slug) if !effective_groups.is_empty() => effective_groups
                .iter()
                .map(|g| format!("/{slug}/{g}"))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn rotated_token_claims(
        &self,
        realm_id: &RealmId,
        fid: &str,
        session_id: &SessionId,
        user_id: &UserId,
        iat: i64,
        claims: &TokenClaims,
        family: &StoredGrantFamily,
        dpop_jkt: Option<&str>,
        (access_ttl_secs, refresh_ttl_secs): (i64, i64),
        access: RefreshedClaims,
        refreshed: RefreshedClaims,
    ) -> (TokenClaims, TokenClaims) {
        let aud = if family.resources.is_empty() {
            Audience::single(self.config.token.audience.clone())
        } else {
            Audience::with_resource(self.config.token.audience.clone(), &family.resources[0])
        };

        let new_access_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud: Audience::for_access(&self.config.token.audience, family.resources.first()),
            exp: iat + access_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "access".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: access.scope,
            nonce: None,
            azp: None,
            roles: access.roles,
            groups: access.groups,
            org_groups: access.org_groups,
            permissions: access.permissions,
            act: None,
            amr: family.amr_values.clone(),
            cnf: dpop_jkt.map(|jkt| crate::identity::tokens::CnfClaim {
                jkt: jkt.to_string(),
            }),
            custom: access.custom,
        };
        let new_refresh_claims = TokenClaims {
            sub: user_id.to_string(),
            iss: self.realm_issuer_url(realm_id),
            aud,
            exp: iat + refresh_ttl_secs,
            iat,
            sid: session_id.to_string(),
            tid: realm_id.to_string(),
            oid: claims.oid.clone(),
            token_type: "refresh".to_string(),
            nbf: None,
            jti: Some(uuid::Uuid::new_v4().to_string()),
            fid: Some(fid.to_string()),
            scope: refreshed.scope,
            nonce: None,
            azp: None,
            roles: refreshed.roles,
            groups: refreshed.groups,
            org_groups: Vec::new(),
            permissions: refreshed.permissions,
            act: None,
            amr: Vec::new(),
            cnf: family
                .bound_jkt
                .as_ref()
                .map(|jkt| crate::identity::tokens::CnfClaim { jkt: jkt.clone() }),
            custom: refreshed.custom,
        };
        (new_access_claims, new_refresh_claims)
    }

    fn rotated_family_bytes(
        &self,
        family: &StoredGrantFamily,
        new_refresh: &str,
        refresh_ttl_secs: i64,
        last_refresh: StoredRefresh,
    ) -> Result<Vec<u8>, IdentityError> {
        let mut rotated = family.clone();
        rotated.last_refresh = Some(last_refresh);
        rotated.current_refresh_hash = Self::sha256_hex(new_refresh.as_bytes());
        rotated.expires_at = crate::core::Timestamp::from_micros(
            self.clock.now().as_micros() + refresh_ttl_secs * 1_000_000,
        );
        serde_json::to_vec(&rotated).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    fn end_replayed_session(&self, realm_id: &RealmId, session_id: &SessionId) -> IdentityError {
        if let Err(e) = self.revoke_session(realm_id, session_id) {
            tracing::error!(
                error = %e,
                session_id = %session_id.as_uuid(),
                "refresh-token theft detected, but the session cascade \
                 failed; the session may still be live"
            );
        }
        IdentityError::TokenRevoked
    }

    pub(super) fn refresh_token_matches_hash(refresh_token: &str, stored_hash: &str) -> bool {
        crate::core::ct_eq_secret_str(&Self::sha256_hex(refresh_token.as_bytes()), stored_hash)
    }
}
