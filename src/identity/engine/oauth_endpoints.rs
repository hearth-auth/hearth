use std::collections::BTreeSet;

use crate::audit::AuditAction;
use crate::core::{ClientId, RealmId, SessionId, Uri, UserId};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{
    BackchannelTarget, FrontchannelTarget, LogoutTargets, OAuthClient, OidcDiscoveryDocument,
    OidcTokenResponse, RpLogoutRequest, RpLogoutResult, StoredGrantFamily, TokenExchangeRequest,
};
use crate::identity::prelude::*;
use crate::identity::tokens::{
    issued_client_id, parse_issued_client_id, Audience, LogoutTokenClaims, TokenClaims,
};
use crate::identity::validation;
use crate::rbac::error::RbacError;
use crate::rbac::tool_permissions::{
    allows, evaluate_tool_access, permissions_of_both, ToolAccessDecision,
};

use super::scope_grant::parse_org_claim;
use super::EmbeddedIdentityEngine;
use super::CLOCK_SKEW_SECS;

pub(super) fn resolution_error(e: RbacError) -> IdentityError {
    match e {
        RbacError::TokenSizeExceeded {
            limit,
            limit_value,
            actual,
        } => IdentityError::TokenTooLarge {
            limit: format!("access_token_{limit}"),
            limit_value,
            actual,
        },
        e => IdentityError::Internal {
            reason: format!("rbac resolve failed: {e}"),
        },
    }
}

fn token_client_for_introspection(claims: &TokenClaims) -> Option<String> {
    if let Some(raw) = claims.client_id() {
        return parse_issued_client_id(raw).map(|_| raw.to_string());
    }
    if claims.sid == "none" {
        return claims
            .sub
            .strip_prefix("client_")
            .and_then(parse_issued_client_id)
            .map(|c| issued_client_id(&c));
    }
    None
}

impl EmbeddedIdentityEngine {
    fn audit_token_reference(claims: &TokenClaims, token: &str) -> String {
        if let Some(jti) = claims.jti.as_deref().filter(|j| !j.is_empty()) {
            return format!("jti:{jti}");
        }
        Self::audit_code_reference(&Self::sha256_hex(token.as_bytes()))
    }

    pub(super) fn audit_code_reference(sha256_hex: &str) -> String {
        format!("sha256:{}", sha256_hex.get(..16).unwrap_or(sha256_hex))
    }

    fn token_issued_to_client(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        client: &crate::core::ClientId,
    ) -> Result<bool, IdentityError> {
        if let Some(act) = claims.act.as_ref() {
            return Ok(parse_issued_client_id(&act.sub).as_ref() == Some(client));
        }
        if let Some(azp) = claims.azp.as_deref() {
            return Ok(parse_issued_client_id(azp).as_ref() == Some(client));
        }
        if let Some(ref fid) = claims.fid {
            let family_key = keys::encode_grant_family(fid);
            let Some(bytes) = self
                .storage
                .get(realm_id, &family_key)
                .map_err(Self::storage_err)?
            else {
                return Ok(false);
            };
            let family: StoredGrantFamily =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            return Ok(family.client_id.as_ref() == Some(client));
        }
        if claims.sid == "none" {
            return Ok(crate::core::TokenSubject::parse(&claims.sub)
                == Some(crate::core::TokenSubject::Client(client.clone())));
        }
        Ok(false)
    }

    pub(super) fn revoke_presented_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenRevocationRequest,
    ) -> Result<bool, IdentityError> {
        let Ok(claims) = self.verify_realm_issued_id_token(realm_id, &request.token) else {
            return Ok(false);
        };

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Ok(false);
        }

        if let Some(revoking) = request.revoking_client_id.as_ref() {
            if !self.token_issued_to_client(realm_id, &claims, revoking)? {
                tracing::debug!(
                    realm_id = %realm_id,
                    "revocation ignored: token was not issued to the revoking client"
                );
                return Ok(false);
            }
        }

        let mut session_ended = false;
        match claims.token_type.as_str() {
            "access" | "id_token" => {
                if claims.sid != "none" && claims.act.is_none() {
                    session_ended = self.end_session_of(realm_id, &claims)?;
                } else if let Some(ref jti) = claims.jti {
                    let jti_key = keys::encode_revoked_jti(jti);
                    self.storage
                        .put(realm_id, &jti_key, &claims.exp.to_le_bytes())
                        .map_err(Self::storage_err)?;
                    self.insert_revoked_jti_cache(realm_id, jti, claims.exp);
                }
            }
            "refresh" => {
                if let Some(ref fid) = claims.fid {
                    let family_key = keys::encode_grant_family(fid);
                    let lock = self.grant_family_lock(realm_id, fid);
                    // INVARIANT: guard held only across the sync re-read + revoke-write; no .await in scope.
                    let _guard = lock.hold();
                    if let Some(family_bytes) = self
                        .storage
                        .get(realm_id, &family_key)
                        .map_err(Self::storage_err)?
                    {
                        let mut family: StoredGrantFamily = serde_json::from_slice(&family_bytes)
                            .map_err(|e| {
                            IdentityError::Serialization {
                                reason: e.to_string(),
                            }
                        })?;
                        self.mark_grant_family_revoked(realm_id, &family)?;
                        family.revoked = true;
                        let updated = serde_json::to_vec(&family).map_err(|e| {
                            IdentityError::Serialization {
                                reason: e.to_string(),
                            }
                        })?;
                        self.storage
                            .put(realm_id, &family_key, &updated)
                            .map_err(Self::storage_err)?;
                    }
                }
                if claims.sid != "none" {
                    session_ended = self.end_session_of(realm_id, &claims)?;
                }
            }
            _ => {}
        }

        let token_ref = Self::audit_token_reference(&claims, &request.token);
        self.record_audit(
            realm_id,
            None,
            AuditAction::SessionRevoked,
            "token",
            &token_ref,
        )?;

        Ok(session_ended)
    }

    fn end_session_of(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let sid = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
        let Ok(uuid) = uuid::Uuid::parse_str(sid) else {
            return Ok(false);
        };
        let session_id = SessionId::new(uuid);
        let was_live = matches!(self.get_session_arc(realm_id, &session_id), Ok(Some(_)));
        match self.revoke_session(realm_id, &session_id) {
            Ok(()) => Ok(was_live),
            Err(IdentityError::SessionNotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn introspect_presented_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
    ) -> Result<crate::identity::oidc::IntrospectionResponse, IdentityError> {
        use crate::identity::oidc::IntrospectionResponse;

        let Ok(claims) = self.verify_token_signature_for_realm(realm_id, &request.token) else {
            return Ok(IntrospectionResponse::inactive());
        };

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Ok(IntrospectionResponse::inactive());
        }

        if claims.token_type != "access" {
            return Ok(IntrospectionResponse::inactive());
        }

        if !self.introspection_caller_may_see(realm_id, request, &claims)? {
            return Ok(IntrospectionResponse::inactive());
        }

        if !self.introspected_token_is_live(realm_id, &claims)? {
            return Ok(IntrospectionResponse::inactive());
        }

        use crate::identity::oidc::AccessTokenAuthorization;
        let authz_mode = request
            .introspecting_client_id
            .as_ref()
            .and_then(|cid| self.get_client(realm_id, cid).ok().flatten())
            .map_or(AccessTokenAuthorization::Embedded, |c| {
                c.access_token_authorization()
            });

        let live = if authz_mode == AccessTokenAuthorization::Embedded {
            crate::identity::oidc::LiveTokenAuthority::default()
        } else {
            let org_id: Option<crate::core::OrganizationId> =
                self.active_org_context(realm_id, claims.oid.as_deref().and_then(parse_org_claim));
            self.live_token_authority(realm_id, &claims, org_id.as_ref(), None)
                .unwrap_or_default()
        };

        let introspected_client = token_client_for_introspection(&claims);
        let token_type = if claims.cnf.is_some() {
            "DPoP"
        } else {
            "Bearer"
        };
        Ok(IntrospectionResponse {
            active: true,
            scope: claims.scope,
            client_id: introspected_client,
            sub: Some(claims.sub),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            nbf: claims.nbf,
            token_type: Some(token_type.to_string()),
            iss: Some(claims.iss),
            aud: Some(claims.aud),
            cnf: claims.cnf,
            mode: Some(authz_mode),
            permissions: live.permissions,
            roles: live.roles,
            groups: live.groups,
        })
    }

    fn introspection_caller_may_see(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let caller_is_resource_server = match request.introspecting_client_id {
            Some(ref cid) => self.is_resource_server_for_audience(realm_id, cid, claims)?,
            None => false,
        };

        if !caller_is_resource_server && !self.is_for_hearth_or_a_resource(realm_id, &claims.aud)? {
            return Ok(false);
        }

        if let Some(cid) = request
            .introspecting_client_id
            .as_ref()
            .filter(|_| !caller_is_resource_server)
        {
            let issued = issued_client_id(cid);
            if let Some(token_azp) = claims.azp.as_deref() {
                if token_azp != issued && !claims.aud.contains(issued.as_str()) {
                    return Ok(false);
                }
            } else if claims.sid == "none" {
                let own = crate::core::TokenSubject::parse(&claims.sub)
                    == Some(crate::core::TokenSubject::Client(cid.clone()));
                if !own && !claims.aud.contains(issued.as_str()) {
                    return Ok(false);
                }
            } else if !claims.aud.contains(issued.as_str())
                && !self.may_introspect_unbound_user_token(realm_id, cid, claims)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn introspected_token_is_live(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Ok(false);
        }
        if claims.iat > now_secs + CLOCK_SKEW_SECS {
            return Ok(false);
        }
        if claims.iat > claims.exp {
            return Ok(false);
        }
        if let Some(nbf) = claims.nbf {
            if now_secs < nbf - CLOCK_SKEW_SECS {
                return Ok(false);
            }
        }

        if self.token_is_revoked(realm_id, claims) {
            return Ok(false);
        }
        match self.active_agent_of_token(realm_id, claims) {
            Err(IdentityError::AgentRevoked | IdentityError::AgentNotFound) => return Ok(false),
            other => other?,
        };
        if claims.sid != "none" {
            let sid_str = claims.sid.strip_prefix("session_").unwrap_or(&claims.sid);
            if let Ok(uuid) = uuid::Uuid::parse_str(sid_str) {
                let session_id = SessionId::new(uuid);
                if self.get_session(realm_id, &session_id)?.is_none() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn is_resource_server_for_audience(
        &self,
        realm_id: &RealmId,
        caller: &ClientId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        for aud in claims.aud.members() {
            if *aud == self.config.token.audience {
                continue;
            }
            let Ok(canonical) = Uri::try_from(aud.clone()) else {
                continue;
            };
            let Some(resource) = self.protected_resource_by_uri(realm_id, canonical.as_str())?
            else {
                continue;
            };
            if resource.introspection_client_id.as_ref() == Some(caller) {
                return Ok(self
                    .get_client(realm_id, caller)?
                    .is_some_and(|c| Self::refuse_inactive_client(&c).is_ok()));
            }
        }
        Ok(false)
    }

    fn may_introspect_unbound_user_token(
        &self,
        realm_id: &RealmId,
        caller: &ClientId,
        claims: &TokenClaims,
    ) -> Result<bool, IdentityError> {
        use crate::identity::oidc::AccessTokenAuthorization;
        let Some(client) = self.get_client(realm_id, caller)? else {
            return Ok(false);
        };
        if Self::refuse_inactive_client(&client).is_err() {
            return Ok(false);
        }
        if client.access_token_authorization() != AccessTokenAuthorization::Embedded
            && claims.aud.contains(&self.config.token.audience)
        {
            return Ok(true);
        }
        if let Some(act) = claims.act.as_ref() {
            if parse_issued_client_id(&act.sub).as_ref() == Some(caller) {
                return Ok(true);
            }
        }
        let Some(fid) = claims.fid.as_deref() else {
            return Ok(false);
        };
        let Some(bytes) = self
            .storage
            .get(realm_id, &keys::encode_grant_family(fid))
            .map_err(Self::storage_err)?
        else {
            return Ok(false);
        };
        let family: StoredGrantFamily =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(family.client_id.as_ref() == Some(caller))
    }

    pub(super) fn decide_permission_for_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DecidePermissionRequest,
    ) -> crate::identity::oidc::DecidePermissionResponse {
        use crate::identity::oidc::DecidePermissionResponse;
        const DENY: DecidePermissionResponse = DecidePermissionResponse { allowed: false };

        let Ok(claims) = self.validate_resource_token(realm_id, &request.token) else {
            return DENY;
        };

        if let Some(resource) = request.resource.as_deref() {
            let Ok(resource) = Uri::try_from(resource.to_string()) else {
                return DENY;
            };
            if !claims.aud.contains(resource.as_str()) {
                return DENY;
            }
        }

        let Ok(permission) = crate::rbac::Permission::new(&request.permission) else {
            return DENY;
        };

        let token_org = claims.oid.as_deref().and_then(parse_org_claim);
        if let Some(requested) = request.organization_id.as_deref() {
            let requested = parse_org_claim(requested);
            if requested.is_none() || requested != token_org {
                return DENY;
            }
        }
        let org_id = self.active_org_context(realm_id, token_org);

        let Ok(authority) = self.live_token_authority(realm_id, &claims, org_id.as_ref(), None)
        else {
            return DENY;
        };
        let Ok(groups) = self.tool_groups(realm_id) else {
            return DENY;
        };
        DecidePermissionResponse {
            allowed: allows(&authority.permissions, permission.as_str(), &groups),
        }
    }

    fn userinfo_client(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        let named: Option<ClientId> = if let Some(raw) = claims.client_id() {
            Some(parse_issued_client_id(raw).ok_or(IdentityError::InvalidToken)?)
        } else if let Some(fid) = claims.fid.as_deref() {
            self.storage
                .get(realm_id, &keys::encode_grant_family(fid))
                .map_err(Self::storage_err)?
                .and_then(|bytes| serde_json::from_slice::<StoredGrantFamily>(&bytes).ok())
                .and_then(|family| family.client_id)
        } else {
            None
        };
        let Some(client_id) = named else {
            return Ok(None);
        };
        if let Some(client) = self.get_client(realm_id, &client_id)? {
            return Ok(Some(client));
        }
        let mut orphan = OAuthClient::new(
            client_id,
            "unknown".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        orphan.set_trust_level(crate::identity::ClientTrustLevel::ThirdParty);
        Ok(Some(orphan))
    }

    fn logout_hint_client(claims: &TokenClaims) -> Option<ClientId> {
        let raw = match (&claims.azp, &claims.aud) {
            (Some(azp), _) => azp.as_str(),
            (None, Audience::Single(aud)) => aud.as_str(),
            (None, Audience::Multi(list)) if list.len() == 1 => list[0].as_str(),
            (None, Audience::Multi(_)) => return None,
        };
        parse_issued_client_id(raw)
    }

    pub(super) fn link_token_session(
        &self,
        realm_id: &RealmId,
        token_session: &SessionId,
        authorizing: &SessionId,
    ) -> Result<(), IdentityError> {
        let root = self
            .session_parent(realm_id, authorizing)?
            .unwrap_or_else(|| authorizing.clone());
        self.storage
            .put_batch(
                realm_id,
                &[
                    (
                        keys::encode_session_parent(token_session),
                        root.as_uuid().to_string().into_bytes(),
                    ),
                    (keys::encode_session_child(&root, token_session), Vec::new()),
                ],
            )
            .map_err(Self::storage_err)
    }

    pub(super) fn live_token_sessions(
        &self,
        realm_id: &RealmId,
        parent: &SessionId,
    ) -> Result<Vec<(SessionId, UserId)>, IdentityError> {
        let prefix = keys::encode_session_child_prefix(parent);
        let rows = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        let now = self.clock.now();
        let mut live = Vec::new();
        for sid in rows
            .iter()
            .filter_map(|row| keys::decode_session_child_key(&row.key))
        {
            if let Some(session) = self.load_session_raw(realm_id, &sid)? {
                if session.is_valid(now) {
                    live.push((sid, session.user_id().clone()));
                }
            }
        }
        Ok(live)
    }

    pub(super) fn session_parent(
        &self,
        realm_id: &RealmId,
        token_session: &SessionId,
    ) -> Result<Option<SessionId>, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_session_parent(token_session))
            .map_err(Self::storage_err)?;
        Ok(bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .map(SessionId::new))
    }

    fn logout_subject(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
    ) -> Result<(SessionId, crate::core::UserId, Option<ClientId>), IdentityError> {
        let subject = if let Some(hint) = &request.id_token_hint {
            let claims = self.verify_realm_issued_id_token(realm_id, hint)?;
            if claims.token_type != crate::identity::tokens::ID_TOKEN_TYPE {
                return Err(IdentityError::InvalidToken);
            }
            if let Some(ref client_id) = request.client_id {
                if Self::logout_hint_client(&claims).as_ref() != Some(client_id)
                    && !claims.aud.contains(issued_client_id(client_id).as_str())
                {
                    return Err(IdentityError::ClientMismatch);
                }
            }
            let sid = Self::parse_session_id_claim(&claims)?.ok_or(IdentityError::InvalidToken)?;
            let uid = Self::parse_user_id_claim(&claims)?;
            (sid, uid, Self::logout_hint_client(&claims))
        } else if let Some(sid) = &request.session_id {
            let session = self
                .get_session(realm_id, sid)?
                .ok_or(IdentityError::SessionNotFound)?;
            (sid.clone(), session.user_id().clone(), None)
        } else {
            return Err(IdentityError::InvalidToken);
        };
        Ok(subject)
    }

    fn revoke_logout_sessions(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<LogoutTargets, IdentityError> {
        match self.revoke_session(realm_id, session_id) {
            Ok(()) | Err(IdentityError::SessionNotFound) => {}
            Err(e) => return Err(e),
        }
        let Some(parent) = self.session_parent(realm_id, session_id)? else {
            return Ok(LogoutTargets::default());
        };
        let told = self.end_browser_session(realm_id, &parent)?;
        self.storage
            .delete(realm_id, &keys::encode_session_parent(session_id))
            .map_err(Self::storage_err)?;
        Ok(told)
    }

    pub(super) fn end_browser_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<LogoutTargets, IdentityError> {
        match self.revoke_session(realm_id, session_id) {
            Ok(()) | Err(IdentityError::SessionNotFound) => {}
            Err(e) => return Err(e),
        }
        let mut told = LogoutTargets::default();
        for (token_session, user_id) in self.live_token_sessions(realm_id, session_id)? {
            let targets = self.tell_clients_of_logout(realm_id, &token_session, &user_id);
            told.frontchannel.extend(targets.frontchannel);
            told.not_told.extend(targets.not_told);
            self.storage
                .delete(
                    realm_id,
                    &keys::encode_session_child(session_id, &token_session),
                )
                .map_err(Self::storage_err)?;
        }
        Ok(told)
    }

    fn clients_already_told(
        &self,
        realm_id: &RealmId,
        token_session: &SessionId,
    ) -> Result<bool, IdentityError> {
        let Some(parent) = self.session_parent(realm_id, token_session)? else {
            return Ok(false);
        };
        let link = keys::encode_session_child(&parent, token_session);
        let linked = self
            .storage
            .get(realm_id, &link)
            .map_err(Self::storage_err)?;
        Ok(linked.is_none())
    }

    pub(super) fn tell_clients_of_logout(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        user_id: &UserId,
    ) -> LogoutTargets {
        let targets = match self.clients_already_told(realm_id, session_id) {
            Ok(true) => return LogoutTargets::default(),
            Ok(false) => self.logout_targets(realm_id, session_id, user_id),
            Err(e) => Err(e),
        };
        match targets {
            Ok(mut targets) => {
                self.config
                    .backchannel_logout
                    .send(std::mem::take(&mut targets.backchannel));
                targets
            }
            Err(e) => {
                tracing::warn!(error = %e, "backchannel logout not sent");
                LogoutTargets::default()
            }
        }
    }

    fn logout_targets(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        user_id: &crate::core::UserId,
    ) -> Result<LogoutTargets, IdentityError> {
        let sfam_prefix = keys::encode_session_grant_family_prefix(session_id);
        let sfam_end = keys::prefix_end(&sfam_prefix);

        let mut targets = LogoutTargets::default();

        if let Ok(entries) = self.storage.scan(realm_id, &sfam_prefix, &sfam_end) {
            let signing_key = self.get_or_load_realm_signing_key(realm_id)?;
            let issuer = self.realm_issuer_url(realm_id);
            let now = self.clock.now();
            let iat = now.as_micros() / 1_000_000;

            let mut seen_client_ids = std::collections::HashSet::new();

            for entry in &entries {
                let family_id = match std::str::from_utf8(&entry.key[sfam_prefix.len()..]) {
                    Ok(s) if !s.is_empty() => s,
                    _ => continue,
                };

                let family_key = keys::encode_grant_family(family_id);
                let fam = match self.storage.get(realm_id, &family_key) {
                    Ok(Some(bytes)) => match serde_json::from_slice::<StoredGrantFamily>(&bytes) {
                        Ok(f) => f,
                        Err(_) => continue,
                    },
                    _ => continue,
                };

                let Some(client_id) = fam.client_id else {
                    continue;
                };

                if !seen_client_ids.insert(client_id.clone()) {
                    continue;
                }

                let client_key = keys::encode_oauth_client(&client_id);
                let client = match self.storage.get(realm_id, &client_key) {
                    Ok(Some(bytes)) => match serde_json::from_slice::<OAuthClient>(&bytes) {
                        Ok(c) => c,
                        Err(_) => continue,
                    },
                    _ => continue,
                };

                if let Some(bcl_uri) = client
                    .backchannel_logout_uri()
                    .filter(|u| validation::is_allowed_backchannel_logout_uri(u))
                {
                    let jti = uuid::Uuid::new_v4().to_string();
                    let logout_claims = LogoutTokenClaims::new(
                        issuer.clone(),
                        user_id.to_string(),
                        Audience::single(issued_client_id(&client_id)),
                        session_id.to_string(),
                        jti,
                        iat,
                    );
                    let signed = self
                        .id_token_signer(
                            realm_id,
                            Some(&client),
                            std::sync::Arc::clone(&signing_key),
                        )
                        .and_then(|signer| signer.sign_logout(&logout_claims));
                    match signed {
                        Ok(logout_token) => targets.backchannel.push(BackchannelTarget {
                            uri: bcl_uri.to_string(),
                            logout_token,
                        }),
                        Err(e) => {
                            tracing::error!(
                                client_id = %client_id,
                                error = %e,
                                "client not told of a logout: its logout token could not be signed"
                            );
                            targets.not_told.push(client_id.clone());
                        }
                    }
                }

                if let Some(fcl_uri) = client
                    .frontchannel_logout_uri()
                    .filter(|u| validation::is_allowed_frontchannel_logout_uri(u))
                {
                    targets.frontchannel.push(FrontchannelTarget {
                        issuer: issuer.clone(),
                        uri: fcl_uri.to_string(),
                        session_id: session_id.clone(),
                        client_id: client_id.clone(),
                    });
                }
            }
        }
        Ok(targets)
    }

    fn post_logout_redirect(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
        hint_client: Option<&ClientId>,
    ) -> Option<String> {
        request.post_logout_redirect_uri.as_ref().and_then(|uri| {
            let Some(cid) = request.client_id.as_ref().or(hint_client) else {
                tracing::debug!("end_session: no client named; post-logout redirect dropped");
                return None;
            };
            let registered = matches!(
                self.storage.get(realm_id, &keys::encode_oauth_client(cid)),
                Ok(Some(bytes)) if serde_json::from_slice::<OAuthClient>(&bytes)
                    .is_ok_and(|c| c.post_logout_redirect_uris().contains(uri))
            );
            if !registered {
                tracing::debug!("end_session: post-logout redirect not registered; dropped");
            }
            registered.then(|| uri.clone())
        })
    }
}

impl OidcEndpointEngine for EmbeddedIdentityEngine {
    fn oidc_discovery(&self) -> OidcDiscoveryDocument {
        Self::build_discovery_document(&self.config.oidc.issuer)
    }

    fn realm_oidc_discovery(
        &self,
        realm_id: &RealmId,
    ) -> Result<OidcDiscoveryDocument, IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        let issuer = format!("{}/realms/{}", self.config.oidc.issuer, realm.name());
        let mut discovery = Self::build_discovery_document(&issuer);
        discovery.client_id_metadata_document_supported =
            realm.config().client_id_metadata_documents;
        Ok(discovery)
    }

    fn live_token_authority(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        org_id: Option<&crate::core::OrganizationId>,
        narrow_scope: Option<&str>,
    ) -> Result<crate::identity::oidc::LiveTokenAuthority, IdentityError> {
        use crate::identity::oidc::LiveTokenAuthority;

        let Some((user, issued_to, mut resolved)) = self.token_grant(realm_id, claims, org_id)?
        else {
            return Ok(LiveTokenAuthority::default());
        };
        if let Some(app) = &issued_to {
            if !self.keep_what_was_agreed(realm_id, claims, &user, app, org_id, &mut resolved)? {
                return Ok(LiveTokenAuthority::default());
            }
        }
        let sentinel = OAuthClient::new(
            ClientId::generate(),
            "session".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let client = issued_to.as_ref().unwrap_or(&sentinel);
        if let Some(narrow) = narrow_scope {
            let admitted: BTreeSet<crate::rbac::Permission> = self
                .rbac
                .resolve_permissions(user.id(), realm_id, org_id, Some(narrow))
                .map_err(resolution_error)?
                .permissions
                .into_iter()
                .collect();
            resolved
                .permissions
                .retain(|p| p.is_tool_deny() || admitted.contains(p));
        }
        let granted_scopes: BTreeSet<String> = resolved.granted_scopes.iter().cloned().collect();
        let (mut roles, mut groups, mut permissions, _custom) = self.apply_claim_profile(
            realm_id,
            &user,
            client,
            &resolved,
            &granted_scopes,
            claims.oid.as_deref(),
            ClaimTarget::AccessToken,
        );

        if claims.act.is_some() {
            permissions = permissions_of_both(
                &permissions,
                &claims.permissions,
                &self.tool_groups(realm_id)?,
            );
            roles.clear();
            groups.clear();
        }

        Ok(LiveTokenAuthority {
            roles,
            groups,
            permissions,
        })
    }

    fn userinfo(
        &self,
        realm_id: &RealmId,
        access_token: &str,
    ) -> Result<crate::identity::oidc::UserInfoResponse, IdentityError> {
        let claims = self.validate_token(realm_id, access_token)?;
        self.active_agent_of_token(realm_id, &claims)
            .map_err(|e| match e {
                IdentityError::AgentRevoked | IdentityError::AgentNotFound => {
                    IdentityError::InvalidToken
                }
                e => e,
            })?;

        if claims.token_type != "access" {
            return Err(IdentityError::InvalidToken);
        }

        let user_id = Self::parse_user_id_claim(&claims)?;

        let user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let scope_set: BTreeSet<String> = claims
            .scope
            .as_deref()
            .unwrap_or("openid")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let client = self.userinfo_client(realm_id, &claims)?;
        let empty_client = OAuthClient::new(
            ClientId::generate(),
            "userinfo".to_string(),
            Vec::new(),
            self.clock.now(),
        );
        let mut resolved = self
            .rbac
            .resolve_permissions(&user_id, realm_id, None, None)
            .map_err(|e| match e {
                RbacError::TokenSizeExceeded {
                    limit,
                    limit_value,
                    actual,
                } => IdentityError::TokenTooLarge {
                    limit: format!("userinfo_{limit}"),
                    limit_value,
                    actual,
                },
                e => IdentityError::Internal {
                    reason: format!("rbac resolve failed: {e}"),
                },
            })?;
        self.remove_what_denies_cover(
            realm_id,
            &user_id,
            claims.oid.as_deref().and_then(parse_org_claim).as_ref(),
            &mut resolved,
        )?;
        let (_roles, _groups, _permissions, mut custom) = self.apply_claim_profile(
            realm_id,
            &user,
            client.as_ref().unwrap_or(&empty_client),
            &resolved,
            &scope_set,
            claims.oid.as_deref(),
            ClaimTarget::UserInfo,
        );

        let email = custom.text("email").map(str::to_string);
        let name = custom.text("name").map(str::to_string);
        custom.retain(|key| key != "email" && key != "name");
        let email_verified = email
            .as_deref()
            .map(|email| user.email_verified() && email == user.email());
        Ok(crate::identity::oidc::UserInfoResponse {
            sub: claims.sub.clone(),
            email,
            email_verified,
            name,
            custom,
        })
    }

    fn id_token_subject(
        &self,
        realm_id: &RealmId,
        id_token: &str,
    ) -> Result<UserId, IdentityError> {
        let claims = self.verify_realm_issued_id_token(realm_id, id_token)?;
        if claims.token_type != crate::identity::tokens::ID_TOKEN_TYPE {
            return Err(IdentityError::InvalidToken);
        }
        Self::parse_user_id_claim(&claims)
    }

    fn initiate_logout(
        &self,
        realm_id: &RealmId,
        request: &RpLogoutRequest,
    ) -> Result<RpLogoutResult, IdentityError> {
        let (session_id, user_id, hint_client) = self.logout_subject(realm_id, request)?;

        let mut told = self.logout_targets(realm_id, &session_id, &user_id)?;
        let others = self.revoke_logout_sessions(realm_id, &session_id)?;
        told.frontchannel.extend(others.frontchannel);
        told.not_told.extend(others.not_told);

        let post_logout_redirect_uri =
            self.post_logout_redirect(realm_id, request, hint_client.as_ref());

        Ok(RpLogoutResult {
            issuer: self.realm_issuer_url(realm_id),
            user_id,
            session_id,
            frontchannel_targets: told.frontchannel,
            clients_not_told: told.not_told,
            post_logout_redirect_uri,
            state: request.state.clone(),
        })
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "authorization_code",
        )
    )]
    fn exchange_authorization_code(
        &self,
        realm_id: &RealmId,
        request: &TokenExchangeRequest,
    ) -> Result<OidcTokenResponse, IdentityError> {
        self.exchange_code_for_tokens(realm_id, request)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "client_credentials",
        )
    )]
    fn client_credentials_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::ClientCredentialsRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.issue_client_credentials_token(realm_id, request)
    }

    #[tracing::instrument(
        level = "info",
        skip(self, request),
        fields(
            hearth_realm_id = %realm_id,
            hearth_oauth_client_id = %request.client_id,
            hearth_oauth_grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer",
        )
    )]
    fn jwt_bearer_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::JwtBearerRequest,
    ) -> Result<crate::identity::oidc::ClientCredentialsResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.issue_jwt_bearer_token(realm_id, request)
    }

    fn revoke_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenRevocationRequest,
    ) -> Result<bool, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_presented_token(realm_id, request)
    }

    fn introspect_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::TokenIntrospectionRequest,
    ) -> Result<crate::identity::oidc::IntrospectionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::IntrospectionResponse::inactive());
        }
        self.introspect_presented_token(realm_id, request)
    }

    fn decide_token_permission(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::oidc::DecidePermissionRequest,
    ) -> Result<crate::identity::oidc::DecidePermissionResponse, IdentityError> {
        self.require_serving_reads()?;
        if self.require_active_realm(realm_id).is_err() {
            return Ok(crate::identity::oidc::DecidePermissionResponse { allowed: false });
        }
        Ok(self.decide_permission_for_token(realm_id, request))
    }

    fn tool_access(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        tool: &str,
    ) -> Result<ToolAccessDecision, IdentityError> {
        let org_id =
            self.active_org_context(realm_id, claims.oid.as_deref().and_then(parse_org_claim));
        let live = self.live_token_authority(realm_id, claims, org_id.as_ref(), None)?;
        let groups = self.tool_groups(realm_id)?;
        let permissions = permissions_of_both(&claims.permissions, &live.permissions, &groups);
        Ok(evaluate_tool_access(&permissions, tool, &groups))
    }
}

#[cfg(test)]
mod logout_hint_tests {
    use super::*;

    fn hint(aud: &serde_json::Value, azp: Option<&str>) -> TokenClaims {
        let mut claims = serde_json::json!({
            "sub": "user", "iss": "https://hearth.test", "aud": aud, "exp": 0, "iat": 0,
            "sid": "session", "tid": "realm", "token_type": "id",
        });
        if let Some(azp) = azp {
            claims["azp"] = azp.into();
        }
        serde_json::from_value(claims).expect("token claims")
    }

    #[test]
    fn the_hint_names_its_client() {
        let client = ClientId::generate();
        let id = issued_client_id(&client);
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(&id.clone().into(), Some(&id))),
            Some(client.clone()),
            "azp names the client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(&id.clone().into(), None)),
            Some(client.clone()),
            "without azp, a single aud names the client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(&serde_json::json!([id]), None)),
            Some(client),
            "a one-value aud array names the client too"
        );
    }

    #[test]
    fn an_ambiguous_hint_names_no_client() {
        let a = issued_client_id(&ClientId::generate());
        let b = issued_client_id(&ClientId::generate());
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(&serde_json::json!([a, b]), None)),
            None,
            "several audiences and no azp name no client"
        );
        assert_eq!(
            EmbeddedIdentityEngine::logout_hint_client(&hint(&"hearth".into(), None)),
            None,
            "an aud that is not a client ID names no client"
        );
    }
}
