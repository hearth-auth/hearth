use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::core::{AgentId, RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::tokens::{self, TokenClaims};
use crate::identity::types::RealmStatus;

use super::{control, EmbeddedIdentityEngine, StackKeyBuf};

pub(super) const CLOCK_SKEW_SECS: i64 = 60;

pub(super) const CLIENT_TOKEN_CUTOFF_PREFIX: &str = "client-cutoff:";
pub(super) const CLIENT_CUTOFF_KEPT_SECS: i64 = 86_400;

pub(super) const AGENT_CUT_OFF_PREFIX: &str = "agent-cutoff:";

const AGENT_CUT_OFF_KEEP_SECS: i64 = 86_400;

pub(super) fn agent_cut_off_value(cut_off_at: i64) -> i64 {
    cut_off_at.saturating_add(AGENT_CUT_OFF_KEEP_SECS)
}

pub(super) fn agent_cut_off_at(value: i64) -> i64 {
    value.saturating_sub(AGENT_CUT_OFF_KEEP_SECS)
}

fn agent_cut_off_until(value: i64) -> i64 {
    agent_cut_off_at(value).saturating_add(CLOCK_SKEW_SECS)
}

pub(super) const AUDIENCE_TOKEN_CUTOFF_PREFIX: &str = "aud-cutoff:";

pub(super) const AUDIENCE_CUTOFF_HASH_HEX_LEN: usize = 32;

pub(super) fn audience_cutoff_hash_hex(aud: &str, out: &mut [u8; AUDIENCE_CUTOFF_HASH_HEX_LEN]) {
    use sha2::Digest as _;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha2::Sha256::digest(aud.as_bytes());
    let (pairs, _) = out.as_chunks_mut::<2>();
    for (pair, byte) in pairs.iter_mut().zip(digest.iter()) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn insert_revoked_jti_cache(&self, realm_id: &RealmId, jti: &str, exp_secs: i64) {
        self.publish_control(Some(control::ControlOp::RevokeJti {
            key: control::revoked_jti_cache_key(realm_id, jti),
            exp: exp_secs,
        }));
    }

    pub(crate) fn token_cache_hash(token: &str) -> Option<[u8; 32]> {
        let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
        digest.as_ref().try_into().ok()
    }

    pub(super) fn token_claims_cache_insert(
        &self,
        key: [u8; 32],
        claims: &Arc<TokenClaims>,
        gen_at_verify: u64,
    ) {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let gen = &self.token_claims_cache_gen;
        self.token_claims_cache.insert(key, claims, now_secs, || {
            gen.load(Ordering::Acquire) == gen_at_verify
        });
    }

    pub(super) fn verify_token_signature_for_realm(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<TokenClaims, IdentityError> {
        self.verify_token_signature_for_realm_detailed(realm_id, token)
            .map(|(claims, _)| claims)
    }

    pub(super) fn verify_token_signature_for_realm_detailed(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<(TokenClaims, bool), IdentityError> {
        self.sync_realm_key_epoch(realm_id);
        self.sync_control_epoch();
        let realm_key = self.get_or_load_realm_signing_key(realm_id)?;
        match tokens::verify_token_signature(token, realm_key.public_key_bytes()) {
            Ok(claims) => Ok((claims, false)),
            Err(active_err) => {
                let now_secs = self.clock.now().as_unix_secs();
                let retiring = self.get_or_load_realm_retiring_keys(realm_id);
                for entry in retiring.iter() {
                    if entry.deadline_secs <= now_secs {
                        continue;
                    }
                    if let Ok(claims) =
                        tokens::verify_token_signature(token, entry.key.public_key_bytes())
                    {
                        return Ok((claims, true));
                    }
                }
                Err(active_err)
            }
        }
    }

    pub(super) fn flush_token_claims_cache(&self) {
        self.token_claims_cache_gen.fetch_add(1, Ordering::AcqRel);
        self.token_claims_cache.clear();
    }

    pub(super) fn token_claims_cache_generation(&self) -> u64 {
        self.token_claims_cache_gen.load(Ordering::Acquire)
    }

    pub(super) fn parse_session_id_claim(
        claims: &TokenClaims,
    ) -> Result<Option<SessionId>, IdentityError> {
        if claims.sid == "none" {
            return Ok(None);
        }

        claims
            .sid
            .parse::<SessionId>()
            .map(Some)
            .map_err(|_| IdentityError::InvalidToken)
    }

    pub(super) fn parse_user_id_claim(claims: &TokenClaims) -> Result<UserId, IdentityError> {
        match crate::core::TokenSubject::parse(&claims.sub) {
            Some(crate::core::TokenSubject::User(user_id)) => Ok(user_id),
            _ => Err(IdentityError::InvalidToken),
        }
    }

    pub(super) fn check_token_apart_from_session(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        if let Some(act) = &claims.act {
            let ceiling = usize::from(self.config.max_act_chain_depth);
            if act.depth_up_to(ceiling) > ceiling {
                return Err(IdentityError::InvalidToken);
            }
        }

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if now_secs >= claims.exp {
            return Err(IdentityError::TokenExpired);
        }
        let from_the_future = claims.iat > now_secs + CLOCK_SKEW_SECS
            || claims
                .nbf
                .is_some_and(|nbf| now_secs < nbf - CLOCK_SKEW_SECS);
        if from_the_future || claims.iat > claims.exp {
            return Err(IdentityError::InvalidToken);
        }

        if claims.tid.parse::<RealmId>().ok().as_ref() != Some(realm_id) {
            return Err(IdentityError::InvalidToken);
        }
        if self
            .realm_status_cache
            .load()
            .get(realm_id)
            .is_some_and(|status| *status != RealmStatus::Active)
        {
            return Err(IdentityError::RealmSuspended);
        }

        if claims
            .cnf
            .as_ref()
            .is_some_and(|cnf| self.blocked_dpop_jkt_cache.contains_key(cnf.jkt.as_str()))
        {
            return Err(IdentityError::DPopJktBlocked);
        }

        Ok(())
    }

    pub(super) fn token_is_revoked(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        self.is_audience_cut_off(realm_id, claims)
            || self.is_token_jti_revoked(realm_id, claims)
            || self.is_client_cut_off(realm_id, claims)
            || self.acting_agent_is_cut_off(realm_id, claims)
    }

    pub(super) fn agent_token_is_cut_off(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        issued_at: i64,
    ) -> bool {
        self.agent_cut_off_value_of(realm_id, agent_id)
            .is_some_and(|value| issued_at <= agent_cut_off_until(value))
    }

    pub(super) fn refuse_agent_not_ready(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let value = self.agent_cut_off_value_of(realm_id, agent_id);
        match value.map(|value| agent_cut_off_until(value).saturating_sub(now_secs)) {
            Some(left) if left >= 0 => Err(IdentityError::AgentNotReady {
                retry_after: std::time::Duration::from_secs(left.unsigned_abs().saturating_add(1)),
            }),
            _ => Ok(()),
        }
    }

    fn agent_cut_off_value_of(&self, realm_id: &RealmId, agent_id: &AgentId) -> Option<i64> {
        use std::fmt::Write as _;
        let agent = agent_id.as_uuid();
        let mut key = StackKeyBuf::new();
        if write!(key, "{}:{AGENT_CUT_OFF_PREFIX}{agent}", realm_id.as_uuid()).is_ok() {
            if let Some(k) = key.as_str() {
                return self.revoked_jti_cache.get(k);
            }
        }
        self.revoked_jti_cache
            .get(format!("{}:{AGENT_CUT_OFF_PREFIX}{agent}", realm_id.as_uuid()).as_str())
    }

    pub(super) fn check_token_alive(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<(), IdentityError> {
        self.check_token_apart_from_session(realm_id, claims)?;
        if self.token_is_revoked(realm_id, claims) {
            return Err(IdentityError::InvalidToken);
        }
        let Some(session_id) = Self::parse_session_id_claim(claims)? else {
            return Ok(());
        };
        let session = self
            .get_session_arc(realm_id, &session_id)?
            .ok_or(IdentityError::InvalidToken)?;
        if session.user_id() != &Self::parse_user_id_claim(claims)? {
            return Err(IdentityError::InvalidToken);
        }
        Ok(())
    }

    fn is_client_cut_off(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        [
            claims.sub.strip_prefix("client_"),
            claims.client_id(),
            claims.act.as_ref().map(|act| act.sub.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter_map(|client| uuid::Uuid::parse_str(client).ok())
        .any(|client| self.is_client_uuid_cut_off(realm_id, client, claims.iat))
    }

    pub(super) fn is_client_uuid_cut_off(
        &self,
        realm_id: &RealmId,
        client: uuid::Uuid,
        iat: i64,
    ) -> bool {
        use std::fmt::Write as _;
        let mut key = StackKeyBuf::new();
        let written = write!(
            key,
            "{}:{CLIENT_TOKEN_CUTOFF_PREFIX}{client}",
            realm_id.as_uuid()
        );
        match (written, key.as_str()) {
            (Ok(()), Some(key)) => self
                .revoked_jti_cache
                .get(key)
                .is_some_and(|kept_until| iat <= kept_until - CLIENT_CUTOFF_KEPT_SECS),
            _ => true,
        }
    }

    pub(super) fn is_audience_cut_off(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        match &claims.aud {
            crate::identity::tokens::Audience::Single(aud) => {
                self.is_audience_value_cut_off(realm_id, aud, claims.exp)
            }
            crate::identity::tokens::Audience::Multi(list) => list
                .iter()
                .any(|aud| self.is_audience_value_cut_off(realm_id, aud, claims.exp)),
        }
    }

    pub(super) fn is_audience_value_cut_off(
        &self,
        realm_id: &RealmId,
        aud: &str,
        exp: i64,
    ) -> bool {
        use std::fmt::Write as _;
        if aud == self.config.token.audience {
            return false;
        }
        let mut hex = [0u8; AUDIENCE_CUTOFF_HASH_HEX_LEN];
        audience_cutoff_hash_hex(aud, &mut hex);
        let Ok(hex) = std::str::from_utf8(&hex) else {
            return true;
        };
        let mut key = StackKeyBuf::new();
        match write!(
            key,
            "{}:{AUDIENCE_TOKEN_CUTOFF_PREFIX}{hex}",
            realm_id.as_uuid()
        ) {
            Ok(()) => key.as_str().is_none_or(|k| {
                self.revoked_jti_cache
                    .get(k)
                    .is_some_and(|cutoff| exp <= cutoff)
            }),
            Err(_) => true,
        }
    }

    pub(super) fn is_token_jti_revoked(&self, realm_id: &RealmId, claims: &TokenClaims) -> bool {
        let Some(ref jti) = claims.jti else {
            return false;
        };
        use std::fmt::Write as _;
        let mut key = StackKeyBuf::new();
        if write!(key, "{}:{}", realm_id.as_uuid(), jti).is_ok() {
            if let Some(k) = key.as_str() {
                return self.revoked_jti_cache.contains_key(k);
            }
        }
        let heap_key = format!("{}:{}", realm_id.as_uuid(), jti);
        self.revoked_jti_cache.contains_key(heap_key.as_str())
    }

    pub(super) fn check_and_consume_jwt_bearer_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        assertion_exp: i64,
    ) -> Result<(), IdentityError> {
        let jti_key = keys::encode_jwt_bearer_jti(jti);
        let lock = self.jwt_bearer_jti_lock(realm_id);
        let _guard = lock.hold();

        if self
            .storage
            .put_if_absent(realm_id, &jti_key, &assertion_exp.to_be_bytes())
            .map_err(Self::storage_err)?
        {
            return Ok(());
        }
        if let Some(stored) = self
            .storage
            .get(realm_id, &jti_key)
            .map_err(Self::storage_err)?
        {
            let bytes: [u8; 8] =
                stored
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::Internal {
                        reason: format!("JTI entry has unexpected length {}", stored.len()),
                    })?;
            let stored_exp = i64::from_be_bytes(bytes);
            let now_secs = self.clock.now().as_micros() / 1_000_000;
            if now_secs <= stored_exp.saturating_add(CLOCK_SKEW_SECS) {
                return Err(IdentityError::JwtBearerAssertionInvalid {
                    reason: "assertion jti has already been used (replay)".to_string(),
                });
            }
        }
        self.storage
            .put(realm_id, &jti_key, &assertion_exp.to_be_bytes())
            .map_err(Self::storage_err)?;
        Ok(())
    }
}
