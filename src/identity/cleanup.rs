use crate::cluster::CLOCK_OFFSET_LIMIT_MICROS;
use crate::core::{Clock, RealmId, Timestamp};
use crate::identity::engine::StoredEmailReservation;
use crate::identity::federation::saml::SAML_STATE_TTL_SECS;
use crate::identity::keys;
use crate::identity::magic_link::{NewestMagicLink, StoredMagicLink, UNDATED_LINK_KEPT_MICROS};
use crate::identity::oidc::{
    StoredDeviceCode, StoredGrantFamily, StoredPushedAuthorizationRequest,
};
use crate::identity::types::session::decode_session_record;
use crate::identity::types::{PendingAuthorizationRequest, Session};
use crate::storage::StorageEngine;

mod ended;
mod over;
mod sweep_groups;

pub(in crate::identity) use ended::transaction_id_is_free;
pub(in crate::identity) use over::{sweep_password_links, sweep_rate_trackers};

#[derive(Debug, Clone)]
pub struct CleanupConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub max_per_type: usize,
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 300,
            max_per_type: 10_000,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CleanupStats {
    pub auth_codes_deleted: u64,
    pub device_codes_deleted: u64,
    pub pending_tickets_deleted: u64,
    pub grant_families_deleted: u64,
    pub par_requests_deleted: u64,
    pub magic_links_deleted: u64,
    pub jar_jtis_deleted: u64,
    pub dpop_jtis_deleted: u64,
    pub actor_jtis_deleted: u64,
    pub client_assertion_jtis_deleted: u64,
    pub saml_states_deleted: u64,
    pub federation_states_deleted: u64,
    pub email_reservations_deleted: u64,
    pub saml_assertions_deleted: u64,
    pub oidc_nonces_deleted: u64,
    pub consumed_markers_deleted: u64,
    pub revoked_jtis_deleted: u64,
    pub session_family_rows_deleted: u64,
    pub session_parent_rows_deleted: u64,
    pub delegation_parent_rows_deleted: u64,
    pub aat_records_deleted: u64,
    pub sessions_evicted: u64,
    pub sessions_deleted: u64,
    pub rate_trackers_pruned: u64,
    pub address_links_deleted: u64,
    pub password_links_deleted: u64,
    pub mail_codes_deleted: u64,
    pub mfa_nonces_deleted: u64,
    pub slug_reservations_deleted: u64,
    pub delegation_grants_deleted: u64,
    pub aat_revocations_deleted: u64,
    pub legacy_assertion_jtis_deleted: u64,
    pub approval_records_deleted: u64,
    pub invitations_deleted: u64,
    pub webhook_deliveries_deleted: u64,
    pub repeat_marks_deleted: u64,
    pub transaction_ids_deleted: u64,
    pub retired_keys_deleted: u64,
    pub errors: u64,
    pub unfinished: Vec<&'static str>,
}

impl CleanupStats {
    pub fn total_deleted(&self) -> u64 {
        self.auth_codes_deleted
            + self.device_codes_deleted
            + self.pending_tickets_deleted
            + self.grant_families_deleted
            + self.par_requests_deleted
            + self.magic_links_deleted
            + self.jar_jtis_deleted
            + self.dpop_jtis_deleted
            + self.actor_jtis_deleted
            + self.client_assertion_jtis_deleted
            + self.saml_states_deleted
            + self.federation_states_deleted
            + self.email_reservations_deleted
            + self.saml_assertions_deleted
            + self.oidc_nonces_deleted
            + self.consumed_markers_deleted
            + self.revoked_jtis_deleted
            + self.session_family_rows_deleted
            + self.session_parent_rows_deleted
            + self.delegation_parent_rows_deleted
            + self.aat_records_deleted
            + self.rate_trackers_pruned
            + self.sessions_evicted
            + self.sessions_deleted
            + self.address_links_deleted
            + self.password_links_deleted
            + self.mail_codes_deleted
            + self.mfa_nonces_deleted
            + self.slug_reservations_deleted
            + self.delegation_grants_deleted
            + self.aat_revocations_deleted
            + self.legacy_assertion_jtis_deleted
            + self.approval_records_deleted
            + self.invitations_deleted
            + self.webhook_deliveries_deleted
            + self.repeat_marks_deleted
            + self.transaction_ids_deleted
            + self.retired_keys_deleted
    }
}

pub(in crate::identity) struct Tally {
    pub(in crate::identity) limit: usize,
    pub(in crate::identity) only: Vec<&'static str>,
    pub(in crate::identity) errors: u64,
    pub(in crate::identity) unfinished: Vec<&'static str>,
}

impl Tally {
    pub(in crate::identity) fn new(config: &CleanupConfig, only: &[&'static str]) -> Self {
        Self {
            limit: config.max_per_type,
            only: only.to_vec(),
            errors: 0,
            unfinished: Vec::new(),
        }
    }
}

pub(in crate::identity) fn record<E: std::fmt::Display>(
    realm_id: &RealmId,
    slot: &mut u64,
    tally: &mut Tally,
    what: &'static str,
    sweep: impl FnOnce(usize) -> Result<u64, E>,
) {
    if !tally.only.is_empty() && !tally.only.contains(&what) {
        return;
    }
    match sweep(tally.limit) {
        Ok(n) => {
            *slot += n;
            if usize::try_from(n).is_ok_and(|n| n >= tally.limit.max(1)) {
                tally.unfinished.push(what);
            }
        }
        Err(e) => {
            tally.errors += 1;
            tracing::warn!(
                realm = %realm_id,
                error = %e,
                sweep = what,
                "cleanup: sweep failed"
            );
        }
    }
}

pub(crate) fn sweep_expired(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    clock: &dyn Clock,
    config: &CleanupConfig,
    only: &[&'static str],
) -> CleanupStats {
    let mut stats = CleanupStats::default();
    let now = clock.now().add_micros(-EXPIRY_MARGIN_MICROS);
    let mut tally = Tally::new(config, only);

    sweep_groups::sweep_short_lived_grants(realm_id, storage, now, &mut stats, &mut tally);

    sweep_groups::sweep_ended_records(realm_id, storage, now, &mut stats, &mut tally);

    let now_secs = now.as_micros() / 1_000_000;
    sweep_groups::sweep_replay_sentinels(realm_id, storage, now_secs, &mut stats, &mut tally);

    sweep_groups::sweep_session_rows(realm_id, storage, now, &mut stats, &mut tally);

    stats.errors = tally.errors;
    stats.unfinished = tally.unfinished;
    stats
}

pub(in crate::identity) const EXPIRY_MARGIN_MICROS: i64 = CLOCK_OFFSET_LIMIT_MICROS + 1_000_000;

const SWEEP_CHUNK: usize = 512;

fn sweep_prefix<T, D>(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    limit: usize,
    mut select: impl FnMut(&[u8], &[u8]) -> Result<Option<T>, crate::storage::StorageError>,
    mut delete: D,
) -> Result<u64, crate::storage::StorageError>
where
    D: FnMut(&[u8], T, &mut Vec<Vec<u8>>) -> Result<bool, crate::storage::StorageError>,
{
    let end = keys::prefix_end(prefix);
    let mut start = prefix.to_vec();
    let mut deleted: u64 = 0;
    loop {
        let chunk = limit
            .saturating_sub(usize::try_from(deleted).unwrap_or(usize::MAX))
            .min(SWEEP_CHUNK);
        if chunk == 0 {
            return Ok(deleted);
        }

        let mut picked: Vec<(Vec<u8>, T)> = Vec::new();
        let mut failure = None;
        storage.visit_entries(realm_id, &start, &end, &mut |key, value| {
            match select(key, value) {
                Ok(Some(item)) => {
                    picked.push((key.to_vec(), item));
                    if picked.len() >= chunk {
                        return std::ops::ControlFlow::Break(());
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    failure = Some(e);
                    return std::ops::ControlFlow::Break(());
                }
            }
            std::ops::ControlFlow::Continue(())
        })?;

        let full = picked.len() >= chunk;
        let resume = picked.last().map(|(key, _)| {
            let mut next = key.clone();
            next.push(0);
            next
        });
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(picked.len());
        let mut removed: u64 = 0;
        for (key, item) in picked {
            match delete(&key, item, &mut batch) {
                Ok(true) => removed += 1,
                Ok(false) => {}
                Err(e) => {
                    failure = failure.or(Some(e));
                    break;
                }
            }
        }
        if !batch.is_empty() {
            storage.write_batch(realm_id, &[], &batch)?;
        }
        deleted += removed;
        if let Some(e) = failure {
            return Err(e);
        }
        match resume {
            Some(next) if full => start = next,
            _ => return Ok(deleted),
        }
    }
}

fn delete_row(key: &[u8], batch: &mut Vec<Vec<u8>>) -> bool {
    batch.push(key.to_vec());
    true
}

fn sweep_le_expiring(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |_, value| {
            Ok(<[u8; 8]>::try_from(value)
                .ok()
                .filter(|bytes| i64::from_le_bytes(*bytes) <= now_secs)
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

fn sweep_auth_codes(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    #[derive(serde::Deserialize)]
    struct Expiry {
        expires_at: Timestamp,
    }

    sweep_prefix(
        realm_id,
        storage,
        &keys::oauth_code_scan_prefix(),
        max_per_type,
        |_, value| {
            let exp: Expiry = serde_json::from_slice(value).map_err(|e| {
                crate::storage::StorageError::DeserializationFailed {
                    reason: format!("cleanup: failed to deserialize auth code: {e}"),
                }
            })?;
            Ok((now >= exp.expires_at).then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

fn sweep_device_codes(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::device_code_scan_prefix(),
        max_per_type,
        |_, value| {
            let stored: StoredDeviceCode = serde_json::from_slice(value).map_err(|e| {
                crate::storage::StorageError::DeserializationFailed {
                    reason: format!("cleanup: failed to deserialize device code: {e}"),
                }
            })?;
            Ok((now >= stored.expires_at).then_some(stored.user_code))
        },
        |key, user_code, batch| {
            batch.push(key.to_vec());
            batch.push(keys::encode_user_code(&user_code));
            Ok(true)
        },
    )
}

fn sweep_pending_tickets(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::oauth_pending_auth_scan_prefix(),
        max_per_type,
        |_, value| {
            let ticket: PendingAuthorizationRequest =
                serde_json::from_slice(value).map_err(|e| {
                    crate::storage::StorageError::DeserializationFailed {
                        reason: format!("cleanup: failed to deserialize pending ticket: {e}"),
                    }
                })?;
            Ok((now >= ticket.expires_at).then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

fn sweep_grant_families(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::grant_family_scan_prefix(),
        max_per_type,
        |_, value| {
            let family: StoredGrantFamily = serde_json::from_slice(value).map_err(|e| {
                crate::storage::StorageError::DeserializationFailed {
                    reason: format!("cleanup: failed to deserialize grant family: {e}"),
                }
            })?;
            Ok((now >= family.expires_at).then_some(family.family_id))
        },
        |key, family_id, batch| {
            batch.push(key.to_vec());
            batch.push(keys::encode_grant_family_revoked(&family_id));
            Ok(true)
        },
    )
}

fn sweep_par_requests(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::par_scan_prefix(),
        max_per_type,
        |_, value| {
            let par: StoredPushedAuthorizationRequest =
                serde_json::from_slice(value).map_err(|e| {
                    crate::storage::StorageError::DeserializationFailed {
                        reason: format!("cleanup: failed to deserialize PAR request: {e}"),
                    }
                })?;
            Ok((now >= par.expires_at).then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(crate) fn sweep_jar_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::jar_jti_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_dpop_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::dpop_jti_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_actor_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::actor_jti_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_delegation_parent_index(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::delegation_grant_parent_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_aat_records(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    #[derive(serde::Deserialize)]
    struct Expiry {
        exp: i64,
    }
    sweep_prefix(
        realm_id,
        storage,
        &keys::aat_record_scan_prefix(),
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<Expiry>(value)
                .ok()
                .filter(|Expiry { exp }| *exp <= now_secs)
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(crate) fn sweep_client_assertion_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::client_assertion_jti_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_magic_links(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    let links = sweep_prefix(
        realm_id,
        storage,
        &keys::magic_link_token_scan_prefix(),
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<StoredMagicLink>(value)
                .ok()
                .filter(|link| {
                    link.expires_at_micros.unwrap_or_else(|| {
                        link.created_at_micros
                            .saturating_add(UNDATED_LINK_KEPT_MICROS)
                    }) < now.as_micros()
                })
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )?;
    let newest = sweep_prefix(
        realm_id,
        storage,
        &keys::newest_magic_link_scan_prefix(),
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<NewestMagicLink>(value)
                .ok()
                .filter(|newest| newest.expires_at_micros < now.as_micros())
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )?;
    Ok(links + newest)
}

pub(crate) fn sweep_saml_states(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::saml_state_scan_prefix(),
        max_per_type,
        |_, value| {
            let Ok(bag) =
                serde_json::from_slice::<crate::identity::federation::saml::SamlStateBag>(value)
            else {
                return Ok(None);
            };
            let created_secs = bag.created_at.as_micros() / 1_000_000;
            Ok((now_secs.saturating_sub(created_secs) > SAML_STATE_TTL_SECS).then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(crate) fn sweep_federation_states(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    #[derive(serde::Deserialize)]
    struct Expiry {
        expires_at: Timestamp,
    }

    let mut deleted = 0;
    for prefix in [
        keys::fed_state_scan_prefix(),
        keys::fed_confirm_scan_prefix(),
    ] {
        deleted += sweep_prefix(
            realm_id,
            storage,
            &prefix,
            max_per_type,
            |_, value| {
                Ok(serde_json::from_slice::<Expiry>(value)
                    .ok()
                    .filter(|row| row.expires_at < now)
                    .map(|_| ()))
            },
            |key, (), batch| Ok(delete_row(key, batch)),
        )?;
    }
    Ok(deleted)
}

fn sweep_email_reservations(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    over::sweep_unchanged_rows_over(
        realm_id,
        storage,
        &keys::email_reserved_scan_prefix(),
        max_per_type,
        |row: &StoredEmailReservation| row.user_id.is_none() && row.is_over(now),
    )
}

pub(crate) fn sweep_saml_assertions(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::saml_assertion_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_oidc_nonces(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::oidc_nonce_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_consumed_markers(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::consumed_marker_scan_prefix(),
        max_per_type,
        |_, value| {
            let Ok(bytes) = value.try_into() else {
                tracing::warn!(
                    realm = %realm_id,
                    "cleanup: single-use marker with an unreadable expiry kept"
                );
                return Ok(None);
            };
            Ok((i64::from_le_bytes(bytes) <= now_secs).then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(crate) fn sweep_revoked_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::revoked_jti_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(crate) fn sweep_session_family_index(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::session_grant_family_scan_prefix(),
        max_per_type,
        |key, _| Ok(keys::decode_session_grant_family_id(key).map(keys::encode_grant_family)),
        |key, family_key, batch| {
            if storage.get_uncached(realm_id, &family_key)?.is_some() {
                return Ok(false);
            }
            Ok(delete_row(key, batch))
        },
    )
}

pub(crate) fn sweep_session_parent_links(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    let by_token_session = sweep_session_links(
        realm_id,
        storage,
        &keys::session_parent_scan_prefix(),
        keys::decode_session_parent_key,
        max_per_type,
    )?;
    let by_parent = sweep_session_links(
        realm_id,
        storage,
        &keys::session_child_scan_prefix(),
        keys::decode_session_child_key,
        max_per_type,
    )?;
    Ok(by_token_session + by_parent)
}

fn sweep_session_links(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    token_session: fn(&[u8]) -> Option<crate::core::SessionId>,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |key, _| Ok(token_session(key).map(|s| keys::encode_session_id(&s))),
        |key, session_key, batch| {
            if storage.get_uncached(realm_id, &session_key)?.is_some() {
                return Ok(false);
            }
            Ok(delete_row(key, batch))
        },
    )
}

const SESSION_DELETE_GRACE_MICROS: i64 = 3_600 * 1_000_000;

fn holds_a_live_app(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    sign_in: &Session,
    now: Timestamp,
) -> Result<bool, crate::storage::StorageError> {
    if sign_in.is_app() {
        return Ok(false);
    }
    let prefix = keys::encode_session_child_prefix(sign_in.browser());
    let rows = storage.scan(realm_id, &prefix, &keys::prefix_end(&prefix))?;
    let ids: Vec<_> = rows
        .iter()
        .filter_map(|row| keys::decode_session_child_key(&row.key))
        .collect();
    if sign_in.is_revoked() && !ids.contains(sign_in.id()) {
        return Ok(false);
    }
    for id in ids {
        let app = storage.get_uncached(realm_id, &keys::encode_session_id(&id))?;
        let live = app
            .and_then(|bytes| decode_session_record(&bytes).ok())
            .map(Session::from_storage_record)
            .is_some_and(|session| session.is_app() && session.is_valid(now));
        if live {
            return Ok(true);
        }
    }
    Ok(false)
}

fn sweep_sessions(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, crate::storage::StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::session_id_scan_prefix(),
        max_per_type,
        |_, value| {
            let Ok(record) = decode_session_record(value) else {
                return Ok(None);
            };
            let session = Session::from_storage_record(record);
            let deadline = session
                .expires_at()
                .as_micros()
                .saturating_add(SESSION_DELETE_GRACE_MICROS);
            Ok((now.as_micros() >= deadline).then(|| {
                let [ascending, descending] =
                    keys::session_created_keys(session.id(), session.created_at());
                let index_keys = [
                    keys::encode_user_session(session.user_id(), session.id()),
                    ascending,
                    descending,
                ];
                (session, index_keys)
            }))
        },
        |key, (session, index_keys), batch| {
            if holds_a_live_app(realm_id, storage, &session, now)? {
                return Ok(false);
            }
            batch.push(key.to_vec());
            if let Some(live_key) = keys::live_session_key_of_record(key) {
                batch.push(live_key);
            }
            batch.extend(index_keys);
            Ok(true)
        },
    )
}

#[cfg(test)]
mod tests;
