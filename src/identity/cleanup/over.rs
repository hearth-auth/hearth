use super::{delete_row, sweep_le_expiring, sweep_prefix};
use crate::core::{RealmId, Timestamp};
use crate::identity::engine::{
    StoredEmailChangeToken, StoredEmailVerification, StoredSlugReservation,
    EMAIL_CHANGE_TOKEN_EXPIRY_MICROS, EMAIL_VERIFY_EXPIRY_MICROS,
};
use crate::identity::keys;
use crate::identity::magic_link::{PasswordLinkPurpose, StoredPasswordReset};
use crate::identity::otp::{StoredOtp, StoredResendCount};
use crate::identity::types::StoredDelegationGrant;
use crate::storage::{Precondition, StorageEngine, StorageError};

const LEGACY_ASSERTION_SKEW_SECS: i64 = 60;

fn sweep_rows_over<T: serde::de::DeserializeOwned>(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    max_per_type: usize,
    is_over: impl Fn(&T) -> bool,
) -> Result<u64, StorageError> {
    sweep_rows_with(realm_id, storage, prefix, max_per_type, is_over, |_| {
        Vec::new()
    })
}

pub(super) fn sweep_rows_with<T: serde::de::DeserializeOwned>(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    max_per_type: usize,
    is_over: impl Fn(&T) -> bool,
    index_rows: impl Fn(&T) -> Vec<Vec<u8>>,
) -> Result<u64, StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<T>(value)
                .ok()
                .filter(|row| is_over(row))
                .map(|row| index_rows(&row)))
        },
        |key, index_rows, batch| {
            batch.extend(index_rows);
            Ok(delete_row(key, batch))
        },
    )
}

pub(super) fn sweep_orphans(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    owner_key: fn(&str) -> Vec<u8>,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |key, _| {
            Ok(key
                .get(prefix.len()..)
                .and_then(|id| std::str::from_utf8(id).ok())
                .map(owner_key))
        },
        |key, owner, batch| {
            if storage.get_uncached(realm_id, &owner)?.is_some() {
                return Ok(false);
            }
            Ok(delete_row(key, batch))
        },
    )
}

pub(super) fn sweep_unchanged_rows_over<T: serde::de::DeserializeOwned>(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    max_per_type: usize,
    is_over: impl Fn(&T) -> bool,
) -> Result<u64, StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<T>(value)
                .ok()
                .filter(|row| is_over(row))
                .map(|_| value.to_vec()))
        },
        |key, seen, _| {
            let key = key.to_vec();
            let unchanged = Precondition {
                key: key.clone(),
                expected: Some(seen),
            };
            storage.write_batch_if(realm_id, &[unchanged], &[], &[key])
        },
    )
}

fn unix_secs(now: Timestamp) -> u64 {
    u64::try_from(now.as_micros() / 1_000_000).unwrap_or(0)
}

pub(super) fn sweep_mail_codes(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let now_secs = unix_secs(now);
    let codes = sweep_rows_over(
        realm_id,
        storage,
        &keys::email_pending_otp_scan_prefix(),
        max_per_type,
        |code: &StoredOtp| code.is_expired(now_secs),
    )?;
    let counts = sweep_unchanged_rows_over(
        realm_id,
        storage,
        &keys::email_resend_count_scan_prefix(),
        max_per_type,
        |count: &StoredResendCount| count.is_window_expired(now_secs),
    )?;
    Ok(codes + counts)
}

pub(super) fn sweep_address_links(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let now = now.as_micros();
    let verify = sweep_rows_over(
        realm_id,
        storage,
        &keys::email_verify_scan_prefix(),
        max_per_type,
        |link: &StoredEmailVerification| now - link.created_at_micros > EMAIL_VERIFY_EXPIRY_MICROS,
    )?;
    let change = sweep_rows_over(
        realm_id,
        storage,
        &keys::email_change_scan_prefix(),
        max_per_type,
        |link: &StoredEmailChangeToken| {
            now - link.created_at_micros > EMAIL_CHANGE_TOKEN_EXPIRY_MICROS
        },
    )?;
    Ok(verify + change)
}

pub(in crate::identity) fn sweep_password_links(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    ttl_micros: impl Fn(PasswordLinkPurpose) -> i64,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let reset = ttl_micros(PasswordLinkPurpose::Reset);
    let setup = ttl_micros(PasswordLinkPurpose::Setup);
    sweep_rows_over(
        realm_id,
        storage,
        &keys::password_reset_scan_prefix(),
        max_per_type,
        |link: &StoredPasswordReset| {
            let ttl = match link.purpose {
                PasswordLinkPurpose::Reset => reset,
                PasswordLinkPurpose::Setup => setup,
            };
            now.as_micros() - link.created_at_micros > ttl
        },
    )
}

pub(super) fn sweep_mfa_nonces(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_le_expiring(
        realm_id,
        storage,
        &keys::mfa_nonce_scan_prefix(),
        now_secs,
        max_per_type,
    )
}

pub(super) fn sweep_legacy_assertion_jtis(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let over = now_secs.saturating_sub(LEGACY_ASSERTION_SKEW_SECS);
    sweep_prefix(
        realm_id,
        storage,
        &keys::jwt_bearer_jti_scan_prefix(),
        max_per_type,
        |_, value| {
            Ok(<[u8; 8]>::try_from(value)
                .ok()
                .filter(|bytes| i64::from_be_bytes(*bytes) <= over)
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(super) fn sweep_slug_reservations(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_unchanged_rows_over(
        realm_id,
        storage,
        &keys::slug_reservation_scan_prefix(),
        max_per_type,
        |row: &StoredSlugReservation| row.expires_at_micros <= now.as_micros(),
    )
}

pub(super) fn sweep_delegation_grants(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_rows_with(
        realm_id,
        storage,
        &keys::delegation_grant_scan_prefix(),
        max_per_type,
        |grant: &StoredDelegationGrant| grant.kept_until() <= now,
        |grant| {
            vec![keys::encode_delegation_grant_user_index(
                &grant.user_sub,
                &grant.delegation_id,
            )]
        },
    )
}

pub(super) fn sweep_aat_revocations(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_orphans(
        realm_id,
        storage,
        &keys::aat_revoked_jti_scan_prefix(),
        keys::encode_aat_record,
        max_per_type,
    )
}

pub(in crate::identity) fn sweep_rate_trackers(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    prefix: &[u8],
    over: impl Fn(&[u8]) -> bool,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        prefix,
        max_per_type,
        |_, value| Ok(over(value).then_some(())),
        |key, (), _| storage.delete_node_local(realm_id, key).map(|()| true),
    )
}
