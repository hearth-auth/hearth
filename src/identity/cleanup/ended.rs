use std::ops::ControlFlow;

use super::over::{sweep_orphans, sweep_rows_with};
use super::{delete_row, sweep_prefix, SWEEP_CHUNK};
use crate::core::{RealmId, Timestamp};
use crate::identity::keys;
use crate::identity::types::{ApprovalRequest, OrganizationInvitation};
use crate::storage::{Precondition, StorageEngine, StorageError};

const DAY_MICROS: i64 = 86_400 * 1_000_000;

const ENDED_RECORD_KEPT_MICROS: i64 = 90 * DAY_MICROS;

const TRANSACTION_ID_KEPT_SECS: i64 = 86_400;

const WEBHOOK_DELIVERY_KEPT_MICROS: i64 = 30 * DAY_MICROS;

const REPEAT_MARK_KEPT_MICROS: i64 = DAY_MICROS;

fn kept_long_enough(ended_at: Timestamp, now: Timestamp) -> bool {
    now.as_micros().saturating_sub(ended_at.as_micros()) >= ENDED_RECORD_KEPT_MICROS
}

pub(super) fn sweep_approval_records(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let requests = sweep_rows_with(
        realm_id,
        storage,
        &keys::approval_request_id_scan_prefix(),
        max_per_type,
        |request: &ApprovalRequest| {
            kept_long_enough(request.resolved_at.unwrap_or(request.expires_at), now)
        },
        |request| {
            let id = &request.request_id;
            let of_user = request.user_id.as_ref();
            [
                keys::encode_approval_request_list(id),
                keys::encode_approval_request_pending(id),
            ]
            .into_iter()
            .chain(of_user.map(|user| keys::encode_approval_request_of_user(user, id)))
            .collect()
        },
    )?;
    let used = sweep_orphans(
        realm_id,
        storage,
        &keys::capability_jti_scan_prefix(),
        keys::encode_approval_request_id,
        max_per_type,
    )?;
    Ok(requests + used)
}

pub(super) fn sweep_invitations(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    sweep_prefix(
        realm_id,
        storage,
        &keys::invitation_id_scan_prefix(),
        max_per_type,
        |_, value| {
            Ok(serde_json::from_slice::<OrganizationInvitation>(value)
                .ok()
                .filter(|invitation| kept_long_enough(invitation.expires_at(), now)))
        },
        |key, invitation, batch| {
            let open = keys::encode_invitation_org_email(invitation.org_id(), invitation.email());
            let id = invitation.id().as_uuid().as_bytes();
            let mut rows = vec![
                key.to_vec(),
                keys::encode_invitation_token(invitation.token_hash()),
                keys::encode_invitation_list(invitation.org_id(), invitation.id()),
            ];
            if storage.get_uncached(realm_id, &open)?.as_deref() != Some(id) {
                batch.append(&mut rows);
                return Ok(true);
            }
            rows.push(open.clone());
            let unchanged = Precondition::unchanged(open, id.to_vec());
            storage.write_batch_if(realm_id, &[unchanged], &[], &rows)
        },
    )
}

pub(super) fn sweep_webhook_deliveries(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let kept_since = now.as_micros().saturating_sub(WEBHOOK_DELIVERY_KEPT_MICROS);
    sweep_prefix(
        realm_id,
        storage,
        &crate::webhook::dlv_scan_prefix(),
        max_per_type,
        |key, _| {
            Ok(crate::webhook::delivery_time_micros(key)
                .filter(|at| *at <= kept_since)
                .map(|_| ()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(super) fn sweep_repeat_marks(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now: Timestamp,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let kept_since = now.as_micros().saturating_sub(REPEAT_MARK_KEPT_MICROS);
    sweep_prefix(
        realm_id,
        storage,
        crate::core::REPEAT_MARK_KEY_PREFIX,
        max_per_type,
        |_, written_at| {
            Ok(<[u8; 8]>::try_from(written_at)
                .map_or(true, |at| i64::from_be_bytes(at) <= kept_since)
                .then_some(()))
        },
        |key, (), batch| Ok(delete_row(key, batch)),
    )
}

pub(in crate::identity) fn transaction_id_is_free(mark: &[u8], now_secs: i64) -> bool {
    std::str::from_utf8(mark)
        .ok()
        .and_then(|token_end| token_end.parse::<i64>().ok())
        .is_some_and(|token_end| token_end.saturating_add(TRANSACTION_ID_KEPT_SECS) <= now_secs)
}

pub(super) fn sweep_transaction_ids(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    now_secs: i64,
    max_per_type: usize,
) -> Result<u64, StorageError> {
    let mut start = keys::txn_token_used_scan_prefix();
    let end = keys::prefix_end(&start);
    let mut left = max_per_type;
    let mut deleted = 0;
    loop {
        let chunk = left.min(SWEEP_CHUNK);
        if chunk == 0 {
            return Ok(deleted);
        }
        let mut free: Vec<Precondition> = Vec::new();
        storage.visit_entries(realm_id, &start, &end, &mut |key, mark| {
            if transaction_id_is_free(mark, now_secs) {
                free.push(Precondition::unchanged(key.to_vec(), mark.to_vec()));
            }
            if free.len() < chunk {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        })?;
        let Some(last) = free.last() else {
            return Ok(deleted);
        };
        start.clone_from(&last.key);
        start.push(0);
        deleted += delete_unchanged(realm_id, storage, &free)?;
        left -= free.len();
        if free.len() < chunk {
            return Ok(deleted);
        }
    }
}

fn delete_unchanged(
    realm_id: &RealmId,
    storage: &dyn StorageEngine,
    rows: &[Precondition],
) -> Result<u64, StorageError> {
    let keys: Vec<Vec<u8>> = rows.iter().map(|row| row.key.clone()).collect();
    if storage.write_batch_if(realm_id, rows, &[], &keys)? {
        return Ok(u64::try_from(rows.len()).unwrap_or(u64::MAX));
    }
    let mut deleted = 0;
    for (row, key) in rows.iter().zip(keys) {
        if storage.write_batch_if(realm_id, std::slice::from_ref(row), &[], &[key])? {
            deleted += 1;
        }
    }
    Ok(deleted)
}
