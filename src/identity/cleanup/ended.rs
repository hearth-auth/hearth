use super::over::{sweep_orphans, sweep_rows_with};
use super::{delete_row, sweep_prefix};
use crate::core::{RealmId, Timestamp};
use crate::identity::keys;
use crate::identity::types::{ApprovalRequest, OrganizationInvitation};
use crate::storage::{Precondition, StorageEngine, StorageError};

const DAY_MICROS: i64 = 86_400 * 1_000_000;

const ENDED_RECORD_KEPT_MICROS: i64 = 90 * DAY_MICROS;

const WEBHOOK_DELIVERY_KEPT_MICROS: i64 = 30 * DAY_MICROS;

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
            vec![
                keys::encode_approval_request_list(&request.request_id),
                keys::encode_approval_request_pending(&request.request_id),
            ]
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
