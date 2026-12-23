use std::sync::Arc;

use super::{AuditEngine, AuditError, AuditEvent, AuditQuery};
use crate::core::{RealmId, Timestamp};

pub async fn query(
    engine: &Arc<dyn AuditEngine>,
    query: AuditQuery,
) -> Result<Vec<AuditEvent>, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.query(&query))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}

pub async fn verify_integrity(
    engine: &Arc<dyn AuditEngine>,
    realm_id: RealmId,
) -> Result<bool, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.verify_integrity(&realm_id, None, None))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}

pub async fn count_events(
    engine: &Arc<dyn AuditEngine>,
    realm_id: RealmId,
) -> Result<u64, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.count_events(&realm_id))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}

pub async fn prune_before(
    engine: &Arc<dyn AuditEngine>,
    realm_id: RealmId,
    cutoff: Timestamp,
) -> Result<u64, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.prune_before(&realm_id, cutoff))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}
