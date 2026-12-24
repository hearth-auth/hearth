use std::collections::HashSet;
use std::sync::Arc;

use tokio_stream::wrappers::ReceiverStream;

use super::{AuditEngine, AuditError, AuditEvent, AuditQuery};
use crate::core::{RealmId, Timestamp};

const EXPORT_PAGE: usize = 1_000;
const EXPORT_QUEUE: usize = 2;

pub fn export(
    engine: &Arc<dyn AuditEngine>,
    query: AuditQuery,
) -> ReceiverStream<Result<Vec<AuditEvent>, AuditError>> {
    let engine = Arc::clone(engine);
    let (pages, receiver) = tokio::sync::mpsc::channel(EXPORT_QUEUE);
    tokio::task::spawn_blocking(move || {
        let sent = for_each_page(engine.as_ref(), query, |page| {
            pages.blocking_send(Ok(page)).is_ok()
        });
        if let Err(e) = sent {
            let _ = pages.blocking_send(Err(e));
        }
    });
    ReceiverStream::new(receiver)
}

fn for_each_page(
    engine: &dyn AuditEngine,
    mut query: AuditQuery,
    mut send: impl FnMut(Vec<AuditEvent>) -> bool,
) -> Result<(), AuditError> {
    let mut left = query.limit.unwrap_or(usize::MAX);
    let mut sent_at_start = HashSet::new();
    loop {
        let asked = EXPORT_PAGE + sent_at_start.len();
        query.limit = Some(asked);
        let mut page = engine.query(&query)?;
        let whole = page.len() < asked;
        page.retain(|event| !sent_at_start.contains(&event.id));
        page.truncate(left);
        left -= page.len();
        if let Some(last) = page.last().map(|event| event.timestamp) {
            if query.start_time != Some(last) {
                query.start_time = Some(last);
                sent_at_start.clear();
            }
            let at_last = page.iter().filter(|event| event.timestamp == last);
            sent_at_start.extend(at_last.map(|event| event.id.clone()));
        }
        if !send(page) || whole || left == 0 {
            return Ok(());
        }
    }
}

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
