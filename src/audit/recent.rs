use std::sync::Arc;

use super::{AuditEngine, AuditError, AuditEvent, AuditQuery};

pub async fn recent(
    engine: &Arc<dyn AuditEngine>,
    query: AuditQuery,
) -> Result<Vec<AuditEvent>, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.recent(&query))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}
