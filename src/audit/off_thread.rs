use std::sync::Arc;

use super::{AuditEngine, AuditError, AuditEvent, AuditQuery};

pub async fn query(
    engine: &Arc<dyn AuditEngine>,
    query: AuditQuery,
) -> Result<Vec<AuditEvent>, AuditError> {
    let engine = Arc::clone(engine);
    tokio::task::spawn_blocking(move || engine.query(&query))
        .await
        .unwrap_or_else(|e| Err(AuditError::Storage(Box::new(e))))
}
