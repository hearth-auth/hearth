use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::audit::{AuditEngine, AuditError, AuditRetentionConfig};
use crate::core::{Clock, PageRequest, Timestamp, MAX_PAGE_LIMIT};
use crate::identity::{IdentityEngine, Realm};
use crate::storage::StorageEngine;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneSchedule {
    pub first_delay: Duration,
    pub interval: Duration,
}

pub const FIRST_SWEEP_DELAY: Duration = Duration::from_secs(60);

pub const SWEEP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

impl Default for PruneSchedule {
    fn default() -> Self {
        Self {
            first_delay: FIRST_SWEEP_DELAY,
            interval: SWEEP_INTERVAL,
        }
    }
}

pub async fn run_audit_pruner(
    audit: Arc<dyn AuditEngine>,
    identity: Arc<dyn IdentityEngine>,
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    schedule: PruneSchedule,
) {
    let start = tokio::time::Instant::now() + schedule.first_delay;
    let mut interval = tokio::time::interval_at(start, schedule.interval);
    loop {
        interval.tick().await;
        let (audit, identity, storage, clock) = (
            Arc::clone(&audit),
            Arc::clone(&identity),
            Arc::clone(&storage),
            Arc::clone(&clock),
        );
        let run = tokio::task::spawn_blocking(move || {
            prune_all_realms(
                audit.as_ref(),
                identity.as_ref(),
                storage.as_ref(),
                clock.now(),
            )
        });
        if let Err(e) = run.await {
            warn!(error = %e, "audit prune: run failed");
        }
    }
}

pub fn prune_all_realms(
    audit: &dyn AuditEngine,
    identity: &dyn IdentityEngine,
    storage: &dyn StorageEngine,
    now: Timestamp,
) -> u64 {
    let mut offset = 0u64;
    let mut swept = 0u64;
    loop {
        let page = match identity.list_realms(&PageRequest::new(offset, MAX_PAGE_LIMIT)) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "audit prune: realm enumeration failed");
                return swept;
            }
        };
        let n = page.items.len() as u64;
        for realm in &page.items {
            prune_realm_audit(audit, storage, realm, now);
        }
        swept += n;
        if n == 0 || offset + n >= page.total {
            return swept;
        }
        offset += n;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditPruneReport {
    pub deleted_by_age: u64,
    pub deleted_by_rows: u64,
    pub row_limit: Option<u64>,
    pub usage_bytes: Option<u64>,
}

#[must_use]
pub fn retention_cutoff(retention_days: u32, now: Timestamp) -> Timestamp {
    let window_micros = i64::from(retention_days).saturating_mul(86_400_000_000);
    now.sub_micros(window_micros).max(Timestamp::from_micros(0))
}

pub fn realm_retention(
    audit: &dyn AuditEngine,
    realm: &Realm,
) -> Result<AuditRetentionConfig, AuditError> {
    let mut retention = audit.get_retention_config(realm.id())?;
    if let Some(days) = realm.config().audit_retention_days {
        retention.retention_days = days;
    }
    Ok(retention)
}

pub fn prune_realm_audit(
    audit: &dyn AuditEngine,
    storage: &dyn StorageEngine,
    realm: &Realm,
    now: Timestamp,
) -> AuditPruneReport {
    let mut report = AuditPruneReport::default();
    let quotas = realm.config().quotas.as_ref();
    let retention = match realm_retention(audit, realm) {
        Ok(config) => Some(config),
        Err(e) => {
            warn!(realm = %realm.name(), error = %e, "audit prune: config fetch failed");
            None
        }
    };

    if let Some(days) = realm
        .config()
        .audit_retention_days
        .or_else(|| retention.as_ref().map(|r| r.retention_days))
        .filter(|d| *d > 0)
    {
        let cutoff = retention_cutoff(days, now);
        match audit.prune_before(realm.id(), cutoff) {
            Ok(0) => {}
            Ok(n) => {
                report.deleted_by_age = n;
                info!(realm = %realm.name(), deleted = n, "audit prune: pruned old events");
            }
            Err(e) => warn!(realm = %realm.name(), error = %e, "audit prune: prune failed"),
        }
    }

    report.row_limit = match (
        retention.as_ref().and_then(|r| r.max_rows),
        quotas.and_then(|q| q.max_audit_rows),
    ) {
        (Some(max_rows), Some(max_audit_rows)) => Some(max_rows.min(max_audit_rows)),
        (max_rows, max_audit_rows) => max_rows.or(max_audit_rows),
    };
    if let Some(max_rows) = report.row_limit {
        match audit.count_events(realm.id()) {
            Ok(count) if count > max_rows => {
                match audit.prune_oldest(realm.id(), count - max_rows) {
                    Ok(0) => {}
                    Ok(n) => {
                        report.deleted_by_rows = n;
                        info!(
                            realm = %realm.name(),
                            deleted = n,
                            max_rows,
                            "audit prune: row limit trimmed oldest events"
                        );
                    }
                    Err(e) => {
                        warn!(realm = %realm.name(), error = %e, "audit prune: row trim failed");
                    }
                }
            }
            Ok(_) => {}
            Err(e) => warn!(realm = %realm.name(), error = %e, "audit prune: count_events failed"),
        }
    }

    if let Some(limit) = quotas.and_then(|q| q.max_disk_bytes) {
        let mut usage: u64 = 0;
        let walk = storage.visit_entries(realm.id(), b"", &[0xFF; 256], &mut |key, value| {
            usage = usage.saturating_add((key.len() + value.len()) as u64);
            ControlFlow::Continue(())
        });
        match walk {
            Ok(()) => {
                report.usage_bytes = Some(usage);
                if usage >= limit {
                    warn!(
                        realm = %realm.name(),
                        usage_bytes = usage,
                        limit_bytes = limit,
                        "disk pressure: realm storage usage at or above configured max_disk_bytes"
                    );
                }
            }
            Err(e) => warn!(realm = %realm.name(), error = %e, "audit prune: disk sample failed"),
        }
    }

    report
}
