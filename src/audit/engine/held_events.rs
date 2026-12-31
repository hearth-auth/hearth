use std::collections::{BTreeMap, HashSet};
use std::ops::ControlFlow;

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::AuditEvent;
use crate::core::{RealmId, Timestamp};

use super::append::Row;
use super::{decode_event, EmbeddedAuditEngine, IMPORT_CHUNK};

pub(super) const RESTORE_MARKER: &str = "backup_restore";

const ORIGINAL_TIMESTAMP: &str = "original_timestamp";

fn original_time(metadata: Option<&serde_json::Value>) -> Option<Timestamp> {
    let time = metadata?.get(RESTORE_MARKER)?.get(ORIGINAL_TIMESTAMP)?;
    serde_json::from_value(time.clone()).ok()
}

pub(super) fn restored_row(event: &AuditEvent) -> Option<Vec<u8>> {
    original_time(event.metadata.as_ref())
        .filter(|time| *time != event.timestamp)
        .map(|time| keys::restored_event_key(time, &event.id))
}

pub(super) fn restore_marked_metadata(
    metadata: Option<&serde_json::Value>,
    archived_timestamp: Timestamp,
) -> serde_json::Value {
    let time = original_time(metadata).unwrap_or(archived_timestamp);
    let marker = serde_json::json!({ ORIGINAL_TIMESTAMP: time });
    match metadata {
        Some(serde_json::Value::Object(map)) => {
            let mut map = map.clone();
            map.insert(RESTORE_MARKER.to_string(), marker);
            serde_json::Value::Object(map)
        }
        None | Some(serde_json::Value::Null) => serde_json::json!({ RESTORE_MARKER: marker }),
        Some(other) => serde_json::json!({ RESTORE_MARKER: marker, "original_metadata": other }),
    }
}

impl EmbeddedAuditEngine {
    pub(super) fn held_among(
        &self,
        realm_id: &RealmId,
        events: &[AuditEvent],
    ) -> Result<HashSet<uuid::Uuid>, AuditError> {
        let recorded: Vec<_> = events.iter().map(|event| event.timestamp).collect();
        let moved: Vec<_> = events
            .iter()
            .filter_map(|event| original_time(event.metadata.as_ref()))
            .collect();
        let archived: HashSet<_> = events.iter().map(|event| *event.id.as_uuid()).collect();
        let mut held = HashSet::new();
        for times in [recorded, moved] {
            let (Some(first), Some(last)) = (times.iter().min(), times.iter().max()) else {
                continue;
            };
            for prefix in [keys::event_scan_prefix(), keys::restored_event_prefix()] {
                self.storage.visit_keys(
                    realm_id,
                    &keys::time_bound(&prefix, *first),
                    &keys::time_bound(&prefix, last.add_micros(1)),
                    &mut |key| {
                        let id = keys::event_id_at_the_end(key);
                        held.extend(id.filter(|id| archived.contains(id)));
                        ControlFlow::Continue(())
                    },
                )?;
            }
        }
        Ok(held)
    }

    pub(super) fn add_missing_rows_of_restored_events(
        &self,
        realm_id: &RealmId,
    ) -> Result<(), AuditError> {
        let mut start = keys::event_scan_prefix();
        let end = keys::prefix_end(&start);
        loop {
            let mut rows: Vec<Row> = Vec::new();
            let mut failure = None;
            let mut start_after = Vec::new();
            self.storage
                .visit_entries(realm_id, &start, &end, &mut |key, value| {
                    match decode_event(value) {
                        Ok(event) => {
                            if let Some(row) = restored_row(&event) {
                                rows.push((row, Vec::new()));
                                start_after = key.to_vec();
                            }
                        }
                        Err(e) => {
                            failure = Some(e);
                            return ControlFlow::Break(());
                        }
                    }
                    if rows.len() < IMPORT_CHUNK {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                })?;
            if let Some(e) = failure {
                return Err(e);
            }
            let more = rows.len() == IMPORT_CHUNK;
            start = start_after;
            start.push(0);
            let mut missing: BTreeMap<_, _> = rows.into_iter().collect();
            if let (Some(first), Some(last)) = (missing.keys().next(), missing.keys().last()) {
                let (first, last) = (first.clone(), keys::prefix_end(last));
                self.storage
                    .visit_keys(realm_id, &first, &last, &mut |key| {
                        missing.remove(key);
                        ControlFlow::Continue(())
                    })?;
            }
            let missing: Vec<Row> = missing.into_iter().collect();
            if !missing.is_empty() {
                self.storage.put_batch(realm_id, &missing)?;
            }
            if !more {
                return Ok(());
            }
        }
    }
}
