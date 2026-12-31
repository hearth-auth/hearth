use crate::core::{AuditEventId, Timestamp, OWED_AUDIT_KEY_PREFIX};
pub(crate) use crate::storage::prefix_scan_end as prefix_end;

const EVENT_PREFIX: &str = "audit:evt:";

const ACTOR_PREFIX: &str = "audit:actor:";

const ACTION_PREFIX: &str = "audit:action:";

const RESTORED_EVENT_PREFIX: &str = "audit:restored:";

const RETENTION_CONFIG_KEY: &str = "audit:config:retention";

const AUDIT_HMAC_KEY: &str = "audit:hmac:key";

const AUDIT_CHAIN_HEAD_KEY: &str = "audit:chain:head";

const AUDIT_CHAIN_ANCHOR_PREFIX: &str = "audit:anchor:";

fn timestamp_bytes(ts: Timestamp) -> [u8; 8] {
    ts.as_micros().cast_unsigned().to_be_bytes()
}

fn bound_bytes(ts: Timestamp) -> [u8; 8] {
    timestamp_bytes(ts.max(Timestamp::from_micros(0)))
}

fn seq_bytes(seq: u64) -> [u8; 8] {
    seq.to_be_bytes()
}

pub(crate) fn encode_event_key(timestamp: Timestamp, seq: u64, event_id: &AuditEventId) -> Vec<u8> {
    let mut key = Vec::with_capacity(42);
    key.extend_from_slice(EVENT_PREFIX.as_bytes());
    key.extend_from_slice(&timestamp_bytes(timestamp));
    key.extend_from_slice(&seq_bytes(seq));
    key.extend_from_slice(event_id.as_uuid().as_bytes());
    key
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct EventAddress {
    pub(crate) number: u64,
    pub(crate) time: Timestamp,
    pub(crate) id: uuid::Uuid,
}

impl EventAddress {
    pub(crate) fn key(&self) -> Vec<u8> {
        encode_event_key(self.time, self.number, &AuditEventId::new(self.id))
    }
}

pub(crate) fn decode_event_key(key: &[u8]) -> Option<EventAddress> {
    let rest = key.strip_prefix(EVENT_PREFIX.as_bytes())?;
    let (time, rest) = rest.split_first_chunk::<8>()?;
    let (number, id) = rest.split_first_chunk::<8>()?;
    Some(EventAddress {
        number: u64::from_be_bytes(*number),
        time: Timestamp::from_micros(u64::from_be_bytes(*time).cast_signed()),
        id: uuid::Uuid::from_slice(id).ok()?,
    })
}

pub(crate) fn event_scan_prefix() -> Vec<u8> {
    EVENT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn event_scan_start(timestamp: Timestamp) -> Vec<u8> {
    time_bound(EVENT_PREFIX.as_bytes(), timestamp)
}

pub(crate) fn event_scan_end(timestamp: Timestamp) -> Vec<u8> {
    event_scan_start(timestamp)
}

pub(crate) fn time_bound(prefix: &[u8], timestamp: Timestamp) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + 8);
    key.extend_from_slice(prefix);
    key.extend_from_slice(&bound_bytes(timestamp));
    key
}

pub(crate) fn encode_actor_index(
    actor: &str,
    timestamp: Timestamp,
    event_id: &AuditEventId,
) -> Vec<u8> {
    let prefix = actor_scan_prefix(actor);
    let mut key = Vec::with_capacity(prefix.len() + 8 + 16);
    key.extend_from_slice(&prefix);
    key.extend_from_slice(&timestamp_bytes(timestamp));
    key.extend_from_slice(event_id.as_uuid().as_bytes());
    key
}

pub(crate) fn actor_scan_prefix(actor: &str) -> Vec<u8> {
    format!("{ACTOR_PREFIX}{actor}:").into_bytes()
}

pub(crate) fn encode_action_index(
    action: &str,
    timestamp: Timestamp,
    event_id: &AuditEventId,
) -> Vec<u8> {
    let prefix = action_scan_prefix(action);
    let mut key = Vec::with_capacity(prefix.len() + 8 + 16);
    key.extend_from_slice(&prefix);
    key.extend_from_slice(&timestamp_bytes(timestamp));
    key.extend_from_slice(event_id.as_uuid().as_bytes());
    key
}

pub(crate) fn action_scan_prefix(action: &str) -> Vec<u8> {
    format!("{ACTION_PREFIX}{action}:").into_bytes()
}

pub(crate) fn restored_event_prefix() -> Vec<u8> {
    RESTORED_EVENT_PREFIX.as_bytes().to_vec()
}

pub(crate) fn restored_event_key(original_time: Timestamp, event_id: &AuditEventId) -> Vec<u8> {
    let mut key = time_bound(RESTORED_EVENT_PREFIX.as_bytes(), original_time);
    key.extend_from_slice(event_id.as_uuid().as_bytes());
    key
}

pub(crate) fn event_id_at_the_end(key: &[u8]) -> Option<uuid::Uuid> {
    key.last_chunk().copied().map(uuid::Uuid::from_bytes)
}

pub(crate) fn retention_config_key() -> Vec<u8> {
    RETENTION_CONFIG_KEY.as_bytes().to_vec()
}

pub(crate) fn audit_hmac_key() -> Vec<u8> {
    AUDIT_HMAC_KEY.as_bytes().to_vec()
}

pub(crate) fn chain_anchor_key(realm_id: &crate::core::RealmId) -> Vec<u8> {
    format!("{AUDIT_CHAIN_ANCHOR_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

pub(crate) fn owed_event_key(changed_at: Timestamp, event_id: &AuditEventId) -> Vec<u8> {
    let mut key = time_bound(OWED_AUDIT_KEY_PREFIX, changed_at);
    key.extend_from_slice(event_id.as_uuid().as_bytes());
    key
}

pub(crate) fn chain_head_key() -> Vec<u8> {
    AUDIT_CHAIN_HEAD_KEY.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::AuditEventId;

    #[test]
    fn timestamp_bytes_order_preserving() {
        let earlier = timestamp_bytes(Timestamp::from_micros(100));
        let later = timestamp_bytes(Timestamp::from_micros(200));
        assert!(
            earlier < later,
            "earlier timestamp must sort first as BE bytes"
        );
    }

    #[test]
    fn seq_bytes_order_preserving() {
        assert!(seq_bytes(0) < seq_bytes(1));
        assert!(seq_bytes(1) < seq_bytes(u64::MAX));
    }

    #[test]
    fn encode_event_key_binary_layout() {
        let ts = Timestamp::from_micros(1_700_000_000_000_000);
        let id = AuditEventId::generate();
        let key = encode_event_key(ts, 7, &id);

        assert_eq!(key.len(), 42, "primary key must be exactly 42 bytes");
        assert_eq!(&key[..10], b"audit:evt:", "ASCII prefix must be intact");

        let expected_ts: [u8; 8] = (1_700_000_000_000_000u64).to_be_bytes();
        assert_eq!(&key[10..18], expected_ts, "timestamp must be 8-byte BE u64");

        let expected_seq: [u8; 8] = 7u64.to_be_bytes();
        assert_eq!(&key[18..26], expected_seq, "sequence must be 8-byte BE u64");

        assert_eq!(
            &key[26..42],
            id.as_uuid().as_bytes().as_slice(),
            "UUID must be 16 raw bytes"
        );
    }

    #[test]
    fn event_keys_ordered_by_timestamp() {
        let id1 = AuditEventId::generate();
        let id2 = AuditEventId::generate();
        let key1 = encode_event_key(Timestamp::from_micros(100), 0, &id1);
        let key2 = encode_event_key(Timestamp::from_micros(200), 1, &id2);
        assert!(key1 < key2, "earlier timestamp should sort first");
    }

    #[test]
    fn event_keys_same_timestamp_ordered_by_seq() {
        let id_high = AuditEventId::generate();
        let id_low = AuditEventId::generate();
        let ts = Timestamp::from_micros(1_000_000);
        let key_seq0 = encode_event_key(ts, 0, &id_high);
        let key_seq1 = encode_event_key(ts, 1, &id_low);
        assert!(
            key_seq0 < key_seq1,
            "lower sequence must sort first even when UUIDs would order differently"
        );
    }

    #[test]
    fn event_scan_prefix_is_ascii() {
        let prefix = event_scan_prefix();
        assert_eq!(prefix, b"audit:evt:");
    }

    #[test]
    fn event_key_starts_with_scan_prefix() {
        let ts = Timestamp::from_micros(1000);
        let id = AuditEventId::generate();
        let key = encode_event_key(ts, 3, &id);
        let prefix = event_scan_prefix();
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn event_key_within_time_range_bounds() {
        let ts = Timestamp::from_micros(1000);
        let id = AuditEventId::generate();
        let key = encode_event_key(ts, u64::MAX, &id);
        let start = event_scan_start(ts);
        let end = event_scan_end(Timestamp::from_micros(1001));
        assert!(key >= start, "key must be >= scan start for its timestamp");
        assert!(key < end, "key must be < scan end for a later timestamp");
    }

    #[test]
    fn event_scan_end_excludes_events_at_bound() {
        let ts = Timestamp::from_micros(5000);
        let id = AuditEventId::generate();
        let event_key = encode_event_key(ts, 0, &id);
        let bound = event_scan_end(ts);
        assert!(
            event_key > bound,
            "event at ts must sort AFTER event_scan_end(ts) so it is excluded from [start, end)"
        );
    }

    #[test]
    fn encode_actor_index_binary_layout() {
        let ts = Timestamp::from_micros(1000);
        let id = AuditEventId::generate();
        let actor = "user_123";
        let key = encode_actor_index(actor, ts, &id);
        let prefix = actor_scan_prefix(actor);

        assert!(
            key.starts_with(&prefix),
            "actor key must start with actor prefix"
        );

        let ts_offset = prefix.len();
        let expected_ts: [u8; 8] = (1000u64).to_be_bytes();
        assert_eq!(
            &key[ts_offset..ts_offset + 8],
            expected_ts,
            "8-byte BE timestamp after prefix"
        );
        assert_eq!(
            &key[ts_offset + 8..],
            id.as_uuid().as_bytes().as_slice(),
            "16-byte raw UUID at end"
        );
        assert_eq!(key.len(), prefix.len() + 8 + 16);
    }

    #[test]
    fn actor_index_starts_with_actor_prefix() {
        let ts = Timestamp::from_micros(1000);
        let id = AuditEventId::generate();
        let key = encode_actor_index("user_123", ts, &id);
        let prefix = actor_scan_prefix("user_123");
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn encode_action_index_starts_with_action_prefix() {
        let ts = Timestamp::from_micros(1000);
        let id = AuditEventId::generate();
        let key = encode_action_index("user_created", ts, &id);
        let prefix = action_scan_prefix("user_created");
        assert!(key.starts_with(&prefix));
    }

    #[test]
    fn action_index_binary_layout() {
        let ts = Timestamp::from_micros(2000);
        let id = AuditEventId::generate();
        let action = "session_created";
        let key = encode_action_index(action, ts, &id);
        let prefix = action_scan_prefix(action);
        assert_eq!(key.len(), prefix.len() + 8 + 16);

        let expected_ts: [u8; 8] = (2000u64).to_be_bytes();
        assert_eq!(&key[prefix.len()..prefix.len() + 8], expected_ts);
        assert_eq!(&key[prefix.len() + 8..], id.as_uuid().as_bytes().as_slice());
    }

    #[test]
    fn prefix_end_increments() {
        let prefix = event_scan_prefix();
        let end = prefix_end(&prefix);
        assert!(end > prefix);
    }

    #[test]
    fn different_actors_different_prefixes() {
        let p1 = actor_scan_prefix("alice");
        let p2 = actor_scan_prefix("bob");
        assert_ne!(p1, p2);
    }

    #[test]
    fn actor_keys_sort_chronologically_within_actor() {
        let actor = "alice";
        let id1 = AuditEventId::generate();
        let id2 = AuditEventId::generate();
        let k1 = encode_actor_index(actor, Timestamp::from_micros(100), &id1);
        let k2 = encode_actor_index(actor, Timestamp::from_micros(200), &id2);
        assert!(k1 < k2, "actor index entries must sort chronologically");
    }
}
