use crate::core::{AuditEventId, Timestamp, WebhookDeliveryId, WebhookId};
pub(crate) use crate::storage::prefix_scan_end as prefix_end;

const SUB_PREFIX: &str = "wh:sub:";
const DLV_PREFIX: &str = "wh:dlv:";
const PENDING_PREFIX: &str = "wh:pending:";

fn pad_ts(ts: Timestamp) -> String {
    format!("{:019}", ts.as_micros())
}

pub(crate) fn sub_key(id: &WebhookId) -> Vec<u8> {
    format!("{SUB_PREFIX}{}", id.as_uuid()).into_bytes()
}

pub(crate) fn sub_scan_prefix() -> Vec<u8> {
    SUB_PREFIX.as_bytes().to_vec()
}

pub(crate) fn dlv_key(
    webhook_id: &WebhookId,
    ts: Timestamp,
    delivery_id: &WebhookDeliveryId,
) -> Vec<u8> {
    format!(
        "{DLV_PREFIX}{}:{}:{}",
        webhook_id.as_uuid(),
        pad_ts(ts),
        delivery_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn dlv_scan_prefix_for_webhook(webhook_id: &WebhookId) -> Vec<u8> {
    format!("{DLV_PREFIX}{}:", webhook_id.as_uuid()).into_bytes()
}

pub(crate) fn dlv_scan_prefix() -> Vec<u8> {
    DLV_PREFIX.as_bytes().to_vec()
}

pub(crate) fn delivery_time_micros(key: &[u8]) -> Option<i64> {
    let row = std::str::from_utf8(key).ok()?.strip_prefix(DLV_PREFIX)?;
    row.split(':').nth(1)?.parse().ok()
}

pub(crate) fn pending_scan_prefix_for_webhook(webhook_id: &WebhookId) -> Vec<u8> {
    format!("{PENDING_PREFIX}{}:", webhook_id.as_uuid()).into_bytes()
}

pub(crate) fn pending_key(webhook_id: &WebhookId, event_id: &AuditEventId) -> Vec<u8> {
    format!(
        "{PENDING_PREFIX}{}:{}",
        webhook_id.as_uuid(),
        event_id.as_uuid()
    )
    .into_bytes()
}

pub(crate) fn pending_scan_prefix() -> Vec<u8> {
    PENDING_PREFIX.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_key_format() {
        let id = WebhookId::generate();
        let key = sub_key(&id);
        let s = std::str::from_utf8(&key).expect("valid utf8");
        assert!(s.starts_with("wh:sub:"));
        assert!(s.contains(&id.as_uuid().to_string()));
    }

    #[test]
    fn sub_key_starts_with_scan_prefix() {
        let id = WebhookId::generate();
        assert!(sub_key(&id).starts_with(&sub_scan_prefix()));
    }

    #[test]
    fn dlv_key_format() {
        let wid = WebhookId::generate();
        let did = WebhookDeliveryId::generate();
        let ts = Timestamp::from_micros(1_700_000_000_000_000);
        let key = dlv_key(&wid, ts, &did);
        let s = std::str::from_utf8(&key).expect("valid utf8");
        assert!(s.starts_with("wh:dlv:"));
        assert!(s.contains(&wid.as_uuid().to_string()));
        assert!(s.contains(&did.as_uuid().to_string()));
    }

    #[test]
    fn dlv_keys_ordered_by_timestamp() {
        let wid = WebhookId::generate();
        let did1 = WebhookDeliveryId::generate();
        let did2 = WebhookDeliveryId::generate();
        let k1 = dlv_key(&wid, Timestamp::from_micros(100), &did1);
        let k2 = dlv_key(&wid, Timestamp::from_micros(200), &did2);
        assert!(k1 < k2);
    }
}
