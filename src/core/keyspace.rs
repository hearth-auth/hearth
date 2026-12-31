use crate::core::RealmId;

pub const USER_RECORD_KEY_PREFIX: &[u8] = b"usr:id:";

pub const LIVE_SESSION_KEY_PREFIX: &[u8] = b"ses:live:";

pub const COUNTED_KEY_PREFIXES: &[&[u8]] = &[USER_RECORD_KEY_PREFIX, LIVE_SESSION_KEY_PREFIX];

pub const REPEAT_MARK_KEY_PREFIX: &[u8] = b"req:done:";

pub const NODE_LOCAL_KEY_PREFIX: &[u8] = b"rl:";

pub const REPLICATED_TRACKER_KEY_PREFIXES: &[&[u8]] = &[b"rl:client_metadata:", b"rl:prompt_none:"];

#[must_use]
pub fn is_node_local_key(key: &[u8]) -> bool {
    key.starts_with(NODE_LOCAL_KEY_PREFIX)
        && !REPLICATED_TRACKER_KEY_PREFIXES
            .iter()
            .any(|replicated| key.starts_with(replicated))
}

pub const OWED_AUDIT_KEY_PREFIX: &[u8] = b"rl:audit_owed:";

pub const REALM_ID_PREFIX: &str = "realm:id:";

#[must_use]
pub fn encode_realm_id(realm_id: &RealmId) -> Vec<u8> {
    format!("{REALM_ID_PREFIX}{}", realm_id.as_uuid()).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_realm_record_key_is_the_prefix_then_the_hyphenated_uuid() {
        let realm = RealmId::new(
            uuid::Uuid::parse_str("0e5c2f9a-4b7d-4c1e-9a3f-2d6b8e1c7f40").expect("uuid"),
        );
        assert_eq!(
            encode_realm_id(&realm),
            b"realm:id:0e5c2f9a-4b7d-4c1e-9a3f-2d6b8e1c7f40".to_vec()
        );
        assert_eq!(
            encode_realm_id(&RealmId::system()),
            b"realm:id:00000000-0000-0000-0000-000000000000".to_vec()
        );
    }

    #[test]
    fn the_system_realm_is_the_nil_uuid() {
        assert_eq!(*RealmId::system().as_uuid(), uuid::Uuid::nil());
    }
}
