use crate::core::RealmId;

pub fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

pub fn encode_global_signing_key() -> Vec<u8> {
    b"sys:global:key".to_vec()
}

pub fn encode_realm_signing_key(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:key:{}", realm_id.as_uuid()).into_bytes()
}

pub fn is_key_material(key: &[u8]) -> bool {
    super::keys::is_key_material(key)
}
