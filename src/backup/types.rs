use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::Timestamp;

pub const MANIFEST_VERSION: u32 = 4;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCounts {
    pub users: u64,
    pub credentials: u64,
    #[serde(default)]
    pub mfa_factors: u64,
    pub clients: u64,
    pub roles: u64,
    pub permissions: u64,
    pub groups: u64,
    #[serde(default)]
    pub group_memberships: u64,
    pub assignments: u64,
    pub organizations: u64,
    #[serde(default)]
    pub organization_memberships: u64,
    #[serde(default)]
    pub consents: u64,
    #[serde(default)]
    pub agents: u64,
    #[serde(default)]
    pub identity_providers: u64,
    #[serde(default)]
    pub federation_links: u64,
    #[serde(default)]
    pub webhooks: u64,
    #[serde(default)]
    pub webhook_subscriptions: u64,
    #[serde(default)]
    pub scim_mappings: u64,
    #[serde(default)]
    pub invitations: u64,
    #[serde(default)]
    pub retiring_signing_keys: u64,
    #[serde(default)]
    pub revocations: u64,
    #[serde(default)]
    pub retiring_id_token_signing_keys: u64,
    pub scopes: u64,
    pub audit_events: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmManifest {
    pub realm_id: String,
    pub slug: String,
    pub record_counts: RecordCounts,
    #[serde(default)]
    pub audit_chain_included: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DekWrappingParams {
    pub salt_b64: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub hearth_version: String,
    pub created_at: Timestamp,
    pub realms: Vec<RealmManifest>,
    pub checksums: BTreeMap<String, String>,
    #[serde(default)]
    pub sections_encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub wrapped_dek_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dek_wrapping_params: Option<DekWrappingParams>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub detached_signature_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signing_key_dek_b64: Option<String>,
}

impl BackupManifest {
    pub fn new(realms: Vec<RealmManifest>, created_at: Timestamp) -> Self {
        Self {
            format_version: MANIFEST_VERSION,
            hearth_version: env!("CARGO_PKG_VERSION").to_string(),
            created_at,
            realms,
            checksums: BTreeMap::new(),
            sections_encrypted: false,
            wrapped_dek_b64: None,
            dek_wrapping_params: None,
            detached_signature_b64: None,
            signing_key_dek_b64: None,
        }
    }

    pub fn canonical_bytes(&self) -> serde_json::Result<Vec<u8>> {
        let mut clone = self.clone();
        clone.detached_signature_b64 = None;
        serde_json::to_vec(&clone)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
pub enum BackupRecord {
    Realm(serde_json::Value),
    User(serde_json::Value),
    Credential(serde_json::Value),
    Client(serde_json::Value),
    Role(serde_json::Value),
    Permission(serde_json::Value),
    Group(serde_json::Value),
    Assignment(serde_json::Value),
    Organization(serde_json::Value),
    Scope(serde_json::Value),
    SigningKey(serde_json::Value),
    AuditEvent(serde_json::Value),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Clock, SystemClock};

    #[test]
    fn record_counts_default_is_zero() {
        let counts = RecordCounts::default();
        assert_eq!(counts.users, 0);
        assert_eq!(counts.credentials, 0);
        assert_eq!(counts.audit_events, 0);
    }

    #[test]
    fn manifest_serde_roundtrip() {
        let manifest = BackupManifest {
            format_version: MANIFEST_VERSION,
            hearth_version: "0.1.0-test".to_string(),
            created_at: Timestamp::from_micros(1_700_000_000_000_000),
            realms: vec![RealmManifest {
                realm_id: "realm_00000000-0000-0000-0000-000000000001".to_string(),
                slug: "acme".to_string(),
                record_counts: RecordCounts {
                    users: 5,
                    ..Default::default()
                },
                audit_chain_included: false,
            }],
            checksums: [("realms/acme/users.ndjson".to_string(), "abc123".to_string())]
                .into_iter()
                .collect(),
            sections_encrypted: false,
            wrapped_dek_b64: None,
            dek_wrapping_params: None,
            detached_signature_b64: None,
            signing_key_dek_b64: None,
        };

        let json = serde_json::to_string(&manifest).expect("serialize");
        let deserialized: BackupManifest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(manifest, deserialized);
    }

    #[test]
    fn manifest_new_stamps_release_version_not_placeholder() {
        let manifest = BackupManifest::new(vec![], SystemClock.now());
        assert_ne!(
            manifest.hearth_version, "1.0.0",
            "hearth_version must not be the stale Cargo.toml placeholder; \
             build.rs must resolve via HEARTH_RELEASE_VERSION, git describe, or \
             an up-to-date Cargo.toml version field"
        );
    }

    #[test]
    fn canonical_bytes_strips_signature_field() {
        let mut manifest = BackupManifest::new(vec![], SystemClock.now());
        manifest.detached_signature_b64 = Some("some_sig".to_string());
        let bytes = manifest.canonical_bytes().expect("canonical_bytes");
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("parse canonical bytes");
        assert!(
            value.get("detached_signature_b64").is_none(),
            "detached_signature_b64 must be absent in canonical bytes"
        );
    }

    #[test]
    fn canonical_bytes_survive_a_parse_round_trip() {
        let mut manifest = BackupManifest::new(vec![], SystemClock.now());
        for i in 0..64 {
            manifest
                .checksums
                .insert(format!("realms/acme/file-{i}.ndjson"), format!("{i:064x}"));
        }
        let signed_payload = manifest.canonical_bytes().expect("canonical");
        for _ in 0..8 {
            let json = serde_json::to_vec_pretty(&manifest).expect("serialize");
            let parsed: BackupManifest = serde_json::from_slice(&json).expect("parse");
            assert_eq!(
                parsed.canonical_bytes().expect("canonical"),
                signed_payload,
                "canonical bytes must not depend on map iteration order"
            );
        }
    }

    #[test]
    fn manifest_with_signature_serde_roundtrip() {
        let mut manifest = BackupManifest::new(vec![], SystemClock.now());
        manifest.detached_signature_b64 = Some("AAEC".to_string());
        let json = serde_json::to_string(&manifest).expect("serialize");
        let back: BackupManifest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            back.detached_signature_b64.as_deref(),
            Some("AAEC"),
            "signature field must survive serde round-trip"
        );
    }

    #[test]
    fn backup_record_serde_roundtrip() {
        let record = BackupRecord::User(serde_json::json!({"id": "user_abc", "email": "a@b.com"}));
        let json = serde_json::to_string(&record).expect("serialize");
        let deserialized: BackupRecord = serde_json::from_str(&json).expect("deserialize");
        assert!(matches!(deserialized, BackupRecord::User(_)));
    }
}
