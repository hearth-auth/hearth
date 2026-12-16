use super::*;
use crate::core::{Clock, FakeClock, RealmId, Timestamp};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use proptest::prelude::*;
use std::sync::Arc;

fn arb_action() -> impl Strategy<Value = AuditAction> {
    prop_oneof![
        Just(AuditAction::UserCreated),
        Just(AuditAction::UserUpdated),
        Just(AuditAction::UserDeleted),
        Just(AuditAction::CredentialSet),
        Just(AuditAction::CredentialChanged),
        Just(AuditAction::CredentialVerified),
        Just(AuditAction::SessionCreated),
        Just(AuditAction::SessionRevoked),
        Just(AuditAction::TokenIssued),
        Just(AuditAction::TokenRefreshed),
        Just(AuditAction::RealmCreated),
        Just(AuditAction::RealmUpdated),
        Just(AuditAction::RealmDeleted),
        Just(AuditAction::ClientRegistered),
        Just(AuditAction::AuthorizationCodeIssued),
        Just(AuditAction::AuthorizationCodeExchanged),
        Just(AuditAction::TupleWritten),
        Just(AuditAction::TupleDeleted),
        Just(AuditAction::Cleanup),
    ]
}

proptest! {
    #[test]
    fn event_count_matches_mutation_count(
        count in 1_usize..50,
    ) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            storage as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..count {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        let events = engine
            .query(&AuditQuery::for_realm(realm_id))
            .expect("query");
        prop_assert_eq!(events.len(), count);
    }
}

proptest! {
    #[test]
    fn events_strictly_ordered_by_timestamp(
        actions in prop::collection::vec(arb_action(), 2..30),
    ) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            storage as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for (i, action) in actions.iter().enumerate() {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: action.clone(),
                    resource_type: "resource".to_string(),
                    resource_id: format!("r{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000);
        }

        let events = engine
            .query(&AuditQuery::for_realm(realm_id))
            .expect("query");

        for i in 1..events.len() {
            prop_assert!(
                events[i].timestamp > events[i - 1].timestamp,
                "event {} ({:?}) should have timestamp > event {} ({:?})",
                i, events[i].timestamp,
                i - 1, events[i - 1].timestamp,
            );
        }
    }
}
