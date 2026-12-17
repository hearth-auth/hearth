use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write as IoWrite};
use std::path::PathBuf;
use std::sync::Arc;

use hearth::audit::{AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, SessionContext,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const EXPECTED_WAL_RECORDS_PER_SESSION_CREATE: u64 = 1;

fn open_engine(
    dir: &std::path::Path,
) -> (
    Arc<EmbeddedStorageEngine>,
    EmbeddedIdentityEngine,
    Arc<dyn AuditEngine>,
) {
    let mut config = StorageConfig::production(
        PathBuf::from(dir),
        256 * 1024 * 1024,
        8 * 1024 * 1024,
        4_096,
    );
    config.dev_mode = true;

    let storage_engine = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let storage = Arc::clone(&storage_engine) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let engine = EmbeddedIdentityEngine::with_rbac(
        storage,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        rbac,
        Arc::clone(&audit),
    )
    .expect("build identity engine");

    (storage_engine, engine, audit)
}

#[test]
fn create_session_costs_one_wal_record() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (storage_engine, engine, _audit) = open_engine(tmp.path());

    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("hea1945-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("wal-amp-{}@hea1945.test", uuid::Uuid::new_v4()),
                display_name: "wal amp".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user");

    let ctx = SessionContext::default();

    let before_first = storage_engine.wal_sync_count();
    engine
        .create_session(&realm, user.id(), &ctx)
        .expect("first create_session");
    let first = storage_engine.wal_sync_count() - before_first;

    let before_steady = storage_engine.wal_sync_count();
    engine
        .create_session(&realm, user.id(), &ctx)
        .expect("steady create_session");
    let steady = storage_engine.wal_sync_count() - before_steady;

    assert_eq!(
        steady, EXPECTED_WAL_RECORDS_PER_SESSION_CREATE,
        "create_session emitted {steady} WAL records (fsyncs) in steady state, expected \
         {EXPECTED_WAL_RECORDS_PER_SESSION_CREATE}. Each extra record divides durable write \
         throughput by the device fsync rate again (HEA-1945/HEA-1954)."
    );
    assert_eq!(
        first, steady,
        "first create_session cost {first} WAL records vs {steady} in steady state — a \
         per-realm one-time write is hiding inside the session write path"
    );
}

#[test]
fn create_session_torn_wal_record_leaves_neither_session_nor_audit_event() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let realm_name = format!("hea1954-{}", uuid::Uuid::new_v4());
    let realm_id;

    let user_id = {
        let (_, engine, _) = open_engine(tmp.path());

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: realm_name.clone(),
                config: None,
            })
            .expect("create realm");
        realm_id = realm.id().clone();

        let user = engine
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: format!("torn-{}@hea1954.test", uuid::Uuid::new_v4()),
                    display_name: "torn test".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )
            .expect("create user");

        engine
            .create_session(&realm_id, user.id(), &SessionContext::default())
            .expect("warm-up session");

        user.id().clone()
    };

    {
        let (_, engine, _) = open_engine(tmp.path());

        engine
            .create_session(&realm_id, &user_id, &SessionContext::default())
            .expect("session to be torn");
    }

    {
        let wal_path = tmp.path().join("hearth.wal");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .expect("open WAL for corruption");
        let len = file.seek(SeekFrom::End(0)).expect("seek end");
        assert!(len >= 4, "WAL too short to corrupt");
        file.seek(SeekFrom::End(-4)).expect("seek -4");
        let mut crc_bytes = [0u8; 4];
        std::io::Read::read_exact(&mut file, &mut crc_bytes).expect("read CRC");
        let corrupt = u32::from_le_bytes(crc_bytes) ^ 0xFFFF_FFFF;
        file.seek(SeekFrom::End(-4)).expect("seek -4 again");
        file.write_all(&corrupt.to_le_bytes())
            .expect("write corrupt CRC");
        file.sync_all().expect("sync");
    }

    {
        let (_, engine, audit) = open_engine(tmp.path());

        let sessions = engine
            .list_sessions_by_user(&realm_id, &user_id, &hearth::core::PageRequest::new(0, 100))
            .expect("list sessions");

        assert_eq!(
            sessions.total, 1,
            "torn WAL record must leave no session: found {} sessions (expected 1 from warm-up)",
            sessions.total
        );

        let events = audit
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query audit");
        let session_created_count = events
            .iter()
            .filter(|e| e.action == hearth::audit::AuditAction::SessionCreated)
            .count();
        assert_eq!(
            session_created_count, 1,
            "torn WAL record must leave no SessionCreated audit event: \
             found {session_created_count} (expected 1 from warm-up)"
        );

        let valid = audit
            .verify_integrity(&realm_id, None, None)
            .expect("verify chain");
        assert!(
            valid,
            "audit chain integrity must survive a torn merged record"
        );
    }
}
