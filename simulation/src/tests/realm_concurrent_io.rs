use std::path::{Path, PathBuf};
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, EmbeddedIdentityEngine, IdentityConfig, UpdateRealmRequest,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use crate::FaultFs;

fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn realm_record_key(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:id:{}", realm_id.as_uuid()).into_bytes()
}

fn realm_signing_key_key(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:key:{}", realm_id.as_uuid()).into_bytes()
}

fn open_engines_with_fs(
    dir: &Path,
    fs: Arc<dyn hearth::storage::fs::Fs>,
) -> (Arc<dyn StorageEngine>, Arc<EmbeddedIdentityEngine>) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open_with_fs(config, fs).expect("open storage"))
        as Arc<dyn StorageEngine>;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            IdentityConfig::default(),
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    );
    (storage, identity)
}

fn open_engines_real(dir: &Path) -> (Arc<dyn StorageEngine>, Arc<EmbeddedIdentityEngine>) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"))
        as Arc<dyn StorageEngine>;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
            IdentityConfig::default(),
            Arc::clone(&audit),
        )
        .expect("identity engine"),
    );
    (storage, identity)
}

fn assert_live_realm_invariants(
    storage: &dyn StorageEngine,
    identity: &EmbeddedIdentityEngine,
    realms: &[RealmId],
) {
    let sys = system_realm_id();
    for tid in realms {
        let has_record = storage
            .get(&sys, &realm_record_key(tid))
            .expect("get realm record")
            .is_some();
        let has_key = storage
            .get(&sys, &realm_signing_key_key(tid))
            .expect("get realm signing key")
            .is_some();
        assert_eq!(
            has_record, has_key,
            "realm {tid} atomicity violation: record={has_record} key={has_key}"
        );
        if has_record {
            let jwks = identity.realm_jwks(tid).expect("realm_jwks must succeed");
            assert!(
                !jwks.keys.is_empty(),
                "realm {tid} JWKS must contain at least one key"
            );
        }
    }
}

fn list_live_realm_ids(storage: &dyn StorageEngine) -> Vec<RealmId> {
    let start = b"realm:id:".to_vec();
    let mut end = start.clone();
    if let Some(b) = end.last_mut() {
        *b = b.saturating_add(1);
    }
    let entries = storage
        .scan(&system_realm_id(), &start, &end)
        .expect("scan realms");
    entries
        .into_iter()
        .filter_map(|e| {
            let suffix = std::str::from_utf8(&e.key[start.len()..]).ok()?;
            let uuid = uuid::Uuid::parse_str(suffix).ok()?;
            Some(RealmId::new(uuid))
        })
        .collect()
}

fn seed_realms(identity: &EmbeddedIdentityEngine, n: usize) -> Vec<RealmId> {
    (0..n)
        .map(|i| {
            let t = identity
                .create_realm(&CreateRealmRequest {
                    name: format!("seed-realm-{i}"),
                    config: None,
                })
                .expect("seed create_realm");
            t.id().clone()
        })
        .collect()
}

fn run_mixed_ops(
    identity: Arc<EmbeddedIdentityEngine>,
    existing: Vec<RealmId>,
    n_tasks: usize,
) -> Vec<Option<RealmId>> {
    let mut handles = Vec::with_capacity(n_tasks);
    for i in 0..n_tasks {
        let identity = Arc::clone(&identity);
        let pool = existing.clone();
        let handle = std::thread::spawn(move || -> Option<RealmId> {
            match i % 3 {
                0 => identity
                    .create_realm(&CreateRealmRequest {
                        name: format!("concurrent-new-{i}"),
                        config: None,
                    })
                    .ok()
                    .map(|t| t.id().clone()),
                1 if !pool.is_empty() => {
                    let tid = pool[i % pool.len()].clone();
                    let _ = identity.update_realm(
                        &tid,
                        &UpdateRealmRequest {
                            only_from_status: None,
                            name: Some(format!("updated-{i}")),
                            status: None,
                            config: None,
                        },
                    );
                    Some(tid)
                }
                _ if !pool.is_empty() => {
                    let tid = pool[i % pool.len()].clone();
                    let _ = identity.delete_realm(&tid);
                    None
                }
                _ => None,
            }
        });
        handles.push(handle);
    }

    handles
        .into_iter()
        .map(|h| h.join().expect("worker thread panicked"))
        .collect()
}

#[test]
fn simulation_concurrent_realm_ops_under_io_delay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dir_path: PathBuf = dir.path().to_path_buf();

    let seed = {
        let (_storage, identity) = open_engines_real(&dir_path);
        seed_realms(&identity, 8)
    };

    let fault = FaultFs::new();
    fault.config.set_latency(0, 200, 500, 150, 0x00C0_FFEE);
    let fault = Arc::new(fault);

    let leftover_after_concurrent = {
        let (storage, identity) = open_engines_with_fs(&dir_path, Arc::clone(&fault) as Arc<_>);

        run_mixed_ops(Arc::clone(&identity), seed.clone(), 24);

        let live = list_live_realm_ids(storage.as_ref());
        assert_live_realm_invariants(storage.as_ref(), identity.as_ref(), &live);
        live
    };

    let (storage, identity) = open_engines_real(&dir_path);
    let live_after_reopen = list_live_realm_ids(storage.as_ref());
    assert_live_realm_invariants(storage.as_ref(), identity.as_ref(), &live_after_reopen);

    let mut a = leftover_after_concurrent;
    let mut b = live_after_reopen;
    a.sort_by_key(|t| t.as_uuid().as_bytes().to_vec());
    b.sort_by_key(|t| t.as_uuid().as_bytes().to_vec());
    assert_eq!(
        a, b,
        "WAL replay did not reconstruct the same live realm set"
    );
}

#[test]
fn simulation_concurrent_realm_ops_with_write_fault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dir_path: PathBuf = dir.path().to_path_buf();

    let seed = {
        let (_storage, identity) = open_engines_real(&dir_path);
        seed_realms(&identity, 6)
    };

    let fault = FaultFs::new();
    fault.config.set_latency(0, 100, 200, 80, 0xDEAD);
    fault.config.fail_write_after(16);
    let fault = Arc::new(fault);

    {
        let (storage, identity) = open_engines_with_fs(&dir_path, Arc::clone(&fault) as Arc<_>);
        run_mixed_ops(Arc::clone(&identity), seed.clone(), 24);

        fault.config.reset();

        let live = list_live_realm_ids(storage.as_ref());
        assert_live_realm_invariants(storage.as_ref(), identity.as_ref(), &live);
    }

    let (storage, identity) = open_engines_real(&dir_path);
    let live = list_live_realm_ids(storage.as_ref());
    assert_live_realm_invariants(storage.as_ref(), identity.as_ref(), &live);
}
