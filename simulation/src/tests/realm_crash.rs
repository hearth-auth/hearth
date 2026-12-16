use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityError,
    RealmStatus, UpdateRealmRequest,
};
use hearth::rbac::{prelude::*, EmbeddedRbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn system_realm_id() -> RealmId {
    RealmId::new(uuid::Uuid::nil())
}

fn realm_record_key(realm_id: &RealmId) -> Vec<u8> {
    format!("realm:id:{}", realm_id.as_uuid()).into_bytes()
}

fn count_residual_keys(storage: &dyn StorageEngine, realm_id: &RealmId) -> usize {
    storage
        .scan(realm_id, b"", &[0xffu8])
        .expect("scan realm key space")
        .len()
}

fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    end
}

fn open_engines(
    dir: &std::path::Path,
) -> (
    Arc<dyn StorageEngine>,
    EmbeddedIdentityEngine,
    EmbeddedRbacEngine,
) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage =
        Arc::new(EmbeddedStorageEngine::open(config).expect("open")) as Arc<dyn StorageEngine>;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let identity = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        IdentityConfig::default(),
        Arc::clone(&audit),
    )
    .expect("identity engine");
    let authz = EmbeddedRbacEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    (storage, identity, authz)
}

fn seed_realm(identity: &EmbeddedIdentityEngine, authz: &EmbeddedRbacEngine) -> RealmId {
    let realm = identity
        .create_realm(&CreateRealmRequest {
            name: "crash-sim-realm".to_string(),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    for i in 0..5 {
        identity
            .create_user(
                &realm_id,
                &CreateUserRequest {
                    email: format!("user-{i}@crash.example.com"),
                    display_name: format!("Crash User {i}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: Default::default(),
                },
            )
            .expect("create user");
    }

    authz.seed_realm(&realm_id).expect("seed realm");
    for i in 0..3 {
        authz
            .create_role(
                &realm_id,
                &hearth::rbac::CreateRoleRequest {
                    name: format!("role-{i}"),
                    description: None,
                    permissions: Vec::new(),
                    parent_roles: Vec::new(),
                    ..Default::default()
                },
            )
            .expect("create role");
    }

    realm_id
}

#[test]
fn simulation_crash_after_record_deletion_cleans_residue() {
    let dir = tempfile::tempdir().expect("tempdir");

    let realm_id = {
        let (storage, identity, authz) = open_engines(dir.path());
        let tid = seed_realm(&identity, &authz);

        storage
            .delete(&system_realm_id(), &realm_record_key(&tid))
            .expect("delete realm record");

        assert!(
            count_residual_keys(storage.as_ref(), &tid) > 0,
            "expected residual cascade data after simulated crash"
        );

        tid
    };

    {
        let (storage, identity, _authz) = open_engines(dir.path());
        identity
            .delete_realm(&realm_id)
            .expect("idempotent delete after crash");

        let residual = count_residual_keys(storage.as_ref(), &realm_id);
        assert_eq!(
            residual, 0,
            "expected zero residual cascade keys after recovery, found {residual}"
        );
    }
}

#[test]
fn simulation_crash_mid_cascade_record_intact() {
    let dir = tempfile::tempdir().expect("tempdir");

    let realm_id = {
        let (storage, identity, authz) = open_engines(dir.path());
        let tid = seed_realm(&identity, &authz);

        identity
            .update_realm(
                &tid,
                &UpdateRealmRequest {
                    status: Some(RealmStatus::DeletingInProgress),
                    ..Default::default()
                },
            )
            .expect("stamp DeletingInProgress");

        let start = b"usr:id:".to_vec();
        let end = prefix_end(&start);
        let users = storage.scan(&tid, &start, &end).expect("scan users");
        for entry in users.iter().take(2) {
            storage
                .delete(&tid, &entry.key)
                .expect("delete partial user");
        }

        assert!(
            count_residual_keys(storage.as_ref(), &tid) > 0,
            "residual data must remain after partial cascade"
        );
        tid
    };

    {
        let (storage, identity, _authz) = open_engines(dir.path());
        identity
            .delete_realm(&realm_id)
            .expect("complete cascade on retry");
        assert_eq!(
            count_residual_keys(storage.as_ref(), &realm_id),
            0,
            "cascade must be fully cleaned on retry"
        );
    }
}

#[test]
fn simulation_delete_unknown_realm_returns_not_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_storage, identity, _authz) = open_engines(dir.path());

    let unknown = RealmId::generate();
    let err = identity
        .delete_realm(&unknown)
        .expect_err("unknown realm must error");
    assert!(
        matches!(err, IdentityError::RealmNotFound),
        "expected RealmNotFound, got {err:?}"
    );
}
