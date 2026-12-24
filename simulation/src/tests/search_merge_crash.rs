use std::path::Path;
use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::core::{Clock, PageRequest, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::search::SortDir;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, UpdateUserRequest, User,
};
use hearth::storage::{EmbeddedStorageEngine, Fs, RealFs, StorageConfig, StorageEngine};

use crate::{FaultFs, Unsynced};

const USERS: usize = 40;

fn open(dir: &Path, fs: Arc<dyn Fs>) -> EmbeddedIdentityEngine {
    let mut config = StorageConfig::production(dir.to_path_buf(), 1 << 26, 1 << 26, 1_000);
    config.dev_mode = true;
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open_with_fs(config, fs).expect("open"));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let audit = EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    EmbeddedIdentityEngine::new(storage, clock, config, Arc::new(audit)).expect("identity")
}

fn long_name(seed: usize) -> String {
    let mut x = u64::try_from(seed).expect("seed") + 1;
    let letter = |_| {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        char::from(b'a' + u8::try_from((x >> 33) % 26).expect("letter"))
    };
    (0..240).map(letter).collect()
}

fn merge_all(engine: &EmbeddedIdentityEngine, realm: &RealmId) {
    while engine.merge_search_index(realm, 1_024).expect("merge") > 0 {}
}

fn realm_with_a_backlog(dir: &Path) -> (RealmId, Vec<User>) {
    let engine = open(dir, Arc::new(RealFs));
    let request = CreateRealmRequest {
        name: "acme".to_string(),
        config: None,
    };
    let realm = engine.create_realm(&request).expect("realm").id().clone();
    let users = (0..USERS).map(|i| {
        let request = CreateUserRequest {
            email: format!("user{i}@example.com"),
            display_name: long_name(i),
            ..Default::default()
        };
        engine.create_user(&realm, &request).expect("user")
    });
    let mut users: Vec<User> = users.collect();
    merge_all(&engine, &realm);
    for (i, user) in users.iter_mut().enumerate().take(USERS - 10) {
        let request = UpdateUserRequest {
            display_name: Some(long_name(1_000 + i)),
            ..UpdateUserRequest::default()
        };
        *user = engine
            .update_user(&realm, user.id(), &request)
            .expect("rename");
    }
    (realm, users)
}

fn emails_with(engine: &EmbeddedIdentityEngine, realm: &RealmId, text: &str) -> Vec<String> {
    let page = PageRequest::new(0, 50);
    let found = engine.search_users(realm, text, &page, None, SortDir::Asc);
    let found = found.expect("search").items;
    found.iter().map(|user| user.email().to_string()).collect()
}

fn assert_names(engine: &EmbeddedIdentityEngine, realm: &RealmId, users: &[User], when: &str) {
    for (i, user) in users.iter().enumerate() {
        let name = &user.display_name()[100..130];
        assert_eq!(emails_with(engine, realm, name), [user.email()], "{when}");
        if i < USERS - 10 {
            let old = &long_name(i)[100..130];
            assert_eq!(emails_with(engine, realm, old), [""; 0], "{when}: old name");
        }
    }
}

fn copy_of(from: &Path) -> tempfile::TempDir {
    let to = tempfile::tempdir().expect("tempdir");
    for entry in std::fs::read_dir(from).expect("list") {
        let entry = entry.expect("entry");
        std::fs::copy(entry.path(), to.path().join(entry.file_name())).expect("copy");
    }
    to
}

#[test]
fn simulation_a_search_merge_cut_at_any_change_loses_no_name() {
    let source = tempfile::tempdir().expect("tempdir");
    let (realm, users) = realm_with_a_backlog(source.path());
    for unsynced in [Unsynced::Lost, Unsynced::DeletionsKept] {
        for cut in 0.. {
            let dir = copy_of(source.path());
            let fs = Arc::new(FaultFs::with_power_loss(unsynced));
            fs.sync_dir(dir.path()).expect("take over the files");
            let engine = open(dir.path(), Arc::clone(&fs) as _);
            fs.config.kill_after_ops(cut);
            let merged = engine.merge_search_index(&realm, 1_024);
            let killed = fs.config.killed();
            let disk = tempfile::tempdir().expect("tempdir");
            fs.disk_after_power_loss(disk.path()).expect("write disk");
            drop(engine);

            for (dir, what) in [(dir.path(), "kill"), (disk.path(), "power loss")] {
                let when = format!("{unsynced:?}, {what} at change {cut}");
                let engine = open(dir, Arc::new(RealFs));
                assert_names(&engine, &realm, &users, &when);
                merge_all(&engine, &realm);
                assert_names(&engine, &realm, &users, &format!("{when}, merged again"));
            }
            if !killed {
                assert_eq!(merged.expect("merge"), USERS - 10);
                assert!(cut > 5, "the merge makes only {cut} changes");
                break;
            }
        }
    }
}
