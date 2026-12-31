use std::collections::BTreeSet;
use std::sync::Arc;

use super::{agents, hashing, off_thread, IdentityFacade, FACADE_METHODS};
use crate::audit::{
    Actor, AuditAction, AuditContext, AuditEngine, AuditQuery, EmbeddedAuditEngine,
};
use crate::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use crate::identity::credentials::CredentialConfig;
use crate::identity::prelude::*;
use crate::identity::{CreateRealmRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityError};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const NOT_ON_FACADE: &[&str] = &[
    "apply_passkey_prompt",
    "check_room_for_user",
    "create_agent",
    "create_declared_user",
    "create_session",
    "export_all_consents",
    "export_all_credentials",
    "export_all_federation_links",
    "export_all_invitations",
    "export_all_mfa_factors",
    "export_all_organization_memberships",
    "export_all_scim_mappings",
    "export_all_users",
    "export_revocations",
    "export_totp_factor",
    "import_records",
    "preview_records",
    "read_snapshot",
    "read_view",
    "remove_client_for_import",
    "remove_moved_user",
    "remove_unfinished_copy",
    "request_magic_link",
    "start_webauthn_registration",
    "sweep_approval_requests",
    "sweep_expired_kinds",
    "validate_magic_link",
    "web_cookie_secret",
];

fn trait_methods() -> BTreeSet<String> {
    let identity = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/identity");
    let mut files: Vec<_> = std::fs::read_dir(identity.join("api"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.sort();
    files.push(identity.join("mod.rs"));
    let mut methods = BTreeSet::new();
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        for name in methods_of_traits(&source) {
            assert!(methods.insert(name.clone()), "{name} is declared twice");
        }
    }
    methods
}

fn methods_of_traits(source: &str) -> Vec<String> {
    let mut methods = Vec::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        if !line.starts_with("pub trait ") {
            continue;
        }
        let mut header = line.trim_end();
        while !header.ends_with('{') && !header.ends_with("{}") {
            match lines.next() {
                Some(next) => header = next.trim_end(),
                None => return methods,
            }
        }
        if header.ends_with("{}") {
            continue;
        }
        for line in lines.by_ref() {
            if line == "}" {
                break;
            }
            if let Some(rest) = line.strip_prefix("    fn ") {
                methods.push(rest.split(['(', '<']).next().unwrap().to_owned());
            }
        }
    }
    methods
}

#[test]
fn every_public_trait_of_a_file_gives_its_methods() {
    let source = "pub trait RealmEngine: Send + Sync {}\n\
                  \n\
                  trait Private {\n    fn hidden(&self);\n}\n\
                  \n\
                  pub trait UserEngine: Send + Sync {\n\
                  \x20   fn get_user(&self) -> u8;\n\
                  \n\
                  \x20   fn count<T>(&self) -> u64 {\n\
                  \x20       0\n\
                  \x20   }\n\
                  }\n\
                  \n\
                  pub trait IdentityEngine:\n\
                  \x20   RealmEngine\n\
                  \x20   + UserEngine\n\
                  {\n\
                  \x20   fn create_realm(&self);\n\
                  }\n\
                  \n\
                  pub trait Empty: Send {}\n";
    assert_eq!(
        methods_of_traits(source),
        vec!["get_user", "count", "create_realm"]
    );
}

fn engine() -> (tempfile::TempDir, Arc<dyn IdentityEngine>, RealmId) {
    let (dir, engine, realm, _audit) = audited_engine();
    (dir, engine, realm)
}

fn audited_engine() -> (
    tempfile::TempDir,
    Arc<dyn IdentityEngine>,
    RealmId,
    Arc<dyn AuditEngine>,
) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&audit),
    )
    .unwrap();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("facade-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .unwrap()
        .id()
        .clone();
    (dir, Arc::new(engine), realm, audit)
}

#[test]
fn the_facade_lists_every_engine_method_once() {
    let listed = [
        FACADE_METHODS,
        agents::FACADE_METHODS,
        hashing::FACADE_METHODS,
    ]
    .concat();
    let unique: BTreeSet<String> = listed.iter().map(|name| (*name).to_owned()).collect();
    assert_eq!(unique.len(), listed.len(), "a method is listed twice");
    let mut expected = trait_methods();
    for name in NOT_ON_FACADE {
        assert!(
            expected.remove(*name),
            "{name} is no longer an engine method"
        );
    }
    assert_eq!(unique, expected);
}

#[tokio::test]
async fn a_blocking_call_runs_off_the_calling_thread() {
    let caller = std::thread::current().id();
    let ran_on = off_thread("probe", None, || Ok(std::thread::current().id()))
        .await
        .unwrap();
    assert_ne!(ran_on, caller);
}

#[tokio::test]
async fn a_panicking_call_becomes_an_internal_error() {
    let result: Result<(), IdentityError> =
        off_thread("probe", None, || panic!("engine bug")).await;
    match result {
        Err(IdentityError::Internal { reason }) => assert!(reason.contains("probe"), "{reason}"),
        other => panic!("expected an internal error, got {other:?}"),
    }
}

#[tokio::test]
async fn an_async_method_returns_what_the_engine_returns() {
    let (_dir, engine, realm) = engine();
    let facade = IdentityFacade::new(Arc::clone(&engine));
    let through_facade = facade.get_realm(&realm).await.unwrap().unwrap();
    let direct = engine.get_realm(&realm).unwrap().unwrap();
    assert_eq!(through_facade.id(), direct.id());
    assert_eq!(through_facade.name(), direct.name());
    let missing = RealmId::new(uuid::Uuid::new_v4());
    assert!(facade.get_realm(&missing).await.unwrap().is_none());
}

#[tokio::test]
async fn an_engine_error_comes_back_unchanged() {
    let (_dir, engine, _realm) = engine();
    let facade = IdentityFacade::from(engine);
    let missing = RealmId::new(uuid::Uuid::new_v4());
    let error = facade
        .update_realm(&missing, &crate::identity::UpdateRealmRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(error, IdentityError::RealmNotFound), "{error:?}");
}

#[tokio::test]
async fn a_call_that_cannot_fail_in_the_engine_is_wrapped_in_ok() {
    let (_dir, engine, _realm) = engine();
    let facade = IdentityFacade::new(Arc::clone(&engine));
    assert_eq!(
        facade.is_storage_healthy().await.unwrap(),
        engine.is_storage_healthy()
    );
    assert_eq!(
        facade.oidc_discovery().await.unwrap().issuer,
        engine.oidc_discovery().issuer
    );
}

#[test]
fn a_hot_path_method_answers_without_a_runtime() {
    let (_dir, engine, realm) = engine();
    let facade = IdentityFacade::new(engine);
    let error = facade.validate_token(&realm, "not-a-token").unwrap_err();
    assert!(
        !matches!(error, IdentityError::Internal { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_change_made_through_an_acting_facade_names_the_person() {
    let (_dir, engine, realm, audit) = audited_engine();
    let facade = IdentityFacade::new(engine);
    let admin = UserId::generate();
    let as_admin = facade.acting_as(AuditContext {
        actor: Actor::User(admin.clone()),
        metadata: None,
    });
    let request = |email: &str| crate::identity::CreateUserRequest {
        email: email.to_owned(),
        display_name: "User".to_owned(),
        first_name: "Some".to_owned(),
        last_name: "User".to_owned(),
        attributes: std::collections::BTreeMap::new(),
    };
    let by_admin = as_admin
        .create_user(&realm, &request("a@example.com"))
        .await
        .unwrap();
    let by_nobody = facade
        .create_user(&realm, &request("b@example.com"))
        .await
        .unwrap();

    let events = audit
        .query(&AuditQuery {
            action: Some(AuditAction::UserCreated),
            ..AuditQuery::for_realm(realm)
        })
        .unwrap();
    let written: std::collections::BTreeMap<_, _> = events
        .iter()
        .map(|e| (e.resource_id.clone(), e.actor.clone()))
        .collect();
    let expected = [
        (by_admin.id(), admin.as_uuid().to_string()),
        (by_nobody.id(), "system".to_owned()),
    ]
    .map(|(user, actor)| (user.as_uuid().to_string(), actor));
    assert_eq!(written, expected.into());
}

#[tokio::test]
async fn a_call_over_the_limit_waits_and_a_full_queue_refuses_it() {
    use super::off_thread::{
        off_thread, ADMITTED_CALLS, MAX_IDENTITY_CALLS, MAX_WAITING_IDENTITY_CALLS, RUNNING_CALLS,
    };
    let running = RUNNING_CALLS
        .try_acquire_many(u32::try_from(MAX_IDENTITY_CALLS).unwrap())
        .unwrap();
    let mut waiting = Box::pin(off_thread("test", None, || Ok(7)));
    let soon = std::time::Duration::from_millis(50);
    assert!(matches!(
        tokio::time::timeout(soon, waiting.as_mut()).await,
        Err(tokio::time::error::Elapsed { .. })
    ));

    let rest = MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS - 1;
    let queue = ADMITTED_CALLS
        .try_acquire_many(u32::try_from(rest).unwrap())
        .unwrap();
    let refused = off_thread("test", None, || Ok(8)).await.unwrap_err();
    assert!(
        refused.to_string().contains("identity calls run"),
        "{refused}"
    );

    drop((queue, running));
    assert_eq!(waiting.await.unwrap(), 7);
}

#[tokio::test(start_paused = true)]
async fn calls_that_arrive_together_share_threads_when_calls_end() {
    use super::off_thread::{off_thread, MAX_IDENTITY_CALLS, USUAL_CALLS};
    let (end_one, may_end) = std::sync::mpsc::channel();
    let may_end = std::sync::Arc::new(std::sync::Mutex::new(may_end));
    let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
    let burst: Vec<_> = (0..MAX_IDENTITY_CALLS)
        .map(|_| {
            let (may_end, started) = (std::sync::Arc::clone(&may_end), started.clone());
            tokio::spawn(off_thread("short", None, move || {
                started.send(std::thread::current().id()).unwrap();
                may_end.lock().unwrap().recv().unwrap();
                Ok(())
            }))
        })
        .collect();
    let mut threads = std::collections::HashSet::new();
    for _ in 0..USUAL_CALLS {
        threads.insert(starts.recv().await.unwrap());
    }
    for _ in 0..MAX_IDENTITY_CALLS {
        tokio::task::yield_now().await;
    }
    for _ in 0..MAX_IDENTITY_CALLS {
        end_one.send(()).unwrap();
    }
    for call in burst {
        call.await.unwrap().unwrap();
    }
    while let Ok(thread) = starts.try_recv() {
        threads.insert(thread);
    }
    let used = threads.len();
    assert!(used < 2 * USUAL_CALLS, "the burst used {used} threads");
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_that_wait_for_each_other_all_get_a_thread() {
    use super::off_thread::{off_thread, MAX_IDENTITY_CALLS};
    let all = std::sync::Arc::new(std::sync::Barrier::new(MAX_IDENTITY_CALLS));
    let calls: Vec<_> = (0..MAX_IDENTITY_CALLS)
        .map(|_| {
            let all = std::sync::Arc::clone(&all);
            tokio::spawn(off_thread("waits", None, move || {
                all.wait();
                Ok(())
            }))
        })
        .collect();
    for call in calls {
        tokio::time::timeout(std::time::Duration::from_secs(30), call)
            .await
            .expect("in time")
            .unwrap()
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_that_wait_for_a_password_hash_leave_places_for_the_others() {
    use super::off_thread::{
        ADMITTED_CALLS, MAX_IDENTITY_CALLS, MAX_WAITING_IDENTITY_CALLS, RUNNING_CALLS,
    };
    use crate::identity::kdf_gate::{without_permit, KdfGate, KdfGateConfig, KdfGateError};
    const WAITING: usize = 64;

    async fn in_time<T>(wait: impl std::future::Future<Output = T>) -> T {
        let limit = std::time::Duration::from_secs(20);
        tokio::time::timeout(limit, wait).await.expect("in time")
    }

    let gate = KdfGate::new(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: std::time::Duration::from_secs(20),
        ..KdfGateConfig::default()
    });
    let realm = RealmId::generate();
    let (answer, lookup) = tokio::sync::watch::channel(false);
    let (started, mut looks_up) = tokio::sync::mpsc::unbounded_channel();
    let slow_call = |account: usize| {
        let (gate, realm) = (gate.clone(), realm.clone());
        let (mut lookup, started) = (lookup.clone(), started.clone());
        let call = move || {
            Ok(without_permit(&realm, &account.to_string(), || {
                started.send(()).unwrap();
                let answered = lookup.wait_for(|answered| *answered);
                drop(tokio::runtime::Handle::current().block_on(answered));
            }))
        };
        tokio::spawn(async move { gate.admitted(off_thread("slow", None, call)).await })
    };

    let slow: Vec<_> = (0..WAITING).map(slow_call).collect();
    for _ in 0..WAITING {
        in_time(looks_up.recv()).await.unwrap();
    }
    let refused = in_time(slow_call(WAITING)).await.unwrap().unwrap().unwrap();
    assert!(matches!(refused, Err(KdfGateError::Overloaded { .. })));
    assert_eq!(
        RUNNING_CALLS.available_permits(),
        MAX_IDENTITY_CALLS - WAITING
    );
    assert_eq!(
        in_time(off_thread("other", None, || Ok(1))).await.unwrap(),
        1
    );

    let only_hash_permit = in_time(gate.admit()).await.unwrap();
    answer.send_replace(true);
    assert_eq!(
        in_time(off_thread("other", None, || Ok(2))).await.unwrap(),
        2
    );
    drop(only_hash_permit);
    for call in slow {
        in_time(call).await.unwrap().unwrap().unwrap().unwrap();
    }
    assert_eq!(RUNNING_CALLS.available_permits(), MAX_IDENTITY_CALLS);
    assert_eq!(
        ADMITTED_CALLS.available_permits(),
        MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS
    );
}

#[tokio::test]
async fn a_call_refused_after_a_write_of_its_request_has_an_unknown_outcome() {
    use super::off_thread::{ADMITTED_CALLS, MAX_IDENTITY_CALLS, MAX_WAITING_IDENTITY_CALLS};
    use crate::storage::{RetryClass, WriteTrace};

    async fn refused_after(first: fn()) -> Option<RetryClass> {
        WriteTrace::over_request(async {
            let write = move || {
                first();
                Ok(())
            };
            off_thread("test", None, write).await.unwrap();
            let all = MAX_IDENTITY_CALLS + MAX_WAITING_IDENTITY_CALLS;
            let _full = ADMITTED_CALLS
                .try_acquire_many(u32::try_from(all).unwrap())
                .unwrap();
            match off_thread("test", None, || Ok(())).await.unwrap_err() {
                IdentityError::Storage(e) => e
                    .downcast_ref::<crate::storage::StorageError>()
                    .and_then(crate::storage::StorageError::retry_class),
                _ => None,
            }
        })
        .await
    }

    assert_eq!(refused_after(|| ()).await, Some(RetryClass::Unavailable));
    assert_eq!(
        refused_after(WriteTrace::note_write).await,
        Some(RetryClass::OutcomeUnknown)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_during_a_stall_of_writes_does_not_wait_for_each_of_them() {
    use super::off_thread::off_thread;
    const STALLED: usize = 400;
    let (end, may_end) = std::sync::mpsc::channel::<()>();
    let may_end = std::sync::Arc::new(std::sync::Mutex::new(may_end));
    let calls: Vec<_> = (0..STALLED)
        .map(|_| {
            let may_end = std::sync::Arc::clone(&may_end);
            tokio::spawn(off_thread("stalled", None, move || {
                let _ = may_end.lock().unwrap().recv();
                Ok(())
            }))
        })
        .collect();
    tokio::task::yield_now().await;
    let started = std::time::Instant::now();
    off_thread("read", None, || Ok(())).await.unwrap();
    let waited = started.elapsed();
    drop(end);
    for call in calls {
        call.await.unwrap().unwrap();
    }
    assert!(
        waited < std::time::Duration::from_millis(500),
        "a read waited {waited:?} behind {STALLED} stalled calls"
    );
}
