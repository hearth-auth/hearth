#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use super::{off_thread, IdentityFacade, FACADE_METHODS};
use crate::audit::{AuditEngine, EmbeddedAuditEngine};
use crate::core::{Clock, FakeClock, RealmId, Timestamp};
use crate::identity::credentials::CredentialConfig;
use crate::identity::prelude::*;
use crate::identity::{CreateRealmRequest, EmbeddedIdentityEngine, IdentityConfig, IdentityError};
use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const NOT_ON_FACADE: &[&str] = &[
    "export_all_consents",
    "export_all_credentials",
    "export_all_federation_links",
    "export_all_invitations",
    "export_all_mfa_factors",
    "export_all_organization_memberships",
    "export_all_scim_mappings",
    "export_all_users",
    "export_revocations",
    "import_records",
    "read_snapshot",
    "read_view",
];

fn trait_methods() -> BTreeSet<String> {
    let identity = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/identity");
    let mut files = vec![identity.join("mod.rs")];
    if let Ok(entries) = std::fs::read_dir(identity.join("api")) {
        let mut api: Vec<_> = entries
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            .collect();
        api.sort();
        files.extend(api);
    }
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
        audit,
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
    (dir, Arc::new(engine), realm)
}

#[test]
fn the_facade_lists_every_engine_method_once() {
    let listed: Vec<&str> = FACADE_METHODS.to_vec();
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
    let ran_on = off_thread("probe", || Ok(std::thread::current().id()))
        .await
        .unwrap();
    assert_ne!(ran_on, caller);
}

#[tokio::test]
async fn a_panicking_call_becomes_an_internal_error() {
    let result: Result<(), IdentityError> = off_thread("probe", || panic!("engine bug")).await;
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
