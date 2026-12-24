use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, PasswordPolicy, PepperConfig, PepperKey, RealmConfig,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const MASTER_KEY: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

fn pepper(version: u32) -> PepperConfig {
    let byte = u8::try_from(version).expect("a small version");
    PepperConfig {
        active_version: version,
        active_key: PepperKey::new(vec![byte; 32]).expect("key"),
        previous_version: None,
        previous_key: None,
    }
}

fn engine(data_dir: &Path, pepper: Option<PepperConfig>) -> EmbeddedIdentityEngine {
    std::env::set_var("HEARTH_MASTER_KEY", MASTER_KEY);
    let config = StorageConfig::production(data_dir.to_path_buf(), 64 << 20, 4 << 20, 10_000);
    let storage: Arc<dyn StorageEngine> =
        Arc::new(EmbeddedStorageEngine::open(config).expect("store"));
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    let config = IdentityConfig {
        credential: CredentialConfig {
            pepper,
            ..CredentialConfig::fast_for_testing()
        },
        ..IdentityConfig::default()
    };
    EmbeddedIdentityEngine::new(
        storage,
        clock,
        config,
        Arc::new(audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine")
}

fn store_with_passwords(data_dir: &Path, versions: &[Option<u32>]) -> RealmId {
    let request = CreateRealmRequest {
        name: "peppered".to_string(),
        config: None,
    };
    let realm = engine(data_dir, None)
        .create_realm(&request)
        .expect("realm")
        .id()
        .clone();
    for (n, version) in versions.iter().enumerate() {
        let engine = engine(data_dir, version.map(pepper));
        let request = CreateUserRequest {
            email: format!("user{n}@example.com"),
            display_name: "User".to_string(),
            ..CreateUserRequest::default()
        };
        let user = engine.create_user(&realm, &request).expect("user");
        let password = CleartextPassword::from_string("Correct-horse-7-battery".to_string());
        engine
            .set_password(&realm, user.id(), &password)
            .expect("password");
    }
    realm
}

fn report(dir: &Path, data_dir: &Path, pepper: &str) -> (Option<i32>, String) {
    let config = dir.join("hearth.yaml");
    std::fs::write(&config, format!("security:\n  password:\n{pepper}")).expect("config");
    let out = Command::new(env!("CARGO_BIN_EXE_hearth"))
        .args(["migrate", "rotate-pepper", "--data-dir"])
        .arg(data_dir)
        .arg("--config")
        .arg(&config)
        .env("HEARTH_MASTER_KEY", MASTER_KEY)
        .env("NO_COLOR", "1")
        .env_remove("HEARTH_KEK")
        .output()
        .expect("run hearth");
    let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    (out.status.code(), said)
}

fn yaml(version: u8, previous: Option<u8>) -> String {
    use std::fmt::Write as _;
    let key = |version: u8| format!("{version:02x}").repeat(32);
    let mut yaml = format!(
        "    pepper:\n      version: {version}\n      key_hex: \"{}\"\n",
        key(version)
    );
    if let Some(previous) = previous {
        let key = key(previous);
        write!(
            yaml,
            "      previous_version: {previous}\n      previous_key_hex: \"{key}\"\n"
        )
        .expect("write to a string");
    }
    yaml
}

#[test]
fn the_report_counts_the_passwords_of_each_pepper_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let realm = store_with_passwords(&data_dir, &[None, Some(1), Some(1), Some(2)]);

    let (code, said) = report(dir.path(), &data_dir, &yaml(2, Some(1)));
    assert_eq!(code, Some(1), "{said}");
    for part in [
        realm.as_uuid().to_string().as_str(),
        "4 password(s): 1 with the active pepper 2, 2 with pepper 1, 1 without a pepper",
        "Keep previous_version and previous_key_hex",
    ] {
        assert!(said.contains(part), "'{part}' is missing in: {said}");
    }

    let (code, said) = report(dir.path(), &data_dir, &yaml(2, None));
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("2 password(s) use pepper 1, which is not in the configuration"),
        "{said}"
    );
}

#[test]
fn a_finished_rotation_says_that_the_previous_pepper_can_go() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    store_with_passwords(&data_dir, &[Some(2)]);

    let (code, said) = report(dir.path(), &data_dir, &yaml(2, Some(1)));

    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("can be removed"), "{said}");
}

#[test]
fn an_earlier_password_with_the_previous_pepper_is_named_apart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let policy = PasswordPolicy {
        history_depth: Some(3),
        ..PasswordPolicy::default()
    };
    let request = CreateRealmRequest {
        name: "history".to_string(),
        config: Some(RealmConfig {
            password_policy: Some(policy),
            ..RealmConfig::default()
        }),
    };
    let created = engine(&data_dir, Some(pepper(1)));
    let realm = created.create_realm(&request).expect("realm").id().clone();
    let request = CreateUserRequest {
        email: "changed@example.com".to_string(),
        display_name: "User".to_string(),
        ..CreateUserRequest::default()
    };
    let user = created.create_user(&realm, &request).expect("user");
    let set = |engine: EmbeddedIdentityEngine, password: &str| {
        let password = CleartextPassword::from_string(password.to_string());
        engine
            .set_password(&realm, user.id(), &password)
            .expect("password");
    };
    set(created, "Correct-horse-7-battery");
    set(
        engine(&data_dir, Some(pepper(2))),
        "Another-horse-8-battery",
    );

    let (code, said) = report(dir.path(), &data_dir, &yaml(2, Some(1)));

    assert_eq!(code, Some(1), "{said}");
    for part in [
        "1 password(s): 1 with the active pepper 2, 0 without a pepper",
        "earlier passwords: 1 password(s): 0 with the active pepper 2, 1 with pepper 1",
        "can take one of them again",
    ] {
        assert!(said.contains(part), "'{part}' is missing in: {said}");
    }
    assert!(!said.contains("can be removed"), "{said}");
}

#[test]
fn a_configuration_without_a_pepper_is_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    store_with_passwords(&data_dir, &[Some(1)]);

    let (code, said) = report(dir.path(), &data_dir, "    kdf: {}\n");

    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("security.password.pepper"), "{said}");
}
