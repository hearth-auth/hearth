use hearth_test_support::common;

use std::collections::HashMap;

use hearth::config::reconcile::{reconcile_realms, seed_demo_realms};
use hearth::config::{Config, DemoConfig, RealmYamlConfig, SeedingYamlConfig};
use hearth::identity::{CleartextPassword, IdentityEngine, UserStatus};
use hearth::rbac::RbacEngine;

const SHARED_PASSWORD: &str = "DemoPassw0rd!";

fn reconcile_and_seed(identity: &dyn IdentityEngine, rbac: &dyn RbacEngine, config: &Config) {
    reconcile_realms(identity, rbac, config).expect("reconcile must succeed");
    seed_demo_realms(identity, config);
}

fn config_with_seeding(
    realm_name: &str,
    users: u64,
    email_domain: &str,
    demo_enabled: bool,
) -> Config {
    let mut config = Config::dev();
    config.demo = DemoConfig {
        enabled: demo_enabled,
        password: Some(SHARED_PASSWORD.to_string()),
    };
    let realm_cfg = RealmYamlConfig {
        seeding: Some(SeedingYamlConfig {
            users,
            email_domain: Some(email_domain.to_string()),
            display_name_prefix: None,
            email_verified: None,
        }),
        ..Default::default()
    };
    let mut realms = HashMap::new();
    realms.insert(realm_name.to_string(), realm_cfg);
    config.realms = Some(realms);
    config
}

#[tokio::test]
async fn seeding_creates_users_sharing_demo_password() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let config = config_with_seeding("acme", 50, "acme.demo", true);
    reconcile_and_seed(identity, rbac, &config);

    let realm = identity
        .get_realm_by_name("acme")
        .expect("get_realm_by_name")
        .expect("realm must exist after reconcile");

    let page = identity
        .list_users(realm.id(), &hearth::core::PageRequest::new(0, 100))
        .expect("list_users");
    assert_eq!(page.items.len(), 50, "seeding.users must create 50 users");

    for email in ["user0000001@acme.demo", "user0000050@acme.demo"] {
        let user = identity
            .get_user_by_email(realm.id(), email)
            .expect("get_user_by_email")
            .unwrap_or_else(|| panic!("seed user {email} must exist"));
        assert_eq!(user.status(), UserStatus::Active, "{email} must be Active");
        assert!(user.email_verified(), "{email} must be email-verified");

        let ok = identity
            .verify_password(
                realm.id(),
                user.id(),
                &CleartextPassword::from_string(SHARED_PASSWORD.to_string()),
            )
            .expect("verify_password");
        assert!(ok, "shared demo password must authenticate {email}");
    }

    let first = identity
        .get_user_by_email(realm.id(), "user0000001@acme.demo")
        .expect("get_user_by_email")
        .expect("first user exists");
    let bad = identity
        .verify_password(
            realm.id(),
            first.id(),
            &CleartextPassword::from_string("not-the-password".to_string()),
        )
        .expect("verify_password");
    assert!(!bad, "wrong password must not authenticate a seeded user");
}

#[tokio::test]
async fn seeding_skipped_when_demo_disabled() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let config = config_with_seeding("prod-like", 25, "prod.demo", false);
    reconcile_and_seed(identity, rbac, &config);

    let realm = identity
        .get_realm_by_name("prod-like")
        .expect("get_realm_by_name")
        .expect("declared realm must still be created");

    let page = identity
        .list_users(realm.id(), &hearth::core::PageRequest::new(0, 100))
        .expect("list_users");
    assert!(
        page.items.is_empty(),
        "no users may be seeded when demo.enabled is false"
    );
}

#[tokio::test]
async fn seeding_is_idempotent_and_resumable() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let config20 = config_with_seeding("grow", 20, "grow.demo", true);
    reconcile_and_seed(identity, rbac, &config20);

    let realm = identity
        .get_realm_by_name("grow")
        .expect("get_realm_by_name")
        .expect("realm exists");

    let count = |id: &hearth::core::RealmId| -> usize {
        let total = identity
            .list_users(
                id,
                &hearth::core::PageRequest::new(0, hearth::core::MAX_PAGE_LIMIT),
            )
            .expect("list_users")
            .total;
        usize::try_from(total).expect("total fits usize")
    };
    assert_eq!(count(realm.id()), 20, "first run seeds 20");

    reconcile_and_seed(identity, rbac, &config20);
    assert_eq!(
        count(realm.id()),
        20,
        "re-run at same count must not duplicate"
    );

    let config50 = config_with_seeding("grow", 50, "grow.demo", true);
    reconcile_and_seed(identity, rbac, &config50);
    assert_eq!(
        count(realm.id()),
        50,
        "raising the count seeds only the delta"
    );
}

#[tokio::test]
async fn seeding_large_count_crosses_flush_boundary() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let config = config_with_seeding("bigco", 20_000, "bigco.demo", true);
    reconcile_and_seed(identity, rbac, &config);

    let realm = identity
        .get_realm_by_name("bigco")
        .expect("get_realm_by_name")
        .expect("realm must exist");

    for idx in [1u32, 9_999, 20_000] {
        let email = format!("user{idx:07}@bigco.demo");
        let user = identity
            .get_user_by_email(realm.id(), &email)
            .expect("get_user_by_email")
            .unwrap_or_else(|| panic!("seed user {email} must exist"));
        assert_eq!(user.status(), UserStatus::Active, "{email} must be Active");
        let ok = identity
            .verify_password(
                realm.id(),
                user.id(),
                &CleartextPassword::from_string(SHARED_PASSWORD.to_string()),
            )
            .expect("verify_password");
        assert!(ok, "shared password must authenticate {email}");
    }

    assert!(
        identity
            .get_user_by_email(realm.id(), "user0020001@bigco.demo")
            .expect("get_user_by_email")
            .is_none(),
        "must not seed beyond target_count"
    );
}

#[test]
fn example_large_scale_demo_config_parses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/large-scale-demo/hearth.yaml"
    );
    let config = Config::from_file_as_dev(std::path::Path::new(path))
        .expect("examples/large-scale-demo/hearth.yaml must parse and validate");

    assert!(config.demo.enabled, "example must enable demo mode");
    let realms = config.realms.expect("example must declare realms");
    let total: u64 = realms
        .values()
        .filter_map(|r| r.seeding.as_ref())
        .map(|s| s.users)
        .sum();
    assert!(
        total >= 1_000_000,
        "example must seed at least 1M users across realms (got {total})"
    );
}

#[test]
fn loadtest_corpus_config_is_large_by_default() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/loadtest/loadtest-corpus.yaml");
    let config = Config::from_file_as_dev(std::path::Path::new(path))
        .expect("loadtest/loadtest-corpus.yaml must parse and validate");

    assert!(config.demo.enabled, "loadtest corpus must enable demo mode");
    assert_eq!(
        config.security.load_test_unthrottled,
        Some(true),
        "loadtest corpus must disable rate limiters (loopback-only)"
    );

    let realms = config.realms.expect("loadtest corpus must declare realms");
    let total: u64 = realms
        .values()
        .filter_map(|r| r.seeding.as_ref())
        .map(|s| s.users)
        .sum();
    assert!(
        total >= 500_000,
        "default loadtest corpus must seed a large dataset (got {total})"
    );
}

#[test]
fn shipped_example_configs_parse() {
    for relative in [
        "examples/large-scale-demo/hearth.yaml",
        "examples/full-stack-demo/hearth.yaml",
        "loadtest/loadtest-corpus.yaml",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        if let Err(error) = Config::from_file_as_dev(&path) {
            panic!("{relative} must parse and validate: {error:?}");
        }
    }
}

#[tokio::test]
async fn a_user_of_the_file_who_changed_the_address_does_not_come_back_as_a_second_account() {
    use hearth::core::{Clock as _, FakeClock, SystemClock};
    use std::sync::Arc;

    let clock = Arc::new(FakeClock::new(SystemClock.now()));
    let harness = common::TestHarness::in_process_with_clock(Arc::clone(&clock) as _)
        .await
        .expect("harness");
    let (identity, rbac) = (harness.identity(), harness.rbac());
    let start = |roles: &[&str]| {
        let user = hearth::config::SeedUserYamlConfig {
            email: "boss@corp.example".to_string(),
            display_name: "Boss".to_string(),
            password: "First-file-pass-77".to_string(),
            roles: roles.iter().map(ToString::to_string).collect(),
            email_verified: true,
            attributes: std::collections::BTreeMap::default(),
        };
        let realm = RealmYamlConfig {
            seed_users: Some(vec![user]),
            ..Default::default()
        };
        let mut config = Config::dev();
        config.realms = Some(HashMap::from([("acme".to_string(), realm)]));
        reconcile_realms(identity, rbac, &config)
    };
    start(&["realm.admin"]).expect("first start");
    let realm = identity.get_realm_by_name("acme").expect("read");
    let realm = realm.expect("realm").id().clone();
    let found = |email: &str| identity.get_user_by_email(&realm, email).expect("read");
    let boss = found("boss@corp.example").expect("the user of the file");
    let request = hearth::identity::UpdateUserRequest {
        email: Some("boss@new.example".to_string()),
        ..Default::default()
    };
    let changed = identity.update_user(&realm, boss.id(), &request);
    changed.expect("change the address");

    for days in [0, 91] {
        clock.advance(days * 24 * 60 * 60 * 1_000_000);
        start(&["realm.admin"]).expect("next start");
        assert!(found("boss@corp.example").is_none(), "after {days} days");
    }
    assert_eq!(found("boss@new.example").expect("the user").id(), boss.id());

    identity.delete_user(&realm, boss.id()).expect("delete");
    let refused = start(&["realm.admin"]).expect_err("the address is reserved");
    assert!(refused.to_string().contains("was deleted"), "{refused}");
    assert!(found("boss@corp.example").is_none());
}
