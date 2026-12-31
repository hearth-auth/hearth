use hearth_test_support::common;

use std::collections::HashMap;

use hearth::config::reconcile::reconcile_realms;
use hearth::config::{Config, RealmYamlConfig, SeedUserYamlConfig};
use hearth::identity::UserStatus;

fn config_with_seed_users(realm_name: &str, seed_users: Vec<SeedUserYamlConfig>) -> Config {
    let mut config = Config::dev();
    let realm_cfg = RealmYamlConfig {
        seed_users: Some(seed_users),
        ..Default::default()
    };
    let mut realms = HashMap::new();
    realms.insert(realm_name.to_string(), realm_cfg);
    config.realms = Some(realms);
    config
}

#[tokio::test]
async fn seed_users_created_with_active_status_and_roles() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let seed_users = vec![SeedUserYamlConfig {
        email: "alice@seed.test".to_string(),
        display_name: "Alice Seed".to_string(),
        password: "S33dP@ssword!".to_string(),
        roles: vec!["realm.admin".to_string()],
        email_verified: true,
        attributes: [("team".to_string(), "ops".to_string())].into(),
    }];

    let config = config_with_seed_users("acme", seed_users);
    reconcile_realms(identity, rbac, &config).expect("reconcile must succeed");

    let realm = identity
        .get_realm_by_name("acme")
        .expect("get_realm_by_name")
        .expect("realm must exist after reconcile");

    let user = identity
        .get_user_by_email(realm.id(), "alice@seed.test")
        .expect("get_user_by_email")
        .expect("seed user must be created");

    assert_eq!(user.display_name(), "Alice Seed");
    assert_eq!(user.attributes()["team"], "ops");
    assert_eq!(
        user.status(),
        UserStatus::Active,
        "seed user must be activated by reconcile"
    );

    let admin_role = rbac
        .get_role_by_name(realm.id(), "realm.admin")
        .expect("get_role_by_name")
        .expect("realm.admin seed role must exist after reconcile");

    let assignments = rbac
        .list_user_assignments(realm.id(), user.id())
        .expect("list_user_assignments");

    let has_admin = assignments.iter().any(|a| a.role_id == admin_role.id);
    assert!(has_admin, "realm.admin must be assigned to the seed user");
}

#[tokio::test]
async fn a_seed_user_whose_address_is_not_verified_waits_for_the_verification() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let seed_users = vec![SeedUserYamlConfig {
        email: "carol@seed.test".to_string(),
        display_name: "Carol Seed".to_string(),
        password: "S33dP@ssword!".to_string(),
        roles: vec!["realm.admin".to_string()],
        email_verified: false,
        attributes: std::collections::BTreeMap::default(),
    }];
    let config = config_with_seed_users("waiting", seed_users);
    let status = || {
        reconcile_realms(identity, harness.rbac(), &config).expect("reconcile");
        let realm = identity.get_realm_by_name("waiting").expect("lookup");
        let realm = realm.expect("realm").id().clone();
        let user = identity.get_user_by_email(&realm, "carol@seed.test");
        let user = user.expect("lookup").expect("seed user");
        (realm, user.id().clone(), user.status())
    };
    let (realm, user, first) = status();
    assert_eq!(first, UserStatus::PendingVerification);

    let activate = hearth::identity::UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..Default::default()
    };
    let activated = identity.update_user(&realm, &user, &activate);
    activated.expect("the address is verified");
    assert_eq!(status().2, UserStatus::Active, "a later start keeps it");
}

#[tokio::test]
async fn reconcile_seed_users_is_idempotent() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let seed_users = vec![SeedUserYamlConfig {
        email: "bob@seed.test".to_string(),
        display_name: "Bob Seed".to_string(),
        password: "S33dP@ssword!".to_string(),
        roles: vec!["realm.admin".to_string()],
        email_verified: true,
        attributes: std::collections::BTreeMap::default(),
    }];

    let config = config_with_seed_users("idempotent", seed_users);

    reconcile_realms(identity, rbac, &config).expect("first reconcile must succeed");

    reconcile_realms(identity, rbac, &config).expect("second reconcile must succeed");

    let realm = identity
        .get_realm_by_name("idempotent")
        .expect("get_realm_by_name")
        .expect("realm must exist");

    let page = identity
        .list_users(realm.id(), &hearth::core::PageRequest::new(0, 100))
        .expect("list_users");

    assert_eq!(
        page.items.len(),
        1,
        "second reconcile must not duplicate the seed user"
    );
}

#[tokio::test]
async fn invalid_role_name_does_not_abort_reconcile() {
    let harness = common::TestHarness::in_process().await.expect("harness");
    let identity = harness.identity();
    let rbac = harness.rbac();

    let seed_users = vec![SeedUserYamlConfig {
        email: "carol@seed.test".to_string(),
        display_name: "Carol Seed".to_string(),
        password: "S33dP@ssword!".to_string(),
        roles: vec!["nonexistent.role.xyz".to_string()],
        email_verified: true,
        attributes: std::collections::BTreeMap::default(),
    }];

    let config = config_with_seed_users("warn-realm", seed_users);

    let result = reconcile_realms(identity, rbac, &config);
    assert!(
        result.is_ok(),
        "reconcile must not abort on unknown role name; got: {result:?}"
    );

    let realm = identity
        .get_realm_by_name("warn-realm")
        .expect("get_realm_by_name")
        .expect("realm must still be created");

    let user = identity
        .get_user_by_email(realm.id(), "carol@seed.test")
        .expect("get_user_by_email")
        .expect("seed user must be created even when role name is invalid");

    assert_eq!(
        user.status(),
        UserStatus::Active,
        "user must be Active despite the missing role"
    );

    let assignments = rbac
        .list_user_assignments(realm.id(), user.id())
        .expect("list_user_assignments");
    assert!(
        assignments.is_empty(),
        "no assignment should exist for a nonexistent role"
    );
}
