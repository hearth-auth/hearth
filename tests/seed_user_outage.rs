use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::config::reconcile::reconcile_realms;
use hearth::config::Config;
use hearth::core::{Clock, SystemClock};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, UserStatus,
};
use hearth::rbac::{AssignmentEngine as _, EmbeddedRbacEngine, RoleEngine as _};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

const PASSWORD: &str = "a password of its own";

fn file(seed_users: &str) -> Config {
    let yaml = format!(
        "acme: {{ auth: {{ password_policy: {{ breach_check: false }} }}, \
         roles: [{{ name: clerk }}], seed_users: [{seed_users}] }}"
    );
    Config {
        realms: Some(serde_norway::from_str(&yaml).expect("realms")),
        ..Default::default()
    }
}

fn outage_reached(refused: usize, first_refused: usize) -> bool {
    complete_after(
        |storage| storage.refuse_writes(first_refused..first_refused.saturating_add(refused)),
        &format!("write {first_refused}, {refused} refused"),
    )
}

fn complete_after(outage: impl Fn(&HookedStorage), place: &str) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let disk = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
    let hooked = Arc::new(HookedStorage::new(Arc::new(disk.expect("storage"))));
    let storage = Arc::clone(&hooked) as Arc<dyn StorageEngine>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage),
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..Default::default()
        },
        Arc::clone(&rbac) as Arc<dyn hearth::rbac::RbacEngine>,
        Arc::new(EmbeddedAuditEngine::new(storage, clock)),
    )
    .expect("engine");
    let apply = |config: &Config| reconcile_realms(&engine, rbac.as_ref(), config);
    apply(&file("")).expect("the realm");
    let with_user = file(&format!(
        "{{ email: ann@example.com, display_name: Ann, password: '{PASSWORD}', roles: [clerk] }}"
    ));

    outage(&hooked);
    let during = apply(&with_user);
    let reached = hooked.end_outage();
    let place = format!("{place}, first try: {during:?}");
    apply(&with_user).unwrap_or_else(|e| panic!("{place}: second try: {e}"));

    let realm = engine.get_realm_by_name("acme").expect("lookup");
    let realm = realm.expect("the realm").id().clone();
    let user = engine.get_user_by_email(&realm, "ann@example.com");
    let user = user
        .expect("lookup")
        .unwrap_or_else(|| panic!("{place}: no user"));
    assert_eq!(user.status(), UserStatus::Active, "{place}");
    let password = CleartextPassword::from_string(PASSWORD.to_string());
    let works = engine.verify_password(&realm, user.id(), &password);
    assert!(works.unwrap_or(false), "{place}: the password");
    let clerk = rbac.get_role_by_name(&realm, "clerk").expect("lookup");
    let held = rbac.list_user_assignments(&realm, user.id());
    let held: Vec<_> = held.expect("list").into_iter().map(|a| a.role_id).collect();
    assert_eq!(held, [clerk.expect("the role").id], "{place}: the role");
    reached
}

#[test]
fn a_seed_user_is_complete_after_the_try_that_follows_an_outage() {
    for refused in [1, 3, usize::MAX] {
        let writes = (0..60).take_while(|at| outage_reached(refused, *at));
        assert!((3..60).contains(&writes.count()), "{refused} refused");
    }
}

#[test]
fn a_seed_user_whose_write_succeeded_without_an_answer_keeps_its_roles() {
    complete_after(
        |storage| storage.lose_answer_of_next_conditional_write("usr:"),
        "the answer is lost",
    );
}
