use hearth_test_support::common;

use common::TestHarness;
use hearth::core::RealmId;
use hearth::identity::{CreateCrossRealmPolicyRequest, CreateRealmRequest, IdentityError};

fn make_realm(h: &TestHarness, suffix: &str) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("xrealm-{suffix}-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

#[tokio::test]
async fn create_cross_realm_policy_returns_policy_record() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    let policy = h
        .identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: vec!["search:read".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create cross-realm policy");

    assert!(!policy.policy_id.is_empty(), "policy_id must be assigned");
    assert_eq!(policy.source_realm_id, source);
    assert_eq!(policy.target_realm_id, target);
    assert_eq!(policy.allowed_capabilities, vec!["search:read"]);
    assert!(policy.expires_at.is_none(), "no expiry when not specified");
}

#[tokio::test]
async fn get_cross_realm_policy_returns_stored_record() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    let created = h
        .identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source,
                allowed_capabilities: vec!["email:send".to_string()],
                expires_in_secs: Some(3600),
            },
        )
        .expect("create");

    let fetched = h
        .identity()
        .get_cross_realm_policy(&target, &created.policy_id)
        .expect("get")
        .expect("policy must exist");

    assert_eq!(fetched.policy_id, created.policy_id);
    assert!(fetched.expires_at.is_some(), "expires_at must be set");
}

#[tokio::test]
async fn list_cross_realm_policies_returns_all_in_realm() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source_a = RealmId::new(uuid::Uuid::nil());
    let source_b = RealmId::new(uuid::Uuid::nil());

    h.identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source_a,
                allowed_capabilities: vec!["cap:a".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create A");

    h.identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source_b,
                allowed_capabilities: vec!["cap:b".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create B");

    let policies = h
        .identity()
        .list_cross_realm_policies(&target)
        .expect("list");

    assert_eq!(policies.len(), 2, "must list both policies");
}

#[tokio::test]
async fn delete_cross_realm_policy_removes_record() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    let policy = h
        .identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source,
                allowed_capabilities: vec!["cap".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create");

    h.identity()
        .delete_cross_realm_policy(&target, &policy.policy_id)
        .expect("delete");

    let fetched = h
        .identity()
        .get_cross_realm_policy(&target, &policy.policy_id)
        .expect("get after delete");

    assert!(fetched.is_none(), "policy must not exist after deletion");
}

#[tokio::test]
async fn delete_nonexistent_cross_realm_policy_returns_error() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");

    let err = h
        .identity()
        .delete_cross_realm_policy(&target, &uuid::Uuid::new_v4().to_string())
        .expect_err("deleting nonexistent policy must fail");

    assert!(
        matches!(err, IdentityError::CrossRealmPolicyNotFound),
        "expected CrossRealmPolicyNotFound, got {err:?}"
    );
}

#[tokio::test]
async fn check_cross_realm_policy_returns_true_for_permitted_capability() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    h.identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: vec!["search:read".to_string(), "email:send".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create policy");

    let allowed = h
        .identity()
        .check_cross_realm_policy(&target, &source, "search:read")
        .expect("check");

    assert!(allowed, "permitted capability must return true");
}

#[tokio::test]
async fn check_cross_realm_policy_returns_false_for_unpermitted_capability() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    h.identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: vec!["search:read".to_string()],
                expires_in_secs: None,
            },
        )
        .expect("create policy");

    let allowed = h
        .identity()
        .check_cross_realm_policy(&target, &source, "admin:delete_all")
        .expect("check");

    assert!(
        !allowed,
        "capability not in policy must return false (trust bypass prevented)"
    );
}

#[tokio::test]
async fn check_cross_realm_policy_returns_false_when_no_policy_exists() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    let allowed = h
        .identity()
        .check_cross_realm_policy(&target, &source, "any:capability")
        .expect("check");

    assert!(
        !allowed,
        "no policy must mean no access (no implicit trust)"
    );
}

#[tokio::test]
async fn check_cross_realm_policy_returns_false_for_expired_policy() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = RealmId::new(uuid::Uuid::nil());

    h.identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: vec!["data:read".to_string()],
                expires_in_secs: Some(0),
            },
        )
        .expect("create expired policy");

    let allowed = h
        .identity()
        .check_cross_realm_policy(&target, &source, "data:read")
        .expect("check");

    assert!(
        !allowed,
        "expired policy must not grant access even for a listed capability"
    );
}

fn store_policy(h: &TestHarness, target: &RealmId, source: &RealmId, caps: &[&str]) -> String {
    h.identity()
        .create_cross_realm_policy(
            target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: caps.iter().map(|s| (*s).to_string()).collect(),
                expires_in_secs: None,
            },
        )
        .expect("create policy")
        .policy_id
}

#[tokio::test]
async fn system_sourced_policy_in_a_tenant_realm_is_reported() {
    let h = TestHarness::in_process().await.expect("harness");
    let tenant = make_realm(&h, "legacy-target");
    let policy_id = store_policy(
        &h,
        &tenant,
        &RealmId::new(uuid::Uuid::nil()),
        &["search:read"],
    );

    let found = hearth::identity::find_system_sourced_cross_realm_policies(h.identity());

    let hit = found
        .iter()
        .find(|p| p.policy_id == policy_id)
        .unwrap_or_else(|| {
            panic!(
                "a policy naming the system realm as its source in tenant realm \
                 {tenant:?} must be reported; got {found:?}"
            )
        });
    assert_eq!(
        hit.target_realm_id, tenant,
        "the report must name the realm that stores the policy, because that is \
         the realm the operator has been gated out of"
    );
    assert_eq!(
        hit.allowed_capabilities,
        vec!["search:read".to_string()],
        "the report must carry the capability list: an operator locked out of a \
         realm is looking at exactly this short list"
    );
}

#[tokio::test]
async fn a_policy_between_two_tenants_is_refused() {
    let h = TestHarness::in_process().await.expect("harness");
    let target = make_realm(&h, "t2t-target");
    let source = make_realm(&h, "t2t-source");
    let err = h
        .identity()
        .create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source,
                allowed_capabilities: vec!["*".to_string()],
                expires_in_secs: None,
            },
        )
        .expect_err("a tenant source has no effect");
    assert!(matches!(err, IdentityError::InvalidInput { .. }), "{err:?}");
    let stored = h.identity().list_cross_realm_policies(&target).unwrap();
    assert!(stored.is_empty(), "{stored:?}");
}

#[tokio::test]
async fn a_realm_with_no_policies_reports_nothing_for_itself() {
    let h = TestHarness::in_process().await.expect("harness");
    let quiet = make_realm(&h, "quiet");

    let found = hearth::identity::find_system_sourced_cross_realm_policies(h.identity());
    assert!(
        !found.iter().any(|p| p.target_realm_id == quiet),
        "a realm with no stored policy must never appear in the report; got {found:?}"
    );
}

#[tokio::test]
async fn an_expiry_that_does_not_fit_the_clock_is_refused() {
    let h = TestHarness::in_process().await.expect("harness init");
    let target = make_realm(&h, "target");
    let source = make_realm(&h, "source");

    for secs in [i64::MAX, i64::MAX / 1_000_000, i64::MIN] {
        let created = h.identity().create_cross_realm_policy(
            &target,
            &CreateCrossRealmPolicyRequest {
                source_realm_id: source.clone(),
                allowed_capabilities: vec!["search:read".to_string()],
                expires_in_secs: Some(secs),
            },
        );
        assert!(
            matches!(created, Err(IdentityError::InvalidInput { .. })),
            "expires_in_secs {secs}: {created:?}"
        );
    }
}
