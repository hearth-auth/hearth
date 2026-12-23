use std::collections::BTreeMap;
use std::sync::Arc;

use hearth::audit::{AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId};
use hearth::identity::hibp::{HibpError, HibpTransport};
use hearth::identity::prelude::*;
use hearth::identity::{
    BreachCheckConfig, CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, RealmConfig,
};
use hearth::rbac::{AssignmentEngine, EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use secrecy::SecretString;

struct AlwaysPwnedTransport;

impl HibpTransport for AlwaysPwnedTransport {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Ok("D1DB5202398F3D7F9A6199E5410BA75FACC:9545824".to_string())
    }
}

struct NeverPwnedTransport;

impl HibpTransport for NeverPwnedTransport {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Ok("ABCDE00000000000000000000000000000:1".to_string())
    }
}

struct UnreachableTransport;

impl HibpTransport for UnreachableTransport {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        _timeout: std::time::Duration,
    ) -> Result<String, HibpError> {
        Err(HibpError::Unreachable {
            reason: "simulated timeout".to_string(),
        })
    }
}

fn build_engine_with_transport(
    transport: Arc<dyn HibpTransport>,
) -> (EmbeddedIdentityEngine, Arc<EmbeddedAuditEngine>) {
    let (engine, audit, _) = build_engines(transport);
    (engine, audit)
}

fn build_engines(
    transport: Arc<dyn HibpTransport>,
) -> (
    EmbeddedIdentityEngine,
    Arc<EmbeddedAuditEngine>,
    Arc<EmbeddedRbacEngine>,
) {
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(temp_dir.path().to_path_buf()))
            .expect("storage"),
    );
    let clock = Arc::new(hearth::core::SystemClock) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
    ));
    let engine = EmbeddedIdentityEngine::with_rbac(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock),
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::clone(&rbac) as Arc<dyn RbacEngine>,
        Arc::clone(&audit) as Arc<dyn hearth::audit::AuditEngine>,
    )
    .expect("engine")
    .with_hibp_transport(transport);

    (engine, audit, rbac)
}

fn create_realm_with_breach_check(
    engine: &EmbeddedIdentityEngine,
    enabled: bool,
) -> hearth::identity::Realm {
    engine
        .create_realm(&CreateRealmRequest {
            name: format!("breach-check-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                breach_check: BreachCheckConfig {
                    enabled,
                    timeout_ms: 3000,
                    hibp_api_key: SecretString::new(String::new()),
                },
                ..RealmConfig::default()
            }),
        })
        .expect("create realm")
}

fn make_user(
    engine: &EmbeddedIdentityEngine,
    realm_id: &RealmId,
    tag: &str,
) -> hearth::identity::User {
    engine
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("{tag}-{}@example.com", uuid::Uuid::new_v4()),
                display_name: format!("{tag} User"),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("create user")
}

#[test]
fn compromised_password_rejected_with_correct_error() {
    let (engine, _audit) = build_engine_with_transport(Arc::new(AlwaysPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, true);
    let user = make_user(&engine, realm.id(), "ac1");

    let pw = CleartextPassword::from_string("password-hibp!!".to_string());
    let err = engine
        .set_password(realm.id(), user.id(), &pw)
        .expect_err("should reject compromised password");

    assert!(
        matches!(err, IdentityError::PasswordCompromised),
        "expected PasswordCompromised, got: {err:?}"
    );
}

#[test]
fn compromised_password_emits_rejected_audit_event() {
    let (engine, audit) = build_engine_with_transport(Arc::new(AlwaysPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, true);
    let user = make_user(&engine, realm.id(), "ac1-audit");

    let pw = CleartextPassword::from_string("password-hibp!!".to_string());
    let _ = engine.set_password(realm.id(), user.id(), &pw);

    let events = audit
        .query(&AuditQuery::for_realm(realm.id().clone()))
        .expect("audit query");

    let has_rejected = events
        .iter()
        .any(|e| e.action == hearth::audit::AuditAction::PasswordCompromisedRejected);
    assert!(
        has_rejected,
        "expected PasswordCompromisedRejected audit event"
    );
}

#[test]
fn fail_open_when_hibp_unreachable() {
    let (engine, _audit) = build_engine_with_transport(Arc::new(UnreachableTransport));
    let realm = create_realm_with_breach_check(&engine, true);
    let user = make_user(&engine, realm.id(), "ac3");

    let pw = CleartextPassword::from_string("some-unique-pw-ac3".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("should accept password when HIBP unreachable (fail-open)");
}

#[test]
fn fail_open_emits_breach_check_unavailable_event() {
    let (engine, audit) = build_engine_with_transport(Arc::new(UnreachableTransport));
    let realm = create_realm_with_breach_check(&engine, true);
    let user = make_user(&engine, realm.id(), "ac3-audit");

    let pw = CleartextPassword::from_string("some-unique-pw-ac3-audit".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("fail-open");

    let events = audit
        .query(&AuditQuery::for_realm(realm.id().clone()))
        .expect("audit query");

    let has_unavailable = events
        .iter()
        .any(|e| e.action == hearth::audit::AuditAction::BreachCheckUnavailable);
    assert!(
        has_unavailable,
        "expected BreachCheckUnavailable audit event"
    );
}

#[test]
fn disabled_breach_check_skips_hibp_entirely() {
    let (engine, _audit) = build_engine_with_transport(Arc::new(AlwaysPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, false);
    let user = make_user(&engine, realm.id(), "ac4");

    let pw = CleartextPassword::from_string("disabled-check-pw".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("should accept when breach check is disabled");
}

#[test]
fn disabled_breach_check_emits_no_hibp_audit_events() {
    let (engine, audit) = build_engine_with_transport(Arc::new(AlwaysPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, false);
    let user = make_user(&engine, realm.id(), "ac4-noaudit");

    let pw = CleartextPassword::from_string("disabled-check-pw".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("accepted");

    let events = audit
        .query(&AuditQuery::for_realm(realm.id().clone()))
        .expect("audit query");

    let no_hibp_events = !events.iter().any(|e| {
        e.action == hearth::audit::AuditAction::PasswordCompromisedRejected
            || e.action == hearth::audit::AuditAction::BreachCheckUnavailable
    });
    assert!(
        no_hibp_events,
        "expected no HIBP audit events when breach check is disabled"
    );
}

#[test]
fn safe_password_accepted_when_breach_check_enabled() {
    let (engine, _audit) = build_engine_with_transport(Arc::new(NeverPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, true);
    let user = make_user(&engine, realm.id(), "safe");

    let pw = CleartextPassword::from_string("not-in-hibp-uniqueXYZ".to_string());
    engine
        .set_password(realm.id(), user.id(), &pw)
        .expect("should accept safe password");
}

#[test]
fn a_seed_user_that_was_refused_is_created_once_the_file_is_corrected() {
    let (engine, _, rbac) = build_engines(Arc::new(AlwaysPwnedTransport));
    let start = |password: &str| {
        let yaml = format!(
            "acme:\n  seed_users:\n    - {{ email: ann@example.com, display_name: Ann, \
             password: '{password}', roles: [realm.member] }}\n"
        );
        let config = hearth::config::Config {
            realms: Some(serde_norway::from_str(&yaml).expect("realms")),
            ..Default::default()
        };
        hearth::config::reconcile::reconcile_realms(&engine, rbac.as_ref(), &config)
    };
    let ann = || {
        let realm = engine.get_realm_by_name("acme").expect("lookup");
        let realm = realm.expect("the realm").id().clone();
        let user = engine.get_user_by_email(&realm, "ann@example.com");
        (realm, user.expect("lookup"))
    };

    let refused = start("password-hibp!!").expect_err("a breached password");
    assert!(refused.to_string().contains("seed_users"), "{refused}");
    assert!(ann().1.is_none(), "nothing is created in part");

    start("a password of its own").expect("the corrected file is applied");
    let (realm, user) = ann();
    let user = user.expect("the seed user");
    assert_eq!(user.status(), hearth::identity::UserStatus::Active);
    let password = CleartextPassword::from_string("a password of its own".to_string());
    assert!(engine
        .verify_password(&realm, user.id(), &password)
        .expect("verify"));
    let held = rbac.list_user_assignments(&realm, user.id()).expect("list");
    assert_eq!(held.len(), 1, "{held:?}");
}

#[test]
fn a_declared_user_whose_roles_fail_can_be_created_again() {
    let (engine, _) = build_engine_with_transport(Arc::new(NeverPwnedTransport));
    let realm = create_realm_with_breach_check(&engine, false).id().clone();
    let password = CleartextPassword::from_string("a password of its own".to_string());
    let declared = hearth::identity::DeclaredUser {
        user: CreateUserRequest {
            email: "ann@example.com".to_string(),
            display_name: "Ann".to_string(),
            ..Default::default()
        },
        password: &password,
        email_verified: true,
    };
    let role_store_fails = |_: &hearth::core::UserId| {
        Err(IdentityError::InvalidInput {
            reason: "no role".to_string(),
        })
    };

    let refused = engine.create_declared_user(&realm, &declared, &role_store_fails);
    assert!(
        matches!(&refused, Err(IdentityError::InvalidInput { reason }) if reason == "no role"),
        "{refused:?}"
    );
    let found = engine.get_user_by_email(&realm, "ann@example.com");
    assert!(found.expect("lookup").is_none());

    engine
        .create_declared_user(&realm, &declared, &|_| Ok(()))
        .expect("the next try creates the user");
}
