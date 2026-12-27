use std::collections::BTreeMap;
use std::sync::Arc;

use hearth::audit::{
    acting_as, Actor, AuditAction, AuditContext, AuditEngine, AuditError, AuditEvent,
    AuditMetadata, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine, OwedPayment, Recorded,
};
use hearth::core::{encode_realm_id, Clock, FakeClock, IdpId, RealmId, Timestamp, UserId};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, OperatorTokenIssuer,
};
use hearth::rbac::prelude::*;
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, Scope, Subject};
use hearth::storage::{
    EmbeddedStorageEngine, RetryClass, ScanEntry, StorageConfig, StorageEngine, StorageError,
};
use hearth::webhook::dispatcher::audit_event_channel;
use hearth::webhook::NotifyingAuditEngine;
use hearth_test_support::hooked_storage::HookedStorage;

const CHANGED_AT: i64 = 1_700_000_000_000_000;
const OWED_ROWS: &[u8] = b"rl:audit_owed:";
const MOST_OWED_ROWS: usize = 10_000;

struct Store {
    _dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    storage: Arc<HookedStorage>,
}

impl Store {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
            .expect("storage");
        Self {
            _dir: dir,
            clock: Arc::new(FakeClock::new(Timestamp::from_micros(CHANGED_AT))),
            storage: Arc::new(HookedStorage::new(Arc::new(inner))),
        }
    }

    fn audit(&self) -> EmbeddedAuditEngine {
        EmbeddedAuditEngine::new(
            Arc::clone(&self.storage) as Arc<dyn StorageEngine>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
    }

    fn identity(&self) -> (EmbeddedIdentityEngine, EmbeddedRbacEngine) {
        let storage = || Arc::clone(&self.storage) as Arc<dyn StorageEngine>;
        let clock = || Arc::clone(&self.clock) as Arc<dyn Clock>;
        let rbac = || EmbeddedRbacEngine::new(storage(), clock());
        let config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let audit = Arc::new(self.audit());
        let engine =
            EmbeddedIdentityEngine::with_rbac(storage(), clock(), config, Arc::new(rbac()), audit);
        (engine.expect("engine"), rbac())
    }

    fn cut_off(&self) {
        self.storage
            .cut_off_writes_of("audit:", RetryClass::Unavailable);
    }

    fn owed(&self) -> Vec<ScanEntry> {
        let system = RealmId::system();
        let end = [OWED_ROWS, &[0xFF]].concat();
        self.storage
            .scan(&system, OWED_ROWS, &end)
            .expect("owed rows")
    }

    fn pay(&self, audit: &dyn AuditEngine) -> (OwedPayment, Vec<AuditEvent>) {
        self.storage.reconnect();
        let mut paid = Vec::new();
        let payment = audit
            .pay_owed(&|| false, &mut |event| paid.push(event.clone()))
            .expect("the node can read its rows");
        (payment, paid)
    }

    fn recorded(&self, realm: &RealmId, action: &AuditAction) -> Vec<AuditEvent> {
        let audit = self.audit();
        assert!(audit.verify_integrity(realm, None, None).expect("verify"));
        let mut events = audit
            .query(&AuditQuery::for_realm(realm.clone()))
            .expect("query");
        events.retain(|event| event.action == *action);
        events
    }
}

fn event(realm: &RealmId, resource: &str) -> CreateAuditEvent {
    CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "system".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: resource.to_string(),
        metadata: None,
    }
}

fn owe(audit: &dyn AuditEngine, event: &CreateAuditEvent) {
    let recorded = audit.append_after_change(event);
    assert!(matches!(recorded, Ok(Recorded::Owed(_))), "{recorded:?}");
}

fn all_paid(paid: usize) -> OwedPayment {
    OwedPayment { paid, left: 0 }
}

#[test]
fn an_event_that_the_cluster_could_not_take_is_written_once_later() {
    #[derive(serde::Serialize)]
    struct Via {
        via: &'static str,
    }
    for outcome in [RetryClass::Unavailable, RetryClass::OutcomeUnknown] {
        let store = Store::new();
        let (audit, realm) = (store.audit(), RealmId::generate());
        store.storage.cut_off_writes_of("audit:", outcome);
        let admin = Actor::User(UserId::generate());
        let who = AuditContext {
            actor: admin.clone(),
            metadata: Some(AuditMetadata::of(&Via { via: "admin_api" })),
        };
        acting_as(Some(who), || owe(&audit, &event(&realm, "u-1")));
        store.clock.advance(90_000_000);

        let (payment, paid) = store.pay(&audit);
        assert_eq!(payment, all_paid(1), "{outcome:?}");
        let (again, _) = store.pay(&audit);
        assert_eq!(again, OwedPayment::default(), "{outcome:?}");

        let events = store.recorded(&realm, &AuditAction::UserCreated);
        let [written] = &events[..] else {
            panic!("{outcome:?}: {events:?}");
        };
        assert_eq!(paid[0].id, written.id);
        assert_eq!(written.actor, admin.label());
        assert_eq!(written.timestamp.as_micros(), CHANGED_AT + 90_000_000);
        let metadata = written.metadata.as_ref().expect("metadata");
        assert_eq!(metadata["via"], "admin_api");
        assert_eq!(metadata["changed_at_micros"], CHANGED_AT);
        assert_eq!(store.owed().len(), 0);
    }
}

#[test]
fn an_event_that_is_written_at_once_leaves_no_row_on_the_node() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    for n in 0..5 {
        let recorded = audit.append_after_change(&event(&realm, &n.to_string()));
        assert!(matches!(recorded, Ok(Recorded::Written(_))), "{recorded:?}");
    }
    assert_eq!(store.storage.node_local_puts(), 0);
    let events = store.recorded(&realm, &AuditAction::UserCreated);
    assert_eq!(events.len(), 5);
    assert!(events.iter().all(|event| event.metadata.is_none()));
}

#[test]
fn an_event_that_waiting_cannot_help_is_not_owed() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store
        .storage
        .cut_off_writes_of("audit:", RetryClass::DiskFull);
    let full = audit.append_after_change(&event(&realm, "disk full"));
    assert!(
        matches!(&full, Err(hearth::audit::AuditError::Storage(e))
            if StorageError::retry_class_of(&**e) == Some(RetryClass::DiskFull)),
        "{full:?}"
    );
    store.storage.reconnect();
    store.storage.refuse_next_write("audit:evt:");
    let broken = audit.append_after_change(&event(&realm, "broken disk"));
    assert!(
        matches!(&broken, Err(hearth::audit::AuditError::Storage(e))
            if StorageError::retry_class_of(&**e).is_none()),
        "{broken:?}"
    );
    store.storage.assert_hook_ran();
    store.cut_off();
    let undone = audit.append(&event(&realm, "the caller undoes its change"));
    assert!(
        matches!(&undone, Err(hearth::audit::AuditError::Storage(e))
            if StorageError::retry_class_of(&**e) == Some(RetryClass::Unavailable)),
        "{undone:?}"
    );
    assert_eq!(store.storage.node_local_puts(), 0);
}

#[test]
fn a_node_that_starts_again_writes_the_events_it_owes_oldest_first() {
    let store = Store::new();
    let realm = RealmId::generate();
    store.cut_off();
    let before = store.audit();
    for n in 0..3 {
        owe(&before, &event(&realm, &n.to_string()));
        store.clock.advance(1_000_000);
    }
    drop(before);

    let (payment, _) = store.pay(&store.audit());
    assert_eq!(payment, all_paid(3));
    let events = store.recorded(&realm, &AuditAction::UserCreated);
    let written: Vec<_> = events.iter().map(|e| e.resource_id.as_str()).collect();
    assert_eq!(written, ["0", "1", "2"]);
}

#[test]
fn an_event_of_a_realm_that_is_gone_is_dropped() {
    let store = Store::new();
    let realm = RealmId::generate();
    let record = encode_realm_id(&realm);
    let system = RealmId::system();
    store.storage.put(&system, &record, b"{}").expect("realm");
    let audit = store.audit().with_known_realms_only();
    store.cut_off();
    owe(&audit, &event(&realm, "u-1"));
    store.storage.delete(&system, &record).expect("deletion");

    let (payment, paid) = store.pay(&audit);
    assert_eq!(payment, OwedPayment::default());
    assert_eq!(paid.len(), 0);
    assert_eq!(store.owed().len(), 0);
    let (_, rows) = (
        store.pay(&audit),
        store.storage.scan(&realm, &[], &[0xFF; 64]),
    );
    assert_eq!(rows.expect("scan").len(), 0, "the realm stays empty");
}

#[test]
fn an_event_written_during_the_look_for_it_is_not_written_again() {
    for clock_step in [0, 1_000_000, -1_000_000] {
        let store = Store::new();
        let realm = RealmId::generate();
        let record = encode_realm_id(&realm);
        let system = RealmId::system();
        store.storage.put(&system, &record, b"{}").expect("realm");
        let audit = store.audit().with_known_realms_only();
        audit.append(&event(&realm, "before")).expect("append");
        store.cut_off();
        owe(&audit, &event(&realm, "u-1"));
        store.storage.reconnect();

        let (other, storage) = (store.audit(), Arc::clone(&store.storage));
        let clock = Arc::clone(&store.clock);
        store.storage.after_next_read("audit:chain:head", move || {
            storage.after_next_read("realm:id:", move || {
                clock.advance(clock_step);
                let payment = other.pay_owed(&|| false, &mut |_| ());
                assert_eq!(payment.expect("pay"), all_paid(1));
            });
        });
        assert_eq!(store.pay(&audit).0, all_paid(1), "clock step {clock_step}");
        store.storage.assert_hook_ran();
        let events = store.recorded(&realm, &AuditAction::UserCreated);
        assert_eq!(events.len(), 2, "clock step {clock_step}: {events:?}");
    }
}

#[test]
fn a_row_that_fails_does_not_stop_the_rows_after_it() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store
        .storage
        .put_node_local(
            &RealmId::system(),
            &[OWED_ROWS, b"\0"].concat(),
            b"unreadable",
        )
        .expect("row");
    store.cut_off();
    for resource in ["panics", "follows"] {
        owe(&audit, &event(&realm, resource));
        store.clock.advance(1_000_000);
    }
    store
        .storage
        .before_next_write("audit:evt:", || panic!("test: the write panics"));
    let left = |left| OwedPayment { paid: 1, left };
    assert_eq!(store.pay(&audit).0, left(2));
    assert_eq!(store.pay(&audit).0, left(1));
    let events = store.recorded(&realm, &AuditAction::UserCreated);
    let written: Vec<_> = events.iter().map(|e| e.resource_id.as_str()).collect();
    assert_eq!(written, ["follows", "panics"]);
    assert_eq!(store.owed().len(), 1, "a row is kept until it is written");
}

#[test]
fn a_payment_ends_between_two_rows_when_the_node_stops() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store.cut_off();
    for n in 0..3 {
        owe(&audit, &event(&realm, &n.to_string()));
    }
    store.storage.reconnect();
    let asked = std::cell::Cell::new(0);
    let stopping = || asked.replace(asked.get() + 1) >= 1;
    let payment = audit.pay_owed(&stopping, &mut |_| ()).expect("pay");
    assert_eq!(payment, OwedPayment { paid: 1, left: 2 });
}

#[test]
fn a_node_owes_a_limited_number_of_events() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store.cut_off();
    for n in 0..MOST_OWED_ROWS {
        owe(&audit, &event(&realm, &n.to_string()));
    }
    let refused = audit.append_after_change(&event(&realm, "one too many"));
    assert!(
        matches!(refused, Err(AuditError::Storage(_))),
        "{refused:?}"
    );
    assert_eq!(store.storage.node_local_puts(), MOST_OWED_ROWS);
    store.storage.reconnect();
    let asked = std::cell::Cell::new(0);
    let stopping = || asked.replace(asked.get() + 1) >= 2;
    let payment = audit.pay_owed(&stopping, &mut |_| ()).expect("pay");
    assert_eq!(payment.paid, 2);
    store.cut_off();
    for n in 0..2 {
        owe(&audit, &event(&realm, &format!("there is room again {n}")));
    }
    let refused = audit.append_after_change(&event(&realm, "one too many"));
    assert!(
        matches!(refused, Err(AuditError::Storage(_))),
        "{refused:?}"
    );
}

#[test]
fn an_event_that_is_kept_while_the_node_writes_the_others_is_not_forgotten() {
    let store = Store::new();
    let realm = RealmId::generate();
    store.cut_off();
    owe(&store.audit(), &event(&realm, "before the restart"));
    let audit = Arc::new(store.audit());
    let (payer, storage) = (Arc::clone(&audit), Arc::clone(&store.storage));
    let paid = move || {
        storage.reconnect();
        let payment = payer.pay_owed(&|| false, &mut |_| ()).expect("pay");
        assert_eq!(payment, all_paid(1));
    };
    store.storage.before_next_write("rl:audit_owed:", paid);
    owe(audit.as_ref(), &event(&realm, "after the restart"));
    store.storage.assert_hook_ran();
    assert_eq!(store.pay(audit.as_ref()).0, all_paid(1));
    assert_eq!(store.recorded(&realm, &AuditAction::UserCreated).len(), 2);
}

#[test]
fn webhooks_hear_of_an_owed_event_once_when_it_is_written() {
    let store = Store::new();
    let realm = RealmId::generate();
    let (sender, mut heard) = audit_event_channel();
    let audit = NotifyingAuditEngine::new(Arc::new(store.audit()), sender);
    let recorded = audit.append_after_change(&event(&realm, "at once"));
    assert!(matches!(recorded, Ok(Recorded::Written(_))), "{recorded:?}");
    assert_eq!(heard.try_recv().expect("heard").resource_id, "at once");

    store.cut_off();
    owe(&audit, &event(&realm, "later"));
    heard.try_recv().expect_err("nothing is written yet");
    store.pay(&audit);
    store.pay(&audit);
    assert_eq!(heard.try_recv().expect("heard").resource_id, "later");
    heard.try_recv().expect_err("one notification");
}

fn connector(realm: &RealmId) -> IdpConfig {
    IdpConfig {
        id: IdpId::generate(),
        realm_id: realm.clone(),
        name: "idp".to_string(),
        kind: IdpKind::Oidc,
        display_name: "IdP".to_string(),
        issuer: "https://idp.example".to_string(),
        authorization_endpoint: "https://idp.example/auth".to_string(),
        token_endpoint: "https://idp.example/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "c".to_string(),
        client_secret: FederationSecret::new("s".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: IdpConfig::default_leeway_seconds(),
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        disabled: false,
        allow_new_users: false,
        apple: None,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
    }
}

fn person(name: &str) -> CreateUserRequest {
    CreateUserRequest {
        email: format!("{name}@example.com"),
        display_name: name.to_string(),
        ..CreateUserRequest::default()
    }
}

fn class(answer: &Result<(), IdentityError>) -> Option<RetryClass> {
    match answer {
        Err(IdentityError::Storage(e)) => StorageError::retry_class_of(&**e),
        _ => None,
    }
}

#[test]
fn a_change_whose_event_failed_owes_it_whatever_the_caller_hears() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = CreateRealmRequest {
        name: "owing".to_string(),
        config: None,
    };
    let realm = identity.create_realm(&realm).expect("realm").id().clone();
    let user = identity.create_user(&realm, &person("u")).expect("user");

    store.cut_off();
    let org = CreateOrganizationRequest {
        name: "Org".to_string(),
        slug: "org".to_string(),
        ..CreateOrganizationRequest::default()
    };
    identity
        .create_organization(&realm, &org)
        .expect("its event may come later");
    let deleted = identity.delete_user(&realm, user.id());
    assert_eq!(
        class(&deleted),
        Some(RetryClass::Unavailable),
        "{deleted:?}"
    );
    let gone = identity.get_user(&realm, user.id()).expect("read");
    assert!(gone.is_none(), "the user is deleted");
    identity
        .register_idp(&connector(&realm))
        .expect("its event may come later");

    let (payment, _) = store.pay(&store.audit());
    assert_eq!(payment.left, 0);
    for action in [
        AuditAction::OrgCreated,
        AuditAction::UserDeleted,
        AuditAction::FederationAccountLinked,
    ] {
        let events = store.recorded(&realm, &action);
        assert_eq!(events.len(), 1, "{action}: {events:?}");
    }
}

#[test]
fn a_connector_that_was_not_stored_leaves_no_event() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = CreateRealmRequest {
        name: "owing".to_string(),
        config: None,
    };
    let realm = identity.create_realm(&realm).expect("realm").id().clone();
    store
        .storage
        .cut_off_writes_of("fed:idp:", RetryClass::Unavailable);
    let refused = identity.register_idp(&connector(&realm));
    assert_eq!(
        class(&refused),
        Some(RetryClass::Unavailable),
        "{refused:?}"
    );
    store.storage.reconnect();
    let events = store.recorded(&realm, &AuditAction::FederationAccountLinked);
    assert_eq!(events.len(), 0, "{events:?}");
}

#[test]
fn a_change_that_is_refused_without_its_event_does_not_owe_it() {
    let store = Store::new();
    let (identity, rbac) = store.identity();
    let system = RealmId::system();
    let operator = identity.create_admin_user(&person("op")).expect("operator");
    rbac.seed_realm(&system).expect("roles");
    let role = rbac
        .get_role_by_name(&system, "realm.admin")
        .expect("read")
        .expect("role");
    rbac.assign_role(
        &system,
        &AssignRoleRequest {
            subject: Subject::User(operator.id().clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        },
    )
    .expect("assign");
    let realm = CreateRealmRequest {
        name: "refusing".to_string(),
        config: None,
    };
    let realm = identity.create_realm(&realm).expect("realm").id().clone();
    let connector = connector(&realm);
    identity.register_idp(&connector).expect("connector");
    let token = || {
        let ttl = std::time::Duration::from_secs(60);
        let token =
            identity.issue_operator_token(operator.id(), ttl, &OperatorTokenIssuer::HostCli);
        token.map(drop)
    };
    token().expect("a token while the store works");

    store.cut_off();
    let refused = token();
    assert_eq!(
        class(&refused),
        Some(RetryClass::Unavailable),
        "{refused:?}"
    );
    let refused = identity.disable_idp(&realm, &connector.id);
    assert_eq!(
        class(&refused),
        Some(RetryClass::Unavailable),
        "{refused:?}"
    );
    let still_there = identity.get_idp(&realm, &connector.id).expect("read");
    assert!(still_there.is_some(), "the connector still works");
    assert_eq!(store.owed().len(), 0);
}
