use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hearth::audit::{
    acting_as, Actor, AuditAction, AuditContext, AuditEngine, AuditError, AuditEvent,
    AuditMetadata, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine, OwedPayment, Recorded,
};
use hearth::cluster::{AuditChainWriter, AuditedWrite, ChainedAnswer};
use hearth::core::{
    encode_realm_id, AgentId, ClientId, Clock, FakeClock, IdpId, OrganizationId, RealmId,
    SessionId, Timestamp, UserId,
};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use hearth::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions,
};
use hearth::identity::oidc::{
    ClientCredentialsRequest, CodeChallengeMethod, DeviceAuthorizationRequest,
    TokenExchangeRequest, TokenRevocationRequest, GRANT_DEVICE_CODE,
};
use hearth::identity::prelude::*;
use hearth::identity::{
    AgentLoginRequest, AgentOwner, ApplicationStatus, CidrPolicy, CleartextPassword,
    ClientExtensionResults, ConsentGrant, ConsentKey, ConsentSurface, CreateAgentRequest,
    CreateInvitationRequest, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError, MfaProof,
    OperatorTokenIssuer, OrganizationConfig, OrganizationRole, ProviderSignIn, RealmConfig,
    RealmStatus, RegisterClientRequest, RegisterUserRequest, RegistrationOptions,
    RegistrationPolicy, SessionContext, SignInMethod, UpdateClientRequest,
    UpdateOrganizationRequest, UpdateRealmRequest, UpdateScimOrganizationRequest,
    UpdateUserRequest, UserStatus,
};
use hearth::rbac::prelude::*;
use hearth::rbac::{AssignRoleRequest, EmbeddedRbacEngine, Scope, Subject};
use hearth::storage::{
    ClusterUnavailableCause, EmbeddedStorageEngine, LeaderChain, RetryClass, ScanEntry,
    StorageConfig, StorageEngine, StorageError, WriteTrace,
};
use hearth::webhook::dispatcher::audit_event_channel;
use hearth::webhook::NotifyingAuditEngine;
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::poll;
use hearth_test_support::webauthn_helper::TestAuthenticator;

const CHANGED_AT: i64 = 1_700_000_000_000_000;
const OWED_ROWS: &[u8] = b"rl:audit_owed:";
const MOST_OWED_ROWS: usize = 10_000;
const A_LONG_WAIT: Duration = Duration::from_millis(1_100);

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

    fn fail_attempts(&self, failures: usize, after: Duration) -> Arc<AtomicUsize> {
        let attempts = Arc::new(AtomicUsize::new(0));
        let asked = Arc::clone(&attempts);
        let silent = Mutex::new(channel::<()>());
        self.storage.chain_through(move |_, _| {
            if asked.fetch_add(1, Ordering::SeqCst) >= failures {
                return Ok(LeaderChain::NoCluster);
            }
            let waited = silent.lock().expect("leader").1.recv_timeout(after);
            assert_eq!(waited, Err(RecvTimeoutError::Timeout));
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::LeaderBusy,
                reason: "test: a busy moment".to_string(),
            })
        });
        attempts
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

fn write_now(audit: &dyn AuditEngine, event: &CreateAuditEvent) {
    let recorded = audit.append_after_change(event);
    assert!(matches!(recorded, Ok(Recorded::Written(_))), "{recorded:?}");
}

fn in_one_request<T>(call: impl FnOnce() -> T) -> T {
    WriteTrace::default().during(call)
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
fn an_event_of_a_realm_that_is_deleted_after_the_look_is_dropped() {
    let store = Store::new();
    let realm = RealmId::generate();
    let record = encode_realm_id(&realm);
    let system = RealmId::system();
    store.storage.put(&system, &record, b"{}").expect("realm");
    let audit = store.audit().with_known_realms_only();
    audit.append(&event(&realm, "before")).expect("append");
    store.cut_off();
    owe(&audit, &event(&realm, "u-1"));

    let storage = Arc::clone(&store.storage);
    store.storage.after_next_scan("audit:actor:", move || {
        storage.delete(&system, &record).expect("deletion");
    });
    let (payment, paid) = store.pay(&audit);
    store.storage.assert_hook_ran();
    assert_eq!((payment, paid.len()), (OwedPayment::default(), 0));
    assert_eq!(store.owed().len(), 0);
    let events = store.recorded(&realm, &AuditAction::UserCreated);
    assert_eq!(events.len(), 1, "nothing is written: {events:?}");
}

struct LogLines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogLines {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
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
    let log = Arc::new(Mutex::new(Vec::new()));
    let logged = Arc::clone(&log);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || LogLines(Arc::clone(&logged)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(store.pay(&audit).0, left(2));
        assert_eq!(store.pay(&audit).0, left(1));
    });
    let log = String::from_utf8(log.lock().expect("log").clone()).expect("UTF-8");
    let unreadable = log.lines().filter(|line| line.contains("cannot read"));
    let levels: Vec<_> = unreadable.map(|line| line.contains("ERROR")).collect();
    assert_eq!(levels, [true], "one line for each start: {log}");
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
    store.storage.refuse_next_write("rl:audit_owed:");
    let not_kept = audit.append_after_change(&event(&realm, "a write that fails takes no room"));
    assert!(
        matches!(not_kept, Err(AuditError::Storage(_))),
        "{not_kept:?}"
    );
    store.storage.assert_hook_ran();
    for n in 0..MOST_OWED_ROWS {
        owe(&audit, &event(&realm, &n.to_string()));
    }
    let refused = audit.append_after_change(&event(&realm, "one too many"));
    assert!(
        matches!(refused, Err(AuditError::Storage(_))),
        "{refused:?}"
    );
    assert_eq!(store.owed().len(), MOST_OWED_ROWS);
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
    let restarted = store.audit();
    let payment = restarted.pay_owed(&|| true, &mut |_| ()).expect("pay");
    assert_eq!(payment.left, MOST_OWED_ROWS);
    let refused = restarted.append_after_change(&event(&realm, "one too many"));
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
fn an_event_whose_row_may_have_been_stored_is_found_by_the_next_look() {
    let store = Store::new();
    let realm = RealmId::generate();
    let audit = Arc::new(store.audit());
    let (node, storage, of) = (
        Arc::clone(&audit),
        Arc::clone(&store.storage),
        realm.clone(),
    );
    store.storage.after_next_scan("rl:audit_owed:", move || {
        storage.cut_off_writes_of("audit:", RetryClass::Unavailable);
        storage.lose_answer_of_next_write("rl:audit_owed:");
        let answer = node.append_after_change(&event(&of, "u-1"));
        assert!(matches!(answer, Err(AuditError::Storage(_))), "{answer:?}");
    });
    assert_eq!(store.pay(audit.as_ref()).0, OwedPayment::default());
    store.storage.assert_hook_ran();
    assert_eq!(store.owed().len(), 1);
    assert_eq!(store.pay(audit.as_ref()).0, all_paid(1));
    assert_eq!(store.recorded(&realm, &AuditAction::UserCreated).len(), 1);
}

#[test]
fn a_look_that_failed_is_made_again() {
    let store = Store::new();
    let realm = RealmId::generate();
    store.cut_off();
    owe(&store.audit(), &event(&realm, "before the restart"));
    let audit = store.audit();
    store.storage.refuse_read(0, "rl:audit_owed:");
    let failed = audit.pay_owed(&|| false, &mut |_| ());
    assert!(matches!(failed, Err(AuditError::Storage(_))), "{failed:?}");
    assert_eq!(store.pay(&audit).0, all_paid(1));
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
        Some(RetryClass::OutcomeUnknown),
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

#[test]
fn an_event_that_is_kept_after_a_look_that_found_nothing_is_written() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    assert_eq!(store.pay(&audit).0, OwedPayment::default());
    store.cut_off();
    owe(&audit, &event(&realm, "u-1"));
    assert_eq!(store.pay(&audit).0, all_paid(1));
}

#[test]
fn a_node_that_must_not_serve_reads_writes_none_of_its_events() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store.cut_off();
    owe(&audit, &event(&realm, "u-1"));
    store.storage.fence_reads(true);
    assert_eq!(store.pay(&audit).0, OwedPayment { paid: 0, left: 1 });
    store.storage.fence_reads(false);
    assert_eq!(store.pay(&audit).0, all_paid(1));
}

#[test]
fn an_event_waits_until_its_first_write_can_no_longer_land() {
    const WINDOW: Duration = Duration::from_millis(400);
    for restarted in [false, true] {
        let store = Store::new();
        let realm = RealmId::generate();
        store.storage.set_write_window(WINDOW);
        store.cut_off();
        let started = Instant::now();
        let mut audit = store.audit();
        owe(&audit, &event(&realm, "u-1"));
        if restarted {
            store.storage.set_write_window(Duration::ZERO);
            audit = store.audit();
        }
        store.clock.advance(-7_200_000_000);
        poll::blocking::eventually(Duration::from_secs(20), || match store.pay(&audit).0 {
            payment if payment == all_paid(1) => Ok(()),
            payment => Err(format!("{payment:?}")),
        });
        let waited = started.elapsed();
        assert!(
            waited >= WINDOW,
            "restarted {restarted}: paid after {waited:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_event_whose_first_write_is_still_under_way_is_written_once() {
    const WINDOW: Duration = Duration::from_millis(400);
    let deadline = Instant::now() + WINDOW;
    let (leader_node, follower_node) = (Store::new(), Store::new());
    let realm = RealmId::generate();
    let record = encode_realm_id(&realm);
    let system = RealmId::system();
    let leader_store = &leader_node.storage;
    leader_store.put(&system, &record, b"{}").expect("realm");
    let leader = Arc::new(leader_node.audit().with_known_realms_only());
    let send = |leader: &Arc<EmbeddedAuditEngine>, realm: &RealmId, event: &[u8], until| {
        let write = AuditedWrite {
            realm: realm.clone(),
            event: event.to_vec(),
            conditions: Vec::new(),
            puts: Vec::new(),
            deletes: Vec::new(),
            ends_access: false,
        };
        Arc::clone(leader).write(write, Arc::new(move || Instant::now() < until))
    };
    let first = Arc::new(Mutex::new(Vec::new()));
    let connected = Arc::new(AtomicBool::new(false));
    follower_node.storage.chain_through({
        let (first, connected) = (Arc::clone(&first), Arc::clone(&connected));
        let (leader, runtime) = (Arc::clone(&leader), tokio::runtime::Handle::current());
        move |realm, event| {
            if !connected.load(Ordering::SeqCst) {
                *first.lock().expect("first") = event.to_vec();
                return Err(StorageError::ClusterWriteOutcomeUnknown {
                    reason: "test: the connection was reset".to_string(),
                });
            }
            let until = Instant::now() + Duration::from_secs(20);
            match runtime.block_on(send(&leader, realm, event, until))? {
                ChainedAnswer::Written(event) => Ok(LeaderChain::Written(event)),
                _ => panic!("the leader did not write the event"),
            }
        }
    });
    follower_node.storage.set_write_window(WINDOW);
    let follower = Arc::new(follower_node.audit());
    let (audit, request) = (Arc::clone(&follower), event(&realm, "u-1"));
    tokio::task::spawn_blocking(move || owe(audit.as_ref(), &request))
        .await
        .expect("kept");
    connected.store(true, Ordering::SeqCst);

    let first = first.lock().expect("first").clone();
    let payer = Arc::clone(&follower);
    leader_store.after_next_read("realm:id:", move || {
        let payment = std::thread::spawn(move || payer.pay_owed(&|| false, &mut |_| ()));
        payment.join().expect("join").expect("pay");
    });
    let answer = send(&leader, &realm, &first, deadline).await;
    assert!(
        matches!(
            answer,
            Ok(ChainedAnswer::Written(_) | ChainedAnswer::TooLate)
        ),
        "the leader answers the first write"
    );
    leader_store.assert_hook_ran();
    poll::eventually(Duration::from_secs(20), async || {
        let payer = Arc::clone(&follower);
        let payment =
            tokio::task::spawn_blocking(move || payer.pay_owed(&|| false, &mut |_| ())).await;
        match payment.expect("join").expect("pay").left {
            0 => Ok(()),
            left => Err(left),
        }
    })
    .await;
    let events = leader_node.recorded(&realm, &AuditAction::UserCreated);
    assert_eq!(events.len(), 1, "one change has one event: {events:?}");
}

#[test]
fn an_event_that_was_stamped_before_the_look_and_written_after_it_costs_no_second_look() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    audit.append(&event(&realm, "before")).expect("append");
    store.cut_off();
    owe(&audit, &event(&realm, "u-1"));
    store.storage.reconnect();
    let (other, clock, live) = (store.audit(), Arc::clone(&store.clock), realm.clone());
    store.storage.after_next_read("audit:chain:head", move || {
        other.append(&event(&live, "live")).expect("append");
        clock.advance(1_000_000);
    });
    store.storage.count_scans_of("audit:actor:");
    assert_eq!(store.pay(&audit).0, all_paid(1));
    store.storage.assert_hook_ran();
    assert_eq!(store.storage.counted_scans(), 1, "a look under the lock");
    let events = store.recorded(&realm, &AuditAction::UserCreated);
    assert_eq!(events.len(), 3);
}

fn new_realm(identity: &EmbeddedIdentityEngine) -> RealmId {
    let realm = CreateRealmRequest {
        name: "changes".to_string(),
        config: Some(RealmConfig {
            registration_policy: Some(RegistrationPolicy::Open),
            ..RealmConfig::default()
        }),
    };
    identity.create_realm(&realm).expect("realm").id().clone()
}

#[test]
fn events_after_a_long_wait_for_a_leader_are_kept_without_a_wait_of_their_own() {
    let store = Store::new();
    let audit = store.audit();
    let attempts = store.fail_attempts(usize::MAX, A_LONG_WAIT);
    let realm = RealmId::system();
    in_one_request(|| {
        for member in 0..5 {
            let recorded = audit.append_after_change(&event(&realm, &member.to_string()));
            let Ok(Recorded::Owed(AuditError::Storage(error))) = recorded else {
                panic!("{recorded:?}");
            };
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(StorageError::ClusterUnavailable {
                        cause: ClusterUnavailableCause::LeaderBusy,
                        reason,
                    }) if reason.contains("a busy moment")
                ),
                "event {member}: {error:?}"
            );
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(store.owed().len(), 5);

        poll::blocking::eventually(Duration::from_secs(20), || {
            owe(&audit, &event(&realm, "later"));
            match attempts.load(Ordering::SeqCst) {
                1 => Err("the leader was not asked again"),
                _ => Ok(()),
            }
        });
    });
}

#[test]
fn an_event_that_was_never_sent_is_written_without_a_wait() {
    let store = Store::new();
    let audit = store.audit();
    store
        .storage
        .set_write_window(Duration::from_secs(24 * 60 * 60));
    store.fail_attempts(1, A_LONG_WAIT);
    let realm = RealmId::generate();
    in_one_request(|| {
        for resource in ["sent", "never sent", "never sent either"] {
            owe(&audit, &event(&realm, resource));
        }
    });
    assert_eq!(store.pay(&audit).0, OwedPayment { paid: 2, left: 1 });
}

#[test]
fn a_long_wait_of_one_request_does_not_touch_the_others() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let (audit, realm) = (store.audit(), new_realm(&identity));
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let session = identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    store.fail_attempts(1, A_LONG_WAIT);
    in_one_request(|| {
        owe(&audit, &event(&RealmId::generate(), "slow"));
        in_one_request(|| write_now(&audit, &event(&realm, "another request")));
        std::thread::scope(|threads| {
            threads.spawn(|| write_now(&audit, &event(&realm, "no request")));
        });
        in_one_request(|| identity.revoke_session(&realm, session.id()))
            .expect("the leader answers");
        owe(&audit, &event(&realm, "the same request"));
    });
}

#[test]
fn an_event_after_a_quick_failure_is_tried() {
    let store = Store::new();
    let audit = store.audit();
    let attempts = store.fail_attempts(1, Duration::ZERO);
    let realm = RealmId::generate();
    in_one_request(|| {
        owe(&audit, &event(&realm, "refused at once"));
        write_now(&audit, &event(&realm, "tried"));
    });
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[test]
fn an_event_that_the_node_cannot_keep_is_tried_although_the_request_waited_in_vain() {
    for full in [true, false] {
        for failures in [1, 2] {
            let store = Store::new();
            let (audit, realm) = (store.audit(), RealmId::generate());
            if full {
                store.cut_off();
                for n in 1..MOST_OWED_ROWS {
                    owe(&audit, &event(&realm, &n.to_string()));
                }
                store.storage.reconnect();
            }
            let attempts = store.fail_attempts(failures, A_LONG_WAIT);
            in_one_request(|| {
                owe(&audit, &event(&realm, "slow"));
                if !full {
                    store.storage.refuse_next_write("rl:audit_owed:");
                }
                let next = audit.append_after_change(&event(&realm, "next"));
                assert!(
                    match failures {
                        1 => matches!(next, Ok(Recorded::Written(_))),
                        _ => matches!(next, Err(AuditError::Storage(_))),
                    },
                    "full {full}, {failures} failures: {next:?}"
                );
            });
            store.storage.assert_hook_ran();
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
        }
    }
}

#[test]
fn a_request_stops_waiting_when_the_node_can_keep_nothing_and_no_leader_answers() {
    let store = Store::new();
    let (audit, realm) = (store.audit(), RealmId::generate());
    store.cut_off();
    for n in 1..MOST_OWED_ROWS {
        owe(&audit, &event(&realm, &n.to_string()));
    }
    store.storage.reconnect();
    let attempts = store.fail_attempts(usize::MAX, A_LONG_WAIT);
    in_one_request(|| {
        owe(&audit, &event(&realm, "slow"));
        for n in 0..4 {
            let lost = audit.append_after_change(&event(&realm, &format!("lost-{n}")));
            assert!(matches!(lost, Err(AuditError::Storage(_))), "{lost:?}");
        }
    });
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[test]
fn a_token_that_was_not_issued_leaves_no_event() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let session = identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    store.storage.cut_off_writes_of("", RetryClass::Unavailable);
    let refused = identity.issue_tokens(&realm, user.id(), session.id());
    assert_eq!(
        class(&refused.map(drop)),
        Some(RetryClass::Unavailable),
        "no token without a leader"
    );
    store.pay(&store.audit());
    let events = store.recorded(&realm, &AuditAction::TokenIssued);
    assert_eq!(events.len(), 0, "{events:?}");

    let issued = identity.issue_tokens(&realm, user.id(), session.id());
    issued.expect("a token while the store works");
    assert_eq!(store.recorded(&realm, &AuditAction::TokenIssued).len(), 1);
}

#[test]
fn a_sign_in_whose_first_answer_was_lost_has_one_event() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    store.storage.lose_answer_of_next_write("audit:");
    let session = identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let found = identity.get_session(&realm, session.id()).expect("read");
    assert_eq!(found.map(|s| s.id().clone()), Some(session.id().clone()));
    let events = store.recorded(&realm, &AuditAction::SessionCreated);
    assert_eq!(events.len(), 1, "{events:?}");
}

const BEFORE: &str = "correct horse battery";
const AFTER: &str = "another horse battery";
const RP: &str = "changes.example.com";

fn totp_code(secret: &str) -> String {
    let secret = data_encoding::BASE32_NOPAD.decode(secret.as_bytes());
    let secret = secret.expect("base32 secret");
    let step = CHANGED_AT / 30_000_000;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let number = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", number % 1_000_000)
}

struct People {
    store: Store,
    id: EmbeddedIdentityEngine,
    realm: RealmId,
    user: UserId,
    members: Vec<UserId>,
    invited: UserId,
    org: OrganizationId,
    clients: Vec<ClientId>,
    agent: AgentId,
    idp: IdpId,
    session: SessionId,
    refresh: String,
    passkey: Vec<u8>,
}

impl People {
    fn new() -> Self {
        let store = Store::new();
        let (id, _) = store.identity();
        let realm = new_realm(&id);
        let new_user = |name: &str| {
            let user = id.create_user(&realm, &person(name)).expect("user");
            user.id().clone()
        };
        let user = new_user("u");
        let password = CleartextPassword::from_string(BEFORE.to_string());
        id.set_password(&realm, &user, &password).expect("password");
        let org = organization(&id, &realm, "org");
        let mut members = vec![user.clone()];
        members.extend(["a", "b"].map(new_user));
        for member in &members {
            id.add_member(&realm, &org, member, OrganizationRole::Member)
                .expect("member");
        }
        let invited = new_user("invited");
        invite(&id, &realm, &org, "invited", &user);
        let second = organization(&id, &realm, "second");
        invite(&id, &realm, &second, "invited", &user);
        let clients: Vec<ClientId> = ["one", "two"]
            .map(|name| register(&id, &realm, name))
            .into();
        for client in &clients {
            let grant = ConsentGrant {
                key: ConsentKey {
                    user_id: user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string()],
                via: ConsentSurface::Web,
            };
            id.grant_consent(&realm, &grant).expect("consent");
        }
        let owners = [
            AgentOwner::User(user.clone()),
            AgentOwner::User(user.clone()),
            AgentOwner::Organization(org.clone()),
        ];
        let [agent, ..] = owners.map(|owner| {
            let agent = CreateAgentRequest {
                display_name: "agent".to_string(),
                description: None,
                owner,
                capabilities: Vec::new(),
                max_delegation_depth: 1,
                endpoint_url: None,
            };
            id.create_agent_with_login(&realm, &agent, &AgentLoginRequest::default(), None)
                .expect("agent")
                .agent
        });
        let connector = connector(&realm);
        id.register_idp(&connector).expect("connector");
        id.link_external_identity(&realm, &user, &connector.id, &connector.issuer, "sub")
            .expect("link");
        let factor = id.enroll_totp(&realm, &user).expect("enrolment");
        id.verify_totp_enrollment(&realm, &user, &totp_code(&factor.secret_base32))
            .expect("second factor");
        let passkey = add_passkey(&id, &realm, &user);
        let signed_in = SessionContext {
            mfa_proof: MfaProof::Proved,
            ..SessionContext::default()
        };
        let sessions = [(); 2].map(|()| {
            id.create_session(&realm, &user, &signed_in)
                .expect("session")
        });
        let session = sessions[0].id().clone();
        let tokens = id.issue_tokens(&realm, &user, &session).expect("tokens");
        Self {
            agent: agent.id().clone(),
            idp: connector.id,
            refresh: tokens.refresh_token().to_string(),
            store,
            id,
            realm,
            user,
            members,
            invited,
            org,
            clients,
            session,
            passkey,
        }
    }

    fn events(&self) -> BTreeMap<String, usize> {
        let mut found = BTreeMap::new();
        let audit = self.store.audit();
        for realm in [&self.realm, &RealmId::system()] {
            assert!(audit.verify_integrity(realm, None, None).expect("verify"));
            let query = AuditQuery {
                limit: Some(1_000),
                ..AuditQuery::for_realm(realm.clone())
            };
            for event in audit.query(&query).expect("query") {
                *found.entry(event.action.to_string()).or_default() += 1;
            }
        }
        found
    }

    fn rows(&self) -> usize {
        let rows = self.store.storage.scan(&self.realm, &[], &[0xFF; 64]);
        let rows = rows.expect("scan");
        let other = |row: &&ScanEntry| !row.key.starts_with(b"audit:");
        rows.iter().filter(other).count()
    }
}

fn organization(identity: &EmbeddedIdentityEngine, realm: &RealmId, slug: &str) -> OrganizationId {
    let request = CreateOrganizationRequest {
        name: slug.to_string(),
        slug: slug.to_string(),
        ..CreateOrganizationRequest::default()
    };
    let made = identity.create_organization(realm, &request);
    made.expect("organization").id().clone()
}

fn invite(
    id: &EmbeddedIdentityEngine,
    realm: &RealmId,
    org: &OrganizationId,
    name: &str,
    by: &UserId,
) {
    let request = CreateInvitationRequest {
        org_id: org.clone(),
        email: format!("{name}@example.com"),
        role: OrganizationRole::Member,
        invited_by: by.clone(),
    };
    id.create_invitation(realm, &request).expect("invitation");
}

fn register(id: &EmbeddedIdentityEngine, realm: &RealmId, name: &str) -> ClientId {
    let request = RegisterClientRequest {
        client_name: name.to_string(),
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        require_consent: true,
        ..RegisterClientRequest::default()
    };
    let client = id.register_client(realm, &request).expect("client");
    client.client_id().clone()
}

fn add_passkey(id: &EmbeddedIdentityEngine, realm: &RealmId, user: &UserId) -> Vec<u8> {
    let options = RegistrationOptions {
        rp_id: RP.to_string(),
        discoverable: true,
    };
    let challenge = id
        .start_webauthn_registration(realm, user, &options)
        .expect("challenge");
    let origin = format!("https://{RP}");
    let (client_data, attestation) =
        TestAuthenticator::new(RP).build_verified_registration_response(&challenge, &origin);
    let added = id.complete_webauthn_registration(
        realm,
        user,
        &client_data,
        &attestation,
        &origin,
        true,
        &ClientExtensionResults::default(),
    );
    added.expect("passkey").credential_id().to_vec()
}

type Change = fn(&People) -> Result<(), IdentityError>;

const CHANGES: [(&str, Change); 24] = [
    ("change_password", |p| {
        let [old, new] = [BEFORE, AFTER].map(|text| CleartextPassword::from_string(text.into()));
        p.id.change_password(&p.realm, &p.user, &old, &new)
    }),
    ("set_password", |p| {
        let new = CleartextPassword::from_string(AFTER.to_string());
        p.id.set_password(&p.realm, &p.user, &new)
    }),
    ("disable_mfa", |p| p.id.disable_mfa(&p.realm, &p.user)),
    ("remove_own_passkey", |p| {
        p.id.remove_own_passkey(&p.realm, &p.user, &p.passkey)
    }),
    ("revoke_webauthn_credential", |p| {
        p.id.revoke_webauthn_credential(&p.realm, &p.user, &p.passkey)
    }),
    ("unlink_external_identity", |p| {
        p.id.unlink_external_identity(&p.realm, &p.user, &p.idp)
    }),
    ("disable_user", |p| {
        let request = UpdateUserRequest {
            status: Some(UserStatus::Disabled),
            ..UpdateUserRequest::default()
        };
        p.id.update_user(&p.realm, &p.user, &request).map(drop)
    }),
    ("delete_user", |p| p.id.delete_user(&p.realm, &p.members[1])),
    ("delete_user_with_two_invitations", |p| {
        p.id.delete_user(&p.realm, &p.invited)
    }),
    ("revoke_session", |p| {
        p.id.revoke_session(&p.realm, &p.session)
    }),
    ("revoke_all_user_sessions", |p| {
        let ended = p.id.revoke_all_user_sessions(&p.realm, &p.user, None);
        ended.map(drop)
    }),
    ("revoke_token", |p| {
        let request = TokenRevocationRequest {
            token: p.refresh.clone(),
            token_type_hint: None,
            revoking_client_id: None,
        };
        p.id.revoke_token(&p.realm, &request)
    }),
    ("revoke_all_consents_for_user", |p| {
        let revoked = p.id.revoke_all_consents_for_user(&p.realm, &p.user);
        revoked.map(drop)
    }),
    ("revoke_consent", |p| {
        let actor = Actor::User(p.user.clone());
        let revoked =
            p.id.revoke_consent(&p.realm, &p.user, &p.clients[0], &actor);
        revoked.map(drop)
    }),
    ("remove_member", |p| {
        p.id.remove_member(&p.realm, &p.org, &p.user)
    }),
    ("remove_three_members", |p| {
        let request = UpdateScimOrganizationRequest {
            remove_members: p.members.clone(),
            ..UpdateScimOrganizationRequest::default()
        };
        let stored = p.id.update_scim_organization(&p.realm, &p.org, &request);
        stored.map(drop)
    }),
    ("organization_needs_mfa", |p| {
        let request = UpdateOrganizationRequest {
            config: Some(OrganizationConfig {
                mfa_required: true.into(),
                ..OrganizationConfig::default()
            }),
            ..UpdateOrganizationRequest::default()
        };
        let updated = p.id.update_organization(&p.realm, &p.org, &request);
        updated.map(drop)
    }),
    ("suspend_realm_that_needs_mfa", |p| {
        let request = UpdateRealmRequest {
            status: Some(RealmStatus::Suspended),
            config: Some(RealmConfig {
                mfa_required: Some(true).into(),
                ..RealmConfig::default()
            }),
            ..UpdateRealmRequest::default()
        };
        p.id.update_realm(&p.realm, &request).map(drop)
    }),
    ("archive_client", |p| {
        let request = UpdateClientRequest {
            status: Some(ApplicationStatus::Archived),
            ..UpdateClientRequest::default()
        };
        let updated = p.id.update_client(&p.realm, &p.clients[0], &request);
        updated.map(drop)
    }),
    ("delete_client", |p| {
        p.id.delete_client(&p.realm, &p.clients[0])
    }),
    ("revoke_agent", |p| {
        p.id.revoke_agent(&p.realm, &p.agent, None).map(drop)
    }),
    ("delete_agent", |p| {
        p.id.delete_agent(&p.realm, &p.agent, None)
    }),
    ("delete_owner_of_two_agents", |p| {
        p.id.delete_user(&p.realm, &p.user)
    }),
    ("delete_organization", |p| {
        p.id.delete_organization(&p.realm, &p.org)
    }),
];

#[test]
fn a_change_is_done_and_recorded_in_full_when_none_of_its_events_can_be_written() {
    let mut differ = Vec::new();
    for (name, change) in CHANGES {
        let (online, cut_off) = (People::new(), People::new());
        let before = online.events();
        assert_eq!(cut_off.events(), before);
        change(&online).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_ne!(online.events(), before, "{name} has an event");

        cut_off.store.cut_off();
        let answer = change(&cut_off);
        assert!(
            matches!(class(&answer), Some(RetryClass::OutcomeUnknown)) || answer.is_ok(),
            "{name}: {answer:?}"
        );
        let (payment, _) = cut_off.store.pay(&cut_off.store.audit());
        assert_eq!(payment.left, 0, "{name}");
        let (want, got) = (online.events(), cut_off.events());
        if (&want, online.rows()) != (&got, cut_off.rows()) {
            let missing: Vec<_> = want
                .iter()
                .filter(|(k, n)| got.get(*k) != Some(n))
                .collect();
            let rows = (online.rows(), cut_off.rows());
            differ.push(format!("{name}: rows {rows:?}, events {missing:?}"));
        }
    }
    assert_eq!(differ, [""; 0], "changes that stopped half way");
}

fn registration(name: &str) -> RegisterUserRequest {
    RegisterUserRequest {
        email: format!("{name}@example.com"),
        display_name: name.to_string(),
        first_name: name.to_string(),
        last_name: name.to_string(),
        password: CleartextPassword::from_string(BEFORE.to_string()),
        client_ip: None,
        invitation_token: None,
    }
}

#[test]
fn an_account_whose_link_was_not_stored_still_has_its_events() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let count = |action| store.recorded(&realm, &action).len();
    let register = |name| {
        identity
            .register_user(&realm, &registration(name))
            .map(drop)
    };

    register("u").expect("registered");
    let created = count(AuditAction::UserCreated);
    assert_eq!(count(AuditAction::CredentialSet), 1);

    store
        .storage
        .cut_off_writes_of("email:verify:", RetryClass::Unavailable);
    let answer = register("v");
    assert_eq!(class(&answer), Some(RetryClass::Unavailable), "{answer:?}");
    store.storage.reconnect();
    assert_eq!(count(AuditAction::CredentialSet), 2);
    assert_eq!(count(AuditAction::UserCreated), 2 * created);
}

#[test]
fn a_password_chosen_with_a_link_is_recorded_when_an_earlier_event_failed() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let link = identity.register_user(&realm, &registration("u"));
    let link = link.expect("registered").verification_token.expect("link");
    let count = |action| store.recorded(&realm, &action).len();
    assert_eq!(count(AuditAction::CredentialSet), 1);

    store.cut_off();
    let new = CleartextPassword::from_string(AFTER.to_string());
    let answer = identity.verify_email_with_new_password(&realm, &link, &new);
    let answer = answer.map(drop);
    assert_eq!(
        class(&answer),
        Some(RetryClass::OutcomeUnknown),
        "{answer:?}"
    );
    let (payment, _) = store.pay(&store.audit());
    assert_eq!(payment.left, 0);
    assert_eq!(count(AuditAction::CredentialSet), 2);
}

#[test]
fn an_account_set_active_forgets_its_wrong_guesses_when_an_event_failed() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.register_user(&realm, &registration("u"));
    let user = user.expect("registered").user_id;
    let password = CleartextPassword::from_string(AFTER.to_string());
    let guess = || identity.verify_password(&realm, &user, &password);
    let locked = (0..100).any(|_| matches!(guess(), Err(IdentityError::RateLimited)));
    assert!(locked, "too many wrong guesses lock the account");

    store.cut_off();
    let request = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    let admin = AuditContext {
        actor: Actor::User(UserId::generate()),
        metadata: None,
    };
    let answer = identity.update_user_attributed(&realm, &user, &request, &admin);
    let answer = answer.map(drop);
    assert_eq!(
        class(&answer),
        Some(RetryClass::OutcomeUnknown),
        "{answer:?}"
    );
    store.storage.reconnect();
    let next = guess();
    assert!(!matches!(next, Err(IdentityError::RateLimited)), "{next:?}");
}

#[test]
fn a_batch_of_which_nothing_was_done_leaves_no_event() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let count = |action| store.recorded(&realm, &action).len();

    let taken = identity.bulk_create_users(&realm, &[person("u")]);
    assert_eq!(taken.expect("answers").len(), 1);
    let unknown = identity.bulk_disable_users(&realm, &[UserId::generate()]);
    assert_eq!(unknown.expect("answers").len(), 1);
    assert_eq!(count(AuditAction::BulkUsersCreated), 0);
    assert_eq!(count(AuditAction::BulkUsersDisabled), 0);

    identity
        .bulk_create_users(&realm, &[person("u"), person("v")])
        .expect("answers");
    let some = [UserId::generate(), user.id().clone()];
    identity.bulk_disable_users(&realm, &some).expect("answers");
    assert_eq!(count(AuditAction::BulkUsersCreated), 1);
    assert_eq!(count(AuditAction::BulkUsersDisabled), 1);
}

#[test]
fn a_batch_that_disabled_its_users_has_its_event_when_theirs_failed() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    identity
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    store.cut_off();
    let answer = identity.bulk_disable_users(&realm, &[user.id().clone()]);
    let answer = answer.map(drop);
    assert_eq!(
        class(&answer),
        Some(RetryClass::OutcomeUnknown),
        "{answer:?}"
    );
    let (payment, _) = store.pay(&store.audit());
    assert_eq!(payment.left, 0);
    let disabled = identity.get_user(&realm, user.id()).expect("read");
    assert_eq!(disabled.expect("user").status(), UserStatus::Disabled);
    let events = store.recorded(&realm, &AuditAction::BulkUsersDisabled);
    assert_eq!(events.len(), 1, "{events:?}");
}

#[test]
fn a_user_whose_disabling_was_refused_puts_no_event_on_the_batch() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    store
        .storage
        .cut_off_writes_of("usr:id:", RetryClass::Unavailable);
    let answers = identity
        .bulk_disable_users(&realm, &[user.id().clone()])
        .expect("answers");
    assert_ne!(answers[0].result, Ok(()));
    store.storage.reconnect();
    let events = store.recorded(&realm, &AuditAction::BulkUsersDisabled);
    assert_eq!(events.len(), 0, "{events:?}");
}

#[test]
fn what_a_deleted_user_got_during_the_deletion_goes_when_an_event_fails() {
    let store = Store::new();
    let identity = Arc::new(store.identity().0);
    let realm = new_realm(&identity);
    let [owner, user] = ["owner", "u"].map(|name| {
        let user = identity.create_user(&realm, &person(name)).expect("user");
        user.id().clone()
    });
    let org = organization(&identity, &realm, "org");
    let rows = |from: &[u8], to: &[u8]| {
        let rows = store.storage.scan(&realm, from, to).expect("rows");
        rows.len()
    };
    let (node, of, org) = (Arc::clone(&identity), realm.clone(), org);
    let them = user.clone();
    let storage = Arc::clone(&store.storage);
    store.storage.before_next_write("usr:id:", move || {
        invite(&node, &of, &org, "u", &owner);
        node.request_password_reset(&of, "u@example.com")
            .expect("answer")
            .expect("link");
        node.enroll_totp(&of, &them).expect("authenticator");
        storage.cut_off_writes_of("audit:", RetryClass::Unavailable);
    });
    let answer = identity.delete_user(&realm, &user);
    store.storage.assert_hook_ran();
    assert_eq!(
        class(&answer),
        Some(RetryClass::OutcomeUnknown),
        "{answer:?}"
    );
    assert_eq!(rows(b"rst:token:", b"rst:token;"), 0, "the link is gone");
    assert_eq!(rows(b"mfa:totp:", b"mfa:totp;"), 0, "the factor is gone");
    assert_eq!(store.pay(&store.audit()).0.left, 0);
    let withdrawn = store.recorded(&realm, &AuditAction::InvitationRevoked);
    assert_eq!(withdrawn.len(), 1, "{withdrawn:?}");
}

#[test]
fn a_removed_copy_gives_its_address_back_when_its_event_failed() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let copy = identity.create_user(&realm, &person("u")).expect("user");
    let reserved = || {
        let row = store.storage.get(&realm, b"email:reserved:u@example.com");
        row.expect("read").is_some()
    };

    store
        .storage
        .cut_off_writes_of("usr:id:", RetryClass::Unavailable);
    let refused = identity.remove_unfinished_copy(&realm, copy.id());
    assert_eq!(
        class(&refused),
        Some(RetryClass::Unavailable),
        "{refused:?}"
    );
    let kept = identity.get_user(&realm, copy.id()).expect("read");
    assert!(kept.is_some(), "the copy was not removed");

    store.cut_off();
    let removed = identity.remove_unfinished_copy(&realm, copy.id());
    assert_eq!(
        class(&removed),
        Some(RetryClass::OutcomeUnknown),
        "{removed:?}"
    );
    store.storage.reconnect();
    assert!(!reserved(), "the address is free");
    identity
        .create_user(&realm, &person("u"))
        .expect("the next copy");
}

#[test]
fn a_removed_copy_gives_its_address_back_when_the_cluster_is_lost_right_after() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let copy = identity.create_user(&realm, &person("u")).expect("user");
    let storage = Arc::clone(&store.storage);
    store.storage.after_next_write("usr:id:", move || {
        storage.cut_off_writes_of("", RetryClass::Unavailable);
    });
    let removed = identity.remove_unfinished_copy(&realm, copy.id());
    assert_eq!(
        class(&removed),
        Some(RetryClass::Unavailable),
        "{removed:?}"
    );
    store.storage.reconnect();
    identity
        .create_user(&realm, &person("u"))
        .expect("the address is free");
}

#[test]
fn a_move_is_not_done_while_an_agent_of_the_disabled_user_keeps_its_access() {
    let store = Store::new();
    let (identity, rbac) = store.identity();
    let realm = |name: &str| {
        let request = CreateRealmRequest {
            name: name.to_string(),
            config: None,
        };
        let made = identity.create_realm(&request).expect("realm");
        made.id().clone()
    };
    let (src, dst) = (realm("old-portal"), realm("new-portal"));
    let user = identity.create_user(&src, &person("u")).expect("user");
    let user = user.id().clone();
    let set_source = |status| {
        let change = UpdateRealmRequest {
            status: Some(status),
            ..Default::default()
        };
        identity.update_realm(&src, &change).expect("status");
    };
    let run = || {
        set_source(RealmStatus::Suspended);
        let opts = CrossRealmMigrateOptions {
            move_semantics: true,
            orgs: true,
            ..Default::default()
        };
        let rows = store.storage.as_ref();
        let report =
            execute_cross_realm_migration(&identity, &rbac, rows, &src, &dst, "old-portal", &opts)
                .expect("run");
        set_source(RealmStatus::Active);
        report
    };
    let in_source = || identity.get_user(&src, &user).expect("read").is_some();

    let storage = Arc::clone(&store.storage);
    store
        .storage
        .after_next_write("usr:id:", move || storage.refuse_next_write("usr:id:"));
    run();
    assert!(in_source(), "the first run stops with the user in both");

    let agent = CreateAgentRequest {
        display_name: "agent".to_string(),
        description: None,
        owner: AgentOwner::User(user.clone()),
        capabilities: Vec::new(),
        max_delegation_depth: 1,
        endpoint_url: None,
    };
    let made = identity
        .create_agent_with_login(&dst, &agent, &AgentLoginRequest::default(), None)
        .expect("agent");
    let request = ClientCredentialsRequest {
        client_id: ClientId::new(*made.agent.id().as_uuid()),
        client_secret: made.client_secret.map(|s| s.expose().to_string()),
        scope: None,
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    };
    let token = identity
        .client_credentials_token(&dst, &request)
        .expect("token");
    let works = || identity.validate_token(&dst, token.access_token()).is_ok();
    assert!(works());

    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..Default::default()
    };
    identity
        .update_user(&src, &user, &disable)
        .expect("disabled in the source");
    let cut_off = format!("oauth:revjti:agent-cutoff:{}", made.agent.id().as_uuid());
    store.storage.refuse_next_write(&cut_off);
    let stopped = run();
    store.storage.assert_hook_ran();
    assert_eq!((stopped.migrated, stopped.failed), (0, 1));
    assert!(in_source() && works());

    let done = run();
    assert_eq!((done.migrated, done.failed), (1, 0));
    assert!(!in_source() && !works());
}

#[test]
fn a_user_that_was_disabled_but_not_deleted_is_not_reported_as_deleted() {
    let store = Store::new();
    let (identity, rbac) = store.identity();
    let system = RealmId::system();
    let user = identity.create_admin_user(&person("op")).expect("user");
    identity
        .create_session(&system, user.id(), &SessionContext::default())
        .expect("session");
    let turn = rbac.operator_turn(&system).expect("turn");
    let admin = AuditContext {
        actor: Actor::System,
        metadata: None,
    };
    store.cut_off();
    store.storage.refuse_next_write("email:reserved:");
    let answer = identity.delete_user_in_turn(&system, user.id(), Some(&admin), Some(&turn));
    store.storage.assert_hook_ran();
    let left = identity.get_user(&system, user.id()).expect("read");
    let left = left.expect("the user is not deleted");
    assert_eq!(left.status(), UserStatus::Disabled);
    assert!(
        matches!(&answer, Err(IdentityError::Storage(_))) && class(&answer).is_none(),
        "the refused deletion and not the late event: {answer:?}"
    );
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[test]
fn a_code_that_was_spent_meanwhile_is_refused_as_such_when_an_event_fails() {
    let spent_meanwhile = |store: &Store, realm: &RealmId, prefix: &'static str| {
        let (storage, of) = (Arc::clone(&store.storage), realm.clone());
        store.storage.before_next_write(prefix, move || {
            let end = [prefix.as_bytes(), &[0xFF]].concat();
            let codes = storage.scan(&of, prefix.as_bytes(), &end).expect("codes");
            for code in codes {
                storage.delete(&of, &code.key).expect("spent");
            }
            storage.cut_off_writes_of("audit:", RetryClass::Unavailable);
        });
    };
    let ended = |store: &Store, realm: &RealmId| {
        store.storage.assert_hook_ran();
        assert_eq!(store.pay(&store.audit()).0, all_paid(1));
        let events = store.recorded(realm, &AuditAction::SessionRevoked);
        assert_eq!(events.len(), 1, "{events:?}");
    };

    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let client = register(&identity, &realm, "one");
    let code = identity
        .issue_authorization_code(
            &realm,
            user.id(),
            &client,
            "https://app.example.com/cb",
            "openid",
            "state",
            Some(CHALLENGE.to_string()),
            Some(CodeChallengeMethod::S256),
            None,
            Vec::new(),
            None,
            None,
        )
        .expect("code");
    spent_meanwhile(&store, &realm, "oauth:code:");
    let request = TokenExchangeRequest {
        client_id: client,
        code: code.code().to_string(),
        redirect_uri: "https://app.example.com/cb".to_string(),
        code_verifier: Some(VERIFIER.to_string()),
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    };
    let answer = identity.exchange_authorization_code(&realm, &request);
    let answer = answer.map(drop);
    assert!(
        matches!(answer, Err(IdentityError::InvalidAuthorizationCode)),
        "{answer:?}"
    );
    ended(&store, &realm);

    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let device = RegisterClientRequest {
        client_name: "device".to_string(),
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        grant_types: vec![GRANT_DEVICE_CODE.to_string()],
        ..RegisterClientRequest::default()
    };
    let client = identity.register_client(&realm, &device).expect("client");
    let request = DeviceAuthorizationRequest {
        client_id: client.client_id().clone(),
        scope: Some("openid".to_string()),
        resource: None,
    };
    let codes = identity.device_authorize(&realm, &request).expect("codes");
    identity
        .approve_device(&realm, &codes.user_code, user.id())
        .expect("approved");
    spent_meanwhile(&store, &realm, "oauth:device:");
    let answer =
        identity.poll_device_token(&realm, &codes.device_code, client.client_id(), None, None);
    let answer = answer.map(drop);
    assert!(
        matches!(answer, Err(IdentityError::DeviceCodeExpired)),
        "{answer:?}"
    );
    ended(&store, &realm);
}

#[test]
fn a_user_is_disabled_when_the_event_of_an_earlier_part_failed_and_a_session_began_meanwhile() {
    const MORE_THAN_ONE_WRITE: usize = 501;
    let store = Store::new();
    let identity = Arc::new(store.identity().0);
    let realm = new_realm(&identity);
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let user = user.id().clone();
    for _ in 0..MORE_THAN_ONE_WRITE {
        identity
            .create_session(&realm, &user, &SessionContext::default())
            .expect("session");
    }
    store.cut_off();
    let (node, of, them) = (Arc::clone(&identity), realm.clone(), user.clone());
    let storage = Arc::clone(&store.storage);
    store.storage.before_next_write("usr:id:", move || {
        storage.reconnect();
        node.create_session(&of, &them, &SessionContext::default())
            .expect("session");
    });
    let request = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    identity
        .update_user(&realm, &user, &request)
        .expect("the events of the first part are kept and nothing else failed");
    store.storage.assert_hook_ran();
    let disabled = identity.get_user(&realm, &user).expect("read");
    assert_eq!(disabled.expect("user").status(), UserStatus::Disabled);
    assert_eq!(store.pay(&store.audit()).0.left, 0);
    let ended = store.recorded(&realm, &AuditAction::SessionRevoked);
    assert_eq!(ended.len(), MORE_THAN_ONE_WRITE + 1);
}

#[test]
fn a_connector_is_switched_off_when_the_event_of_a_session_failed() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = new_realm(&identity);
    let connector = connector(&realm);
    identity.register_idp(&connector).expect("connector");
    let user = identity.create_user(&realm, &person("u")).expect("user");
    identity
        .link_external_identity(&realm, user.id(), &connector.id, &connector.issuer, "up-1")
        .expect("link");
    let context = SessionContext {
        sign_in: SignInMethod::FederatedBy(ProviderSignIn::new(&connector.id, None)),
        ..SessionContext::default()
    };
    let session = identity.create_session(&realm, user.id(), &context);
    let session = session.expect("session").id().clone();

    store.storage.refuse_next_write("audit:");
    let answer = identity.disable_idp(&realm, &connector.id);
    assert_eq!(class(&answer), None, "{answer:?}");
    assert!(answer.is_err_and(|e| e.to_string().contains("session_revoked")));
    let session = identity.get_session(&realm, &session).expect("read");
    assert_eq!(session.map(|s| s.id().clone()), None, "the session is over");
    let left = identity.list_idps(&realm).expect("connectors");
    assert_eq!(left, [], "the connector is off");
}

#[test]
fn a_session_on_a_refused_network_is_refused_as_such_when_an_event_fails() {
    let store = Store::new();
    let (identity, _) = store.identity();
    let realm = identity.create_realm(&CreateRealmRequest {
        name: "walled".to_string(),
        config: Some(RealmConfig {
            cidr_policy: Some(CidrPolicy {
                allow: Vec::new(),
                deny: vec!["192.0.2.0/24".to_string()],
            }),
            ..RealmConfig::default()
        }),
    });
    let realm = realm.expect("realm").id().clone();
    let user = identity.create_user(&realm, &person("u")).expect("user");
    let context = SessionContext {
        ip_address: Some("198.51.100.7".to_string()),
        ..SessionContext::default()
    };
    let session = identity.create_session(&realm, user.id(), &context);
    let session = session.expect("session").id().clone();

    store.cut_off();
    let refused = identity.check_session_network(&realm, &session, Some("192.0.2.7"));
    assert!(
        matches!(refused, Err(IdentityError::Unauthorized)),
        "{refused:?}"
    );
    let left = identity.get_session(&realm, &session).expect("read");
    assert_eq!(left.map(|s| s.id().clone()), None, "the session is over");
}
