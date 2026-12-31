use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SystemClock, Timestamp, UserId};
use hearth::identity::hibp::{HibpError, HibpTransport};
use hearth::identity::prelude::*;
use hearth::identity::{
    init_user_create_gate, user_create_gate, BreachCheckConfig, CleartextPassword,
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, IdentityFacade, KdfGate, KdfGateConfig, RealmConfig,
    RegisterUserRequest, RegistrationPolicy, UserCreateGateConfig,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::poll;

const SOON: Duration = Duration::from_secs(10);
const PASSWORD: &str = "correct horse battery staple";

#[derive(Debug, Default)]
struct Barrier {
    closed: Mutex<bool>,
    opened: Condvar,
    waiting: AtomicBool,
}

impl Barrier {
    fn set_closed(&self, closed: bool) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = closed;
        self.opened.notify_all();
    }

    fn pass(&self) {
        let closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        if *closed {
            self.waiting.store(true, Ordering::SeqCst);
        }
        let _open = self
            .opened
            .wait_while(closed, |closed| *closed)
            .unwrap_or_else(PoisonError::into_inner);
    }

    async fn reached(&self) {
        poll::eventually(SOON, async || {
            self.waiting
                .load(Ordering::SeqCst)
                .then_some(())
                .ok_or("nothing waits at the barrier")
        })
        .await;
    }
}

#[derive(Debug)]
struct SlowClock(Arc<Barrier>);

impl Clock for SlowClock {
    fn now(&self) -> Timestamp {
        self.0.pass();
        SystemClock.now()
    }
}

struct SlowLookup {
    barrier: Arc<Barrier>,
    lookups: AtomicU32,
    timeout: Mutex<Option<Duration>>,
}

impl HibpTransport for SlowLookup {
    fn get_range(
        &self,
        _prefix: &str,
        _api_key: Option<&str>,
        timeout: Duration,
    ) -> Result<String, HibpError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        *self.timeout.lock().expect("timeout") = Some(timeout);
        self.barrier.pass();
        Ok(String::new())
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    identity: IdentityFacade,
    gate: KdfGate,
    realm: RealmId,
    user: UserId,
    others: Vec<UserId>,
    clock: Arc<Barrier>,
    lookup: Arc<SlowLookup>,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage: Arc<dyn StorageEngine> = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("storage"),
    );
    let slow = Arc::new(Barrier::default());
    let clock: Arc<dyn Clock> = Arc::new(SlowClock(Arc::clone(&slow)));
    let audit: Arc<dyn AuditEngine> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    let lookup = Arc::new(SlowLookup {
        barrier: Arc::default(),
        lookups: AtomicU32::new(0),
        timeout: Mutex::new(None),
    });
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let engine = EmbeddedIdentityEngine::with_rbac(storage, clock, config, rbac, audit)
        .expect("engine")
        .with_hibp_transport(Arc::clone(&lookup) as Arc<dyn HibpTransport>);
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "acme".to_string(),
            config: Some(RealmConfig {
                breach_check: BreachCheckConfig {
                    timeout_ms: 1234,
                    ..BreachCheckConfig::default()
                },
                registration_policy: Some(RegistrationPolicy::Open),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let user = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .expect("user")
        .id()
        .clone();
    let others = (0..64)
        .map(|i| {
            let request = CreateUserRequest {
                email: format!("user{i}@example.com"),
                display_name: "User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            };
            let user = engine.create_user(&realm, &request).expect("user");
            user.id().clone()
        })
        .collect();
    Setup {
        _dir: dir,
        identity: IdentityFacade::from(Arc::new(engine)),
        gate: KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(50),
            retry_after: Duration::from_secs(1),
            ..KdfGateConfig::default()
        }),
        realm,
        user,
        others,
        clock: slow,
        lookup,
    }
}

fn registration(email: &str) -> RegisterUserRequest {
    RegisterUserRequest {
        email: email.to_string(),
        display_name: "Grace".to_string(),
        first_name: String::new(),
        last_name: String::new(),
        password: password(),
        invitation_token: None,
        client_ip: None,
    }
}

fn password() -> CleartextPassword {
    CleartextPassword::from_string(PASSWORD.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_does_not_free_the_permit_of_a_running_check() {
    let s = Arc::new(setup());
    s.identity
        .set_password(&s.realm, &s.user, password())
        .await
        .expect("set password");
    s.clock.set_closed(true);
    let request = tokio::spawn({
        let s = Arc::clone(&s);
        async move {
            let wrong = CleartextPassword::from_string("not the password".to_string());
            let check = s.identity.verify_password(&s.realm, &s.user, wrong);
            s.gate.admitted(check).await.map(|_| ())
        }
    });
    s.clock.reached().await;

    request.abort();
    let left = request.await.expect_err("the request was cancelled");
    assert!(left.is_cancelled());
    assert_eq!(
        s.gate.available_permits(),
        0,
        "the check still runs, so its permit must stay taken"
    );

    s.clock.set_closed(false);
    poll::eventually(SOON, async || match s.gate.available_permits() {
        1 => Ok(()),
        free => Err(free),
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_breach_lookup_takes_no_permit_and_obeys_its_timeout() {
    let s = Arc::new(setup());
    s.lookup.barrier.set_closed(true);
    let change = tokio::spawn({
        let s = Arc::clone(&s);
        async move {
            let change = s.identity.set_password(&s.realm, &s.user, password());
            s.gate.admitted(change).await
        }
    });
    s.lookup.barrier.reached().await;

    let sign_in = s.gate.admitted(async {}).await;
    assert!(
        sign_in.is_ok_and(|()| true),
        "a sign-in must be admitted while the lookup waits for the network"
    );
    assert_eq!(
        *s.lookup.timeout.lock().expect("timeout"),
        Some(Duration::from_millis(1234)),
        "the realm's breach_check.timeout_ms"
    );

    let hash = s.gate.admit().await.expect("another hash");
    s.lookup.barrier.set_closed(false);
    poll::throughout(Duration::from_millis(200), async || {
        if change.is_finished() {
            Err("the password was hashed without a permit")
        } else {
            Ok(())
        }
    })
    .await;
    drop(hash);
    change
        .await
        .expect("join")
        .expect("admitted")
        .expect("password set");
    assert_eq!(s.gate.available_permits(), 1);
}

type Change = tokio::task::JoinHandle<Result<(), IdentityError>>;

fn change(s: &Arc<Setup>, user: &UserId) -> Change {
    let (s, user) = (Arc::clone(s), user.clone());
    tokio::spawn(async move {
        let change = s.identity.set_password(&s.realm, &user, password());
        s.gate.admitted(change).await.expect("admitted")
    })
}

async fn lookups(s: &Setup, expected: u32) {
    poll::eventually(SOON, async || {
        match s.lookup.lookups.load(Ordering::SeqCst) {
            n if n == expected => Ok(()),
            n => Err(n),
        }
    })
    .await;
}

fn refused(result: &Result<(), IdentityError>) -> bool {
    matches!(result, Err(IdentityError::KdfOverloaded { .. }))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_finds_every_waiting_place_taken_is_refused_and_keeps_no_permit() {
    let s = Arc::new(setup());
    s.lookup.barrier.set_closed(true);
    let mut waiting = Vec::new();
    for (i, user) in s.others.iter().enumerate() {
        waiting.push(change(&s, user));
        lookups(&s, u32::try_from(i + 1).expect("count")).await;
    }
    assert_eq!(waiting.len(), 64);

    let extra = change(&s, &s.user).await.expect("join");

    assert!(refused(&extra), "{extra:?}");
    assert_eq!(s.gate.available_permits(), 1, "sign-ins go on");
    s.lookup.barrier.set_closed(false);
    for change in waiting {
        change.await.expect("join").expect("password set");
    }
    change(&s, &s.user)
        .await
        .expect("join")
        .expect("a place is free again");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_account_waits_for_one_breach_lookup() {
    let s = Arc::new(setup());
    s.lookup.barrier.set_closed(true);
    let first = change(&s, &s.user);
    lookups(&s, 1).await;

    let second = change(&s, &s.user).await.expect("join");

    assert!(refused(&second), "{second:?}");
    let other = change(&s, &s.others[0]);
    lookups(&s, 2).await;
    s.lookup.barrier.set_closed(false);
    first.await.expect("join").expect("password set");
    other.await.expect("join").expect("password set");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_required_update_that_waits_makes_no_other_request_wait() {
    let s = Arc::new(setup());
    s.identity
        .set_password(&s.realm, &s.user, password())
        .await
        .expect("set password");
    s.lookup.barrier.set_closed(true);
    let update = || {
        let s = Arc::clone(&s);
        tokio::spawn(async move {
            let new = CleartextPassword::from_string("a brand new passphrase".to_string());
            let expires = Timestamp::from_micros(i64::MAX);
            let generation = s.identity.access_generation(&s.realm, &s.user);
            let update = s.identity.complete_required_password_update(
                &s.realm,
                &s.user,
                "one session",
                expires,
                generation.expect("access generation"),
                password(),
                new,
            );
            let updated = s.gate.admitted(update).await.expect("admitted");
            updated.map(|_| ())
        })
    };
    let first = update();
    lookups(&s, 2).await;

    let second = update().await.expect("join");

    assert!(refused(&second), "{second:?}");
    assert_eq!(s.gate.available_permits(), 1);
    s.lookup.barrier.set_closed(false);
    first.await.expect("join").expect("password set");
}

fn sign_up(s: &Arc<Setup>, email: &str) -> Change {
    let (s, email) = (Arc::clone(s), email.to_string());
    tokio::spawn(async move {
        let request = registration(&email);
        let sign_up = s.identity.register_user(&s.realm, request);
        let done = s.gate.admitted_to_create(sign_up).await.expect("admitted");
        done.map(|_| ())
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_that_waits_for_the_network_holds_no_create_permit() {
    init_user_create_gate(UserCreateGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(50),
        retry_after: Duration::from_secs(1),
    });
    let creates = user_create_gate();
    let s = Arc::new(setup());
    s.lookup.barrier.set_closed(true);
    let first = sign_up(&s, "grace@example.com");
    lookups(&s, 1).await;
    let second = sign_up(&s, "alan@example.com");
    lookups(&s, 2).await;

    let admin = creates.admit().await.expect("an administrator can create");
    assert_eq!(s.gate.available_permits(), 1);
    s.lookup.barrier.set_closed(false);
    for sign_up in [first, second] {
        let shed = sign_up.await.expect("join");
        assert!(refused(&shed), "created a user without a permit: {shed:?}");
    }
    drop(admin);
    sign_up(&s, "grace@example.com")
        .await
        .expect("join")
        .expect("registered");
    assert_eq!(creates.available_permits(), 1);
    assert_eq!(s.gate.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_that_the_full_server_refuses_uses_up_no_attempt() {
    init_user_create_gate(UserCreateGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(50),
        retry_after: Duration::from_secs(1),
    });
    let creates = user_create_gate();
    let s = Arc::new(setup());
    for attempt in 1..=5 {
        s.lookup.barrier.set_closed(true);
        let shed = sign_up(&s, "grace@example.com");
        lookups(&s, attempt).await;
        let admin = creates.admit().await.expect("an administrator can create");
        s.lookup.barrier.set_closed(false);
        let shed = shed.await.expect("join");
        assert!(refused(&shed), "attempt {attempt}: {shed:?}");
        drop(admin);
    }
    sign_up(&s, "grace@example.com")
        .await
        .expect("join")
        .expect("registered");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registration_looks_its_password_up_once() {
    let s = setup();
    s.identity
        .register_user(&s.realm, registration("grace@example.com"))
        .await
        .expect("register");
    assert_eq!(s.lookup.lookups.load(Ordering::SeqCst), 1);
}
