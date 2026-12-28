use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::cluster_fixture::{blocking, ThreeNodes};
use hearth_test_support::hooked_storage::HookedStorage;

const SECOND: i64 = 1_000_000;
const LOCK_SECS: i64 = 5 * 60;

fn node(storage: Arc<dyn StorageEngine>, clock: &Arc<FakeClock>) -> Arc<EmbeddedIdentityEngine> {
    let clock = Arc::clone(clock) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    Arc::new(
        EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::new(audit) as Arc<dyn AuditEngine>,
        )
        .unwrap(),
    )
}

fn code_at(secret_base32: &str, clock: &FakeClock) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .unwrap();
    let step = clock.now().as_unix_secs() / 30;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[19] & 0x0f);
    let word = u32::from_be_bytes(hash[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", word % 1_000_000)
}

struct Account {
    realm: RealmId,
    user: UserId,
    secret: String,
    clock: Arc<FakeClock>,
}

impl Account {
    fn new(node: &EmbeddedIdentityEngine, clock: &Arc<FakeClock>) -> Self {
        let realm = node
            .create_realm(&CreateRealmRequest {
                name: "second-factor".into(),
                config: None,
            })
            .unwrap()
            .id()
            .clone();
        let user = node
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "ada@example.com".into(),
                    display_name: "Ada".into(),
                    ..CreateUserRequest::default()
                },
            )
            .unwrap()
            .id()
            .clone();
        let secret = node
            .enroll_totp(&realm, &user)
            .unwrap()
            .secret_base32
            .clone();
        node.verify_totp_enrollment(&realm, &user, &code_at(&secret, clock))
            .unwrap();
        clock.advance(90 * SECOND);
        Self {
            realm,
            user,
            secret,
            clock: Arc::clone(clock),
        }
    }

    fn right(&self, node: &EmbeddedIdentityEngine) -> Result<(), IdentityError> {
        node.verify_totp(&self.realm, &self.user, &code_at(&self.secret, &self.clock))
    }

    fn wrong(&self, node: &EmbeddedIdentityEngine) -> Result<(), IdentityError> {
        let right: u32 = code_at(&self.secret, &self.clock).parse().unwrap();
        let wrong = format!("{:06}", (right + 500_000) % 1_000_000);
        node.verify_totp(&self.realm, &self.user, &wrong)
    }

    fn lock_left(&self, node: &EmbeddedIdentityEngine) -> Duration {
        node.mfa_lockout_remaining(&self.realm, &self.user)
    }
}

fn assert_wrong(outcome: &Result<(), IdentityError>) {
    assert!(
        matches!(outcome, Err(IdentityError::InvalidMfaCode)),
        "expected a checked, wrong code, got {outcome:?}"
    );
}

fn assert_locked(outcome: &Result<(), IdentityError>) {
    assert!(
        matches!(outcome, Err(IdentityError::RateLimited)),
        "expected a locked second factor, got {outcome:?}"
    );
}

struct Nodes {
    storage: Arc<HookedStorage>,
    clock: Arc<FakeClock>,
    _dir: tempfile::TempDir,
}

impl Nodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().into())).unwrap();
        Self {
            storage: Arc::new(HookedStorage::new(Arc::new(store))),
            clock: Arc::new(FakeClock::new(Timestamp::from_micros(
                1_700_000_100 * SECOND,
            ))),
            _dir: dir,
        }
    }

    fn start(&self) -> Arc<EmbeddedIdentityEngine> {
        node(
            Arc::clone(&self.storage) as Arc<dyn StorageEngine>,
            &self.clock,
        )
    }

    fn just_before_a_window_ends(&self) {
        let now = self.clock.now().as_micros() / SECOND;
        self.clock
            .advance((LOCK_SECS - now.rem_euclid(LOCK_SECS) - 1) * SECOND);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn wrong_codes_spread_over_a_cluster_lock_the_second_factor_everywhere() {
    let cluster = ThreeNodes::start().await;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_800_000_000 * SECOND,
    )));
    let (store, setup_clock) = (Arc::clone(&cluster.leader().storage), Arc::clone(&clock));
    let (leader, account) = blocking(move || {
        let leader = node(store, &setup_clock);
        let account = Account::new(&leader, &setup_clock);
        (leader, Arc::new(account))
    })
    .await;
    cluster.converge().await;

    let mut nodes = vec![leader];
    for follower in cluster.followers() {
        let (store, clock) = (Arc::clone(&follower.storage), Arc::clone(&clock));
        nodes.push(blocking(move || node(store, &clock)).await);
    }
    for turn in 0..5 {
        let (engine, account) = (Arc::clone(&nodes[turn % 3]), Arc::clone(&account));
        assert_wrong(&blocking(move || account.wrong(&engine)).await);
        cluster.converge().await;
    }
    for engine in &nodes {
        let (engine, account) = (Arc::clone(engine), Arc::clone(&account));
        let (outcome, left) =
            blocking(move || (account.right(&engine), account.lock_left(&engine))).await;
        assert_locked(&outcome);
        assert_eq!(left, Duration::from_secs(300), "every node names one time");
    }

    clock.advance(LOCK_SECS * SECOND);
    let (engine, unlocked) = (Arc::clone(&nodes[1]), Arc::clone(&account));
    blocking(move || unlocked.right(&engine))
        .await
        .expect("the lock ends on every node");
    cluster.shutdown();
}

#[test]
fn the_lock_counts_from_the_last_wrong_code_and_not_by_the_clock_on_the_wall() {
    let nodes = Nodes::new();
    let all = [nodes.start(), nodes.start(), nodes.start()];
    let account = Account::new(&all[0], &nodes.clock);
    nodes.just_before_a_window_ends();
    for turn in 0..4 {
        assert_wrong(&account.wrong(&all[turn % 3]));
    }
    nodes.clock.advance(2 * SECOND);
    assert_wrong(&account.wrong(&all[1]));

    for engine in &all {
        assert_locked(&account.right(engine));
    }
    assert_locked(&account.right(&nodes.start()));
    nodes.clock.advance((LOCK_SECS - 1) * SECOND);
    assert_eq!(account.lock_left(&all[2]), Duration::from_secs(1));
    assert_locked(&account.right(&all[2]));

    nodes.clock.advance(SECOND);
    assert_eq!(account.lock_left(&all[2]), Duration::ZERO);
    account.right(&all[2]).expect("the lock has ended");
    nodes.clock.advance(30 * SECOND);
    for turn in 0..4 {
        assert_wrong(&account.wrong(&all[turn % 3]));
    }
    account
        .right(&all[1])
        .expect("a correct code starts the count again on every node");
}

#[test]
fn a_guess_on_another_node_in_the_same_moment_is_counted() {
    let nodes = Nodes::new();
    let (here, there) = (nodes.start(), nodes.start());
    let account = Arc::new(Account::new(&here, &nodes.clock));
    for _ in 0..4 {
        assert_wrong(&account.wrong(&here));
    }
    let (other, guesses) = (Arc::clone(&there), Arc::clone(&account));
    nodes.storage.before_next_write("mfa:guesses:", move || {
        assert_wrong(&guesses.wrong(&other));
    });
    assert_locked(&account.right(&here));
    nodes.storage.assert_hook_ran();
}

#[test]
fn old_counts_are_forgotten_after_a_day_but_not_a_lock() {
    let nodes = Nodes::new();
    let engine = nodes.start();
    let account = Account::new(&engine, &nodes.clock);
    for _ in 0..4 {
        assert_wrong(&account.wrong(&engine));
    }
    nodes.clock.advance(24 * 60 * 60 * SECOND);
    engine.sweep_expired(&account.realm).unwrap();
    for _ in 0..4 {
        assert_wrong(&account.wrong(&engine));
    }
    assert_wrong(&account.wrong(&engine));
    nodes.clock.advance(2 * 24 * 60 * 60 * SECOND);
    engine.sweep_expired(&account.realm).unwrap();
    assert_wrong(&account.wrong(&engine));
    assert_locked(&account.right(&engine));
}
