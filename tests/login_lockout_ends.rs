use std::sync::Arc;

use hearth::audit::{Actor, AuditContext};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::{
    CleartextPassword, CreateUserRequest, IdentityError, UpdateUserRequest, UserStatus,
};
use hearth_test_support::common::TestHarness;

const EMAIL: &str = "locked@example.com";
const PASSWORD: &str = "correct-horse-battery-staple-42";
const NEW_PASSWORD: &str = "another-correct-horse-battery-77";
const SECOND: i64 = 1_000_000;
const MAX_FAILURES: usize = 5;
const LOCKOUT: i64 = 300 * SECOND;
const ADDRESS: &str = "203.0.113.7";
const MAX_PER_ADDRESS: i64 = 10;
const WINDOW_SECONDS: i64 = 60;

struct Env {
    harness: TestHarness,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
}

fn pw(value: &str) -> CleartextPassword {
    CleartextPassword::from_string(value.to_string())
}

async fn env() -> Env {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000 * SECOND,
    )));
    let harness = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("harness");
    let realm = harness.create_realm();
    let user = harness
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: EMAIL.to_string(),
                display_name: "Locked".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .expect("user")
        .id()
        .clone();
    harness
        .identity()
        .set_password(&realm, &user, &pw(PASSWORD))
        .expect("password");
    Env {
        harness,
        clock,
        realm,
        user,
    }
}

impl Env {
    fn sign_in(&self, password: &str) -> Result<bool, IdentityError> {
        self.harness
            .identity()
            .verify_password(&self.realm, &self.user, &pw(password))
    }

    fn lock(&self) {
        for _ in 0..MAX_FAILURES {
            assert!(matches!(self.sign_in("wrong-guess"), Ok(false)));
        }
        self.assert_locked();
    }

    fn assert_locked(&self) {
        let result = self.sign_in(PASSWORD);
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "the account must be locked: {result:?}"
        );
    }

    fn fail_from_address(&self) {
        self.harness
            .identity()
            .record_ip_login_attempt(&self.realm, ADDRESS);
    }

    fn address_is_blocked(&self) -> bool {
        self.harness
            .identity()
            .check_ip_login_rate_limit(&self.realm, ADDRESS)
            .is_err()
    }

    fn retry_after(&self) -> u64 {
        self.harness
            .identity()
            .ip_login_retry_after_secs(&self.realm, ADDRESS)
    }
}

#[tokio::test]
async fn one_wrong_password_after_a_lockout_does_not_lock_again() {
    let env = env().await;
    env.lock();
    env.clock.advance(LOCKOUT + 1);
    assert!(matches!(env.sign_in("wrong-guess"), Ok(false)));
    let result = env.sign_in(PASSWORD);
    assert!(matches!(result, Ok(true)), "got {result:?}");
}

#[tokio::test]
async fn a_new_run_of_failures_after_a_lockout_locks_again() {
    let env = env().await;
    env.lock();
    env.clock.advance(LOCKOUT + 1);
    env.lock();
}

#[tokio::test]
async fn a_completed_password_reset_ends_the_lockout() {
    let env = env().await;
    env.lock();
    let id = env.harness.identity();
    let token = id
        .request_password_reset(&env.realm, EMAIL)
        .expect("request")
        .expect("a token");
    env.assert_locked();
    id.reset_password_with_token(&env.realm, &token, &pw(NEW_PASSWORD))
        .expect("reset");
    let result = env.sign_in(NEW_PASSWORD);
    assert!(matches!(result, Ok(true)), "got {result:?}");
}

#[tokio::test]
async fn an_administrator_can_unlock_an_account() {
    let env = env().await;
    env.lock();
    let id = env.harness.identity();
    let admin = AuditContext {
        actor: Actor::Anonymous,
        metadata: None,
    };
    let rename = UpdateUserRequest {
        display_name: Some("Renamed".to_string()),
        ..UpdateUserRequest::default()
    };
    id.update_user_attributed(&env.realm, &env.user, &rename, &admin)
        .expect("rename");
    env.assert_locked();
    let activate = UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    };
    id.update_user_attributed(&env.realm, &env.user, &activate, &admin)
        .expect("activate");
    let result = env.sign_in(PASSWORD);
    assert!(matches!(result, Ok(true)), "got {result:?}");
}

#[tokio::test]
async fn a_magic_link_request_after_the_wait_does_not_start_a_new_wait() {
    let env = env().await;
    let id = env.harness.identity();
    while id.request_magic_link(&env.realm, EMAIL).is_ok() {}
    env.clock.advance(3_600 * SECOND + 1);
    for n in 0..2 {
        id.request_magic_link(&env.realm, EMAIL)
            .unwrap_or_else(|e| panic!("request {n}: {e:?}"));
    }
}

#[tokio::test]
async fn failures_older_than_the_window_do_not_block_an_address() {
    let env = env().await;
    for n in 0..MAX_PER_ADDRESS * 2 {
        assert!(!env.address_is_blocked(), "before failure {n}");
        env.fail_from_address();
        env.clock.advance(10 * SECOND);
    }
    assert!(!env.address_is_blocked());
}

#[tokio::test]
async fn a_burst_blocks_an_address_until_its_first_failure_is_a_window_old() {
    let env = env().await;
    for _ in 0..MAX_PER_ADDRESS {
        assert!(!env.address_is_blocked());
        env.clock.advance(SECOND);
        env.fail_from_address();
    }
    assert!(env.address_is_blocked());
    let left = WINDOW_SECONDS - (MAX_PER_ADDRESS - 1);
    assert_eq!(env.retry_after(), u64::try_from(left).expect("positive"));
    env.clock.advance((left - 1) * SECOND);
    assert!(env.address_is_blocked());
    env.clock.advance(SECOND);
    assert!(!env.address_is_blocked());
    env.fail_from_address();
    assert!(env.address_is_blocked(), "ten failures in the last minute");
}
