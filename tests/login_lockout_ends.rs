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

    fn activate(&self) {
        let admin = AuditContext {
            actor: Actor::Anonymous,
            metadata: None,
        };
        let activate = UpdateUserRequest {
            status: Some(UserStatus::Active),
            ..UpdateUserRequest::default()
        };
        self.harness
            .identity()
            .update_user_attributed(&self.realm, &self.user, &activate, &admin)
            .expect("activate");
    }

    fn enroll_totp(&self) -> String {
        let id = self.harness.identity();
        id.enroll_totp(&self.realm, &self.user).expect("enroll");
        let secret = id
            .load_pending_totp_secret(&self.realm, &self.user, None)
            .expect("lookup")
            .expect("a pending secret");
        id.verify_totp_enrollment(&self.realm, &self.user, &self.right_code(&secret))
            .expect("enrolled");
        self.clock.advance(2 * LOCKOUT);
        secret
    }

    fn code(&self, secret: &str, step_offset: i64) -> String {
        let secret = data_encoding::BASE32_NOPAD
            .decode(secret.as_bytes())
            .expect("base32");
        let step = self.clock.now().as_secs() / 30 + step_offset;
        let key =
            aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
        let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
        let mac = tag.as_ref();
        let at = usize::from(mac[mac.len() - 1] & 0x0f);
        let word = u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]);
        format!("{:06}", word % 1_000_000)
    }

    fn right_code(&self, secret: &str) -> String {
        self.code(secret, 0)
    }

    fn try_code(&self, code: &str) -> Result<(), IdentityError> {
        self.harness
            .identity()
            .verify_totp(&self.realm, &self.user, code)
    }

    fn try_wrong_code(&self, secret: &str) -> Result<(), IdentityError> {
        let accepted: Vec<String> = (-3..=3).map(|step| self.code(secret, step)).collect();
        let wrong = (0..8)
            .map(|n| format!("{n:06}"))
            .find(|code| !accepted.contains(code))
            .expect("eight codes, seven accepted");
        self.try_code(&wrong)
    }

    fn lock_second_factor(&self, secret: &str) {
        for _ in 0..MAX_FAILURES {
            let result = self.try_wrong_code(secret);
            assert!(
                matches!(result, Err(IdentityError::InvalidMfaCode)),
                "got {result:?}"
            );
        }
        self.assert_second_factor_locked(secret);
    }

    fn assert_second_factor_locked(&self, secret: &str) {
        let result = self.try_code(&self.right_code(secret));
        assert!(
            matches!(result, Err(IdentityError::RateLimited)),
            "the second factor must be locked: {result:?}"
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
    env.activate();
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

#[tokio::test]
async fn an_administrator_can_unlock_a_second_factor() {
    let env = env().await;
    let secret = env.enroll_totp();
    env.lock_second_factor(&secret);
    env.activate();
    let result = env.try_code(&env.right_code(&secret));
    result.expect("the right code after the unlock");
}

#[tokio::test]
async fn a_new_password_does_not_unlock_a_second_factor() {
    let env = env().await;
    let secret = env.enroll_totp();
    env.lock_second_factor(&secret);
    env.harness
        .identity()
        .set_password(&env.realm, &env.user, &pw("another-Passphrase-41"))
        .expect("a new password");
    env.assert_second_factor_locked(&secret);
}

#[tokio::test]
async fn one_wrong_code_after_a_lockout_locks_the_second_factor_again() {
    let env = env().await;
    let secret = env.enroll_totp();
    env.lock_second_factor(&secret);
    env.clock.advance(LOCKOUT + 1);
    assert!(matches!(
        env.try_wrong_code(&secret),
        Err(IdentityError::InvalidMfaCode)
    ));
    env.assert_second_factor_locked(&secret);
    env.clock.advance(LOCKOUT + 1);
    let result = env.try_code(&env.right_code(&secret));
    result.expect("the right code after the wait");
    env.lock_second_factor(&secret);
}

#[tokio::test]
async fn one_account_gets_one_guess_at_a_code_per_lockout() {
    let env = env().await;
    let secret = env.enroll_totp();
    let day = 24 * 60 * 60 * SECOND;
    let end = env.clock.now().as_micros() + day;
    let mut checked = 0;
    while env.clock.now().as_micros() < end {
        match env.try_wrong_code(&secret) {
            Err(IdentityError::InvalidMfaCode) => checked += 1,
            Err(IdentityError::RateLimited) => {}
            other => panic!("unexpected answer: {other:?}"),
        }
        env.clock.advance(10 * SECOND);
    }
    let first_run = i64::try_from(MAX_FAILURES).expect("small");
    assert!(
        checked <= day / LOCKOUT + first_run,
        "{checked} codes were checked in a day"
    );
}
