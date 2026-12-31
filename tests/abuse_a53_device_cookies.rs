use hearth_test_support::abuse_rig;

use std::net::{IpAddr, SocketAddr};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use abuse_rig::{a16, password, wrong_password, Rig, SOLVED, WIDGET};
use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use data_encoding::BASE64URL_NOPAD;
use hearth::abuse::challenge::CaptchaProvider;
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::{CleartextPassword, CreateUserRequest, KdfGateConfig};
use tower::ServiceExt as _;

const LOCKOUT_FAILURES: usize = 5;
const PAST_THE_IP_WINDOW: i64 = 61_000_000;
const DAY: i64 = 86_400_000_000;

fn a_clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(Timestamp::from_micros(
        1_900_000_000_000_000,
    )))
}

async fn a_rig(security: &str) -> (Rig, Arc<FakeClock>) {
    let clock = a_clock();
    let rig = Rig::with_clock(security, false, Arc::clone(&clock) as Arc<dyn Clock>).await;
    (rig, clock)
}

fn user_id(rig: &Rig, email: &str) -> UserId {
    let user = rig.h.identity().get_user_by_email(&rig.realm, email);
    user.expect("lookup").expect("user").id().clone()
}

fn is_locked(rig: &Rig, email: &str) -> bool {
    let user = user_id(rig, email);
    rig.h
        .identity()
        .login_lockout_remaining(&rig.realm, &user)
        .is_some()
}

async fn guess(rig: &Rig, cookies: &str, email: &str, times: usize) {
    for i in 0..times {
        let (status, _, _) = rig
            .ui_login_from(cookies, email, &wrong_password(), None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong password {i}");
    }
}

async fn lock_the_account(rig: &Rig, clock: &FakeClock, email: &str) {
    clock.advance(PAST_THE_IP_WINDOW);
    guess(rig, "", email, LOCKOUT_FAILURES).await;
    assert!(is_locked(rig, email));
    clock.advance(PAST_THE_IP_WINDOW);
}

async fn signs_in(rig: &Rig, cookies: &str, email: &str) -> bool {
    let (status, headers, page) = rig.ui_login_from(cookies, email, &password(), None).await;
    let signed_in = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|line| line.as_bytes().starts_with(b"hearth_ui_session="));
    let expected = if signed_in {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    assert_eq!(status, expected, "{page}");
    signed_in
}

fn totp_code(secret_base32: &str, now: Timestamp) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32");
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(now.as_unix_secs() / 30).to_be_bytes());
    let hash = tag.as_ref();
    let offset = usize::from(hash[hash.len() - 1] & 0x0f);
    let mut word = [0u8; 4];
    word.copy_from_slice(&hash[offset..offset + 4]);
    format!(
        "{:06}",
        (u32::from_be_bytes(word) & 0x7fff_ffff) % 1_000_000
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_completed_sign_in_sets_the_cookie() {
    let (rig, _) = a_rig("{}").await;
    let email = rig.create_user();

    let (status, headers, _) = rig.ui_login_from("", &email, &password(), None).await;
    assert_eq!(status, StatusCode::OK);
    let cookie = rig.device_cookie(&headers).expect("device cookie");
    let mut parts = cookie.split("; ");
    let (name, value) = parts
        .next()
        .and_then(|pair| pair.split_once('='))
        .expect("name=value");
    assert_eq!(name, rig.device_cookie_name());
    let mut attributes: Vec<_> = parts.collect();
    attributes.sort_unstable();
    assert_eq!(
        attributes,
        [
            "HttpOnly",
            "Max-Age=7776000",
            "Path=/",
            "SameSite=Lax",
            "Secure"
        ]
    );

    let raw = BASE64URL_NOPAD.decode(value.as_bytes()).expect("base64url");
    let user = user_id(&rig, &email);
    for secret in [
        email.as_bytes(),
        user.as_uuid().as_bytes(),
        user.as_uuid().to_string().as_bytes(),
    ] {
        for text in [value.as_bytes(), &raw] {
            assert!(!text.windows(secret.len()).any(|part| part == secret));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_password_alone_sets_no_cookie_when_mfa_is_required() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let user = user_id(&rig, &email);
    let identity = rig.h.identity();
    let secret = identity
        .enroll_totp(&rig.realm, &user)
        .expect("enrol")
        .secret_base32
        .clone();
    identity
        .verify_totp_enrollment(&rig.realm, &user, &totp_code(&secret, clock.now()))
        .expect("confirm the enrolment");
    clock.advance(60_000_000);

    let (status, headers, _) = rig.ui_login_from("", &email, &password(), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.device_cookie(&headers), None);
    let pending = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .find(|line| line.starts_with("hearth_ui_mfa_pending="))
        .and_then(|line| line.split(';').next())
        .expect("the password step is done");

    let response = rig
        .web
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ui/mfa-challenge")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, pending)
                .body(Body::from(format!(
                    "code={}",
                    totp_code(&secret, clock.now())
                )))
                .expect("build POST"),
        )
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        rig.device_cookie(response.headers()).is_some(),
        "the second factor completes the sign-in"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_owner_signs_in_while_the_account_is_locked_by_an_attacker() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;

    assert!(!signs_in(&rig, "", &email).await, "the lockout holds");
    assert!(signs_in(&rig, &browser, &email).await);
    assert!(
        is_locked(&rig, &email),
        "the owner's sign-in gives the attacker no fresh guesses"
    );
    assert!(!signs_in(&rig, "", &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_cookie_is_bound_to_the_address_in_its_normal_form() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;

    let shouted = format!(" {} ", email.to_uppercase());
    assert!(signs_in(&rig, &browser, &shouted).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_cookie_for_another_account_does_not_help() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let other = rig.known_browser(&rig.create_user()).await;
    lock_the_account(&rig, &clock, &email).await;

    assert!(!signs_in(&rig, &other, &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_forged_cookie_does_not_help() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    let (name, value) = browser.split_once('=').expect("name=value");
    let mut raw = BASE64URL_NOPAD.decode(value.as_bytes()).expect("base64url");
    *raw.last_mut().expect("tag") ^= 1;
    let forged = format!("{name}={}", BASE64URL_NOPAD.encode(&raw));
    lock_the_account(&rig, &clock, &email).await;

    assert!(!signs_in(&rig, &forged, &email).await);
    assert!(signs_in(&rig, &browser, &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_expired_cookie_does_not_help() {
    let (rig, clock) = a_rig("device_cookies: { ttl_days: 2 }").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;

    clock.advance(2 * DAY - 10 * PAST_THE_IP_WINDOW);
    lock_the_account(&rig, &clock, &email).await;
    assert!(signs_in(&rig, &browser, &email).await);

    clock.advance(10 * PAST_THE_IP_WINDOW);
    lock_the_account(&rig, &clock, &email).await;
    assert!(!signs_in(&rig, &browser, &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_stolen_cookie_is_limited() {
    let (rig, clock) = a_rig("device_cookies: { max_failures: 5 }").await;
    let email = rig.create_user();
    let stolen = rig.known_browser(&email).await;
    let fresh = rig.known_browser(&email).await;

    guess(&rig, &stolen, &email, 5).await;
    assert!(
        !is_locked(&rig, &email),
        "a trusted attempt does not count for the lockout of the account"
    );
    let mut failures = AuditQuery::for_realm(rig.realm.clone());
    failures.action = Some(AuditAction::LoginFailed);
    let audited = rig.h.audit().query(&failures).expect("audit log").len();
    assert_eq!(audited, 5, "each wrong password is audited");

    lock_the_account(&rig, &clock, &email).await;
    assert!(!signs_in(&rig, &stolen, &email).await, "denied");
    clock.advance(DAY);
    lock_the_account(&rig, &clock, &email).await;
    assert!(!signs_in(&rig, &stolen, &email).await, "still denied");
    assert!(
        signs_in(&rig, &fresh, &email).await,
        "another browser of the same account keeps its trust"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_correct_password_is_no_failure_of_the_cookie() {
    let (rig, clock) = a_rig("device_cookies: { max_failures: 1 }").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;

    for _ in 0..3 {
        assert!(signs_in(&rig, &browser, &email).await);
    }
    guess(&rig, &browser, &email, 1).await;
    assert!(!signs_in(&rig, &browser, &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_cookie_is_renewed_on_each_sign_in() {
    let (rig, _) = a_rig("{}").await;
    let email = rig.create_user();
    let first = rig.known_browser(&email).await;

    let (_, headers, _) = rig.ui_login_from(&first, &email, &password(), None).await;
    let second = rig.device_cookie(&headers).expect("a new cookie");
    assert!(!second.starts_with(&first), "{second}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_turned_off_sets_no_cookie() {
    let (rig, _) = a_rig("device_cookies: { enabled: false }").await;
    let email = rig.create_user();
    let (status, headers, _) = rig.ui_login_from("", &email, &password(), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.device_cookie(&headers), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_refusals_look_the_same_with_and_without_the_cookie() {
    let (rig, _) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;

    let mut answers = Vec::new();
    for (cookies, address) in [
        ("", email.as_str()),
        (browser.as_str(), email.as_str()),
        ("", "nobody@example.com"),
        (browser.as_str(), "nobody@example.com"),
    ] {
        let started = std::time::Instant::now();
        let (status, headers, page) = rig
            .ui_login_from(cookies, address, &wrong_password(), None)
            .await;
        assert!(started.elapsed() >= Duration::from_millis(500));
        assert_eq!(headers.get(header::SET_COOKIE), None);
        answers.push((status, page.replace(address, "")));
    }
    assert_eq!(answers[0].0, StatusCode::UNAUTHORIZED);
    assert!(answers.iter().all(|answer| *answer == answers[0]));
}

fn one_permit_that_only_a_known_device_waits_for() {
    assert!(hearth::identity::init_gate(KdfGateConfig {
        max_in_flight: 1,
        max_queue_wait: Duration::from_millis(40),
        trusted_max_queue_wait: Duration::from_secs(60),
        ..KdfGateConfig::default()
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a53_a_known_device_outlasts_the_strangers_at_a_full_login_form() {
    one_permit_that_only_a_known_device_waits_for();
    let (rig, _) = a_rig("{}").await;
    let (known, stranger) = (rig.create_user(), rig.create_user());
    let browser = rig.known_browser(&known).await;
    let permit = hearth::identity::gate().admit().await.expect("the permit");

    let strangers = async {
        for _ in 0..4 {
            let (status, _, _) = rig.ui_login_from("", &stranger, &password(), None).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
        drop(permit);
    };
    let (signed_in, ()) = tokio::join!(signs_in(&rig, &browser, &known), strangers);
    assert!(signed_in, "the known device kept its place in the queue");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a53_one_trusted_attempt_per_account_waits_at_a_time() {
    one_permit_that_only_a_known_device_waits_for();
    let (rig, _) = a_rig("{}").await;
    let email = rig.create_user();
    let browsers = [
        rig.known_browser(&email).await,
        rig.known_browser(&email).await,
    ];

    let gate = hearth::identity::gate();
    let permit = gate.admit().await.expect("the only permit");
    let secret = password();
    let release = async {
        while !gate.under_pressure() {
            tokio::task::yield_now().await;
        }
        drop(permit);
    };
    let ((first, _, _), (second, _, _), ()) = tokio::join!(
        rig.ui_login_from(&browsers[0], &email, &secret, None),
        rig.ui_login_from(&browsers[1], &email, &secret, None),
        release
    );
    let mut statuses = [first, second];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE],
        "one attempt waits as trusted, the other one is shed as untrusted"
    );
    assert!(
        signs_in(&rig, &browsers[1], &email).await,
        "the place is free again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_an_account_has_ten_trusted_sign_ins_in_a_window() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    for _ in 0..10 {
        assert!(signs_in(&rig, &browser, &email).await);
    }

    lock_the_account(&rig, &clock, &email).await;
    assert!(!signs_in(&rig, &browser, &email).await, "all ten are used");
    clock.advance(900_000_000);
    lock_the_account(&rig, &clock, &email).await;
    assert!(signs_in(&rig, &browser, &email).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_cookie_from_before_a_new_password_does_not_skip_the_lockout() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let old = rig.known_browser(&email).await;
    clock.advance(1);
    let new_password = CleartextPassword::from_string(password());
    rig.h
        .identity()
        .set_password(&rig.realm, &user_id(&rig, &email), &new_password)
        .expect("a new password");

    guess(&rig, &old, &email, 4).await;
    assert!(!is_locked(&rig, &email));
    guess(&rig, "", &email, 1).await;
    assert!(is_locked(&rig, &email), "all five count for the lockout");
    clock.advance(PAST_THE_IP_WINDOW);
    assert!(!signs_in(&rig, &old, &email).await);

    clock.advance(10 * PAST_THE_IP_WINDOW);
    let new = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;
    assert!(signs_in(&rig, &new, &email).await);
}

struct SlowCaptcha {
    asked: tokio::sync::mpsc::UnboundedSender<()>,
    answer: Mutex<mpsc::Receiver<()>>,
}

impl CaptchaProvider for SlowCaptcha {
    fn widget_html(&self) -> &'static str {
        "<div data-test-captcha-widget></div>"
    }

    fn verify(&self, token: &str, _ip: IpAddr) -> bool {
        self.asked.send(()).expect("the test waits");
        self.answer
            .lock()
            .expect("one attempt")
            .recv()
            .expect("the test answers");
        token == SOLVED
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a53_waiting_for_the_captcha_provider_does_not_hold_the_place_of_the_account() {
    let (asked, mut is_asked) = tokio::sync::mpsc::unbounded_channel();
    let (answer, answers) = mpsc::channel();
    let captcha = SlowCaptcha {
        asked,
        answer: Mutex::new(answers),
    };
    let clock = a_clock();
    let rig = Rig::with_captcha(
        &a16(5, false),
        Some(Arc::new(captcha)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;

    let elsewhere: SocketAddr = "203.0.113.9:4000".parse().expect("address");
    let secret = password();
    let ((challenged, _, _), (other, _, _)) = tokio::join!(
        rig.ui_login_from(&browser, &email, &secret, Some(SOLVED)),
        async {
            is_asked.recv().await.expect("the provider is asked");
            let other = rig
                .ui_login_at(elsewhere, &browser, &email, &secret, None)
                .await;
            answer.send(()).expect("the provider waits");
            other
        }
    );
    assert_eq!(other, StatusCode::OK, "the place is free in the meantime");
    assert_eq!(challenged, StatusCode::OK, "and is taken again afterwards");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_a16_still_challenges_a_trusted_attempt() {
    let clock = a_clock();
    let rig = Rig::with_clock(&a16(5, false), true, Arc::clone(&clock) as Arc<dyn Clock>).await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    lock_the_account(&rig, &clock, &email).await;

    let (status, _, page) = rig.ui_login_from(&browser, &email, &password(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(page.contains(WIDGET));
    let (status, _, page) = rig
        .ui_login_from(&browser, &email, &password(), Some(SOLVED))
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_the_ip_limit_still_refuses_a_trusted_attempt() {
    let (rig, clock) = a_rig("{}").await;
    let email = rig.create_user();
    let browser = rig.known_browser(&email).await;
    guess(&rig, "", "nobody@example.com", 10).await;

    assert!(!signs_in(&rig, &browser, &email).await);
    clock.advance(PAST_THE_IP_WINDOW);
    assert!(signs_in(&rig, &browser, &email).await);
}

async fn post_form(rig: &Rig, path: &str, cookies: &str, body: String) -> (StatusCode, HeaderMap) {
    let response = rig
        .web
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookies)
                .body(Body::from(body))
                .expect("build POST"),
        )
        .await
        .expect("oneshot");
    (response.status(), response.headers().clone())
}

fn cookie_that_starts_with(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut lines = headers.get_all(header::SET_COOKIE).iter();
    let line = lines.find_map(|line| line.to_str().ok().filter(|line| line.starts_with(name)))?;
    line.split(';').next().map(str::to_string)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a53_an_operator_signs_in_while_an_attacker_locks_the_admin_login() {
    const LOGIN: &str = "/ui/admin/login";
    const PENDING: &str = "hearth_ui_mfa_pending=";
    let (rig, clock) = a_rig("{}").await;
    let identity = rig.h.identity();
    let system = RealmId::new(uuid::Uuid::nil());
    let operator = identity
        .create_admin_user(&CreateUserRequest {
            email: "root@example.com".to_string(),
            display_name: "Root".to_string(),
            ..CreateUserRequest::default()
        })
        .expect("operator");
    let secret = identity
        .enroll_totp(&system, operator.id())
        .expect("enrol")
        .secret_base32
        .clone();
    identity
        .verify_totp_enrollment(&system, operator.id(), &totp_code(&secret, clock.now()))
        .expect("confirm the enrolment");
    let set = CleartextPassword::from_string(password());
    identity
        .set_password(&system, operator.id(), &set)
        .expect("password");
    clock.advance(PAST_THE_IP_WINDOW);
    let form = |password: String| format!("email=root%40example.com&password={password}");

    let (_, headers) = post_form(&rig, LOGIN, "", form(password())).await;
    let pending = cookie_that_starts_with(&headers, PENDING).expect("the password step is done");
    let code = format!("code={}", totp_code(&secret, clock.now()));
    let (_, headers) = post_form(&rig, "/ui/mfa-challenge", &pending, code).await;
    let browser = cookie_that_starts_with(&headers, "__Host-hearth_device_").expect("a cookie");

    clock.advance(PAST_THE_IP_WINDOW);
    for _ in 0..LOCKOUT_FAILURES {
        let (status, _) = post_form(&rig, LOGIN, "", form(wrong_password())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    clock.advance(PAST_THE_IP_WINDOW);
    let (_, headers) = post_form(&rig, LOGIN, "", form(password())).await;
    assert_eq!(cookie_that_starts_with(&headers, PENDING), None, "locked");
    let (_, headers) = post_form(&rig, LOGIN, &browser, form(password())).await;
    assert!(cookie_that_starts_with(&headers, PENDING).is_some());
}
