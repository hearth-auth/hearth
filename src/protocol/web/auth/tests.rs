use super::*;
use crate::core::{Clock, IdpId, SystemClock};

fn pending_for_otp() -> MfaPending {
    MfaPending {
        user_id: UserId::new(Uuid::from_u128(1)),
        realm_id: RealmId::new(Uuid::from_u128(2)),
        return_to: None,
        nonce: Uuid::new_v4().to_string(),
        first_factor: FirstFactor::Password,
        access_generation: Uuid::nil(),
    }
}

fn otp_cookie_value(set_cookie: &str) -> &str {
    set_cookie
        .strip_prefix(&format!("{MFA_OTP_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .expect("cookie value")
}

#[test]
fn mfa_otp_cookie_round_trips_for_its_own_pending_login() {
    let secret = CookieSecret::from_bytes([5u8; 32]);
    let pending = pending_for_otp();
    let set = issue_mfa_otp_cookie(&secret, &pending, "email_otp", "00ff", 300, true);
    assert!(set.contains("HttpOnly") && set.contains("; Secure"));
    let parsed = parse_mfa_otp_cookie(&secret, &pending, otp_cookie_value(&set));
    assert_eq!(
        parsed,
        Some(MfaOtpChallenge {
            factor: "email_otp".to_string(),
            otp_nonce: "00ff".to_string(),
        })
    );
}

#[test]
fn mfa_otp_cookie_is_bound_to_one_password_step() {
    let secret = CookieSecret::from_bytes([5u8; 32]);
    let pending = pending_for_otp();
    let set = issue_mfa_otp_cookie(&secret, &pending, "email_otp", "00ff", 300, false);
    let value = otp_cookie_value(&set);
    let same_step = parse_mfa_otp_cookie(&secret, &pending, value);
    assert!(same_step.is_some(), "the cookie holds for its own step");
    let mut other_step = pending.clone();
    other_step.nonce = pending_for_otp().nonce;
    assert_eq!(parse_mfa_otp_cookie(&secret, &other_step, value), None);
    let mut other_user = pending.clone();
    other_user.user_id = UserId::new(Uuid::from_u128(3));
    assert_eq!(parse_mfa_otp_cookie(&secret, &other_user, value), None);
    assert_eq!(
        parse_mfa_otp_cookie(&CookieSecret::from_bytes([6u8; 32]), &pending, value),
        None
    );
}

#[test]
fn mfa_otp_cookie_rejects_a_swapped_factor_or_nonce() {
    let secret = CookieSecret::from_bytes([5u8; 32]);
    let pending = pending_for_otp();
    let set = issue_mfa_otp_cookie(&secret, &pending, "totp", "00ff", 300, false);
    let mac = otp_cookie_value(&set).rsplit_once('.').expect("mac").1;
    for forged in [
        format!("email_otp.00ff.{mac}"),
        format!("totp.11ee.{mac}"),
        format!("totp..{mac}"),
        format!(".00ff.{mac}"),
        "totp.00ff".to_string(),
        String::new(),
    ] {
        assert_eq!(
            parse_mfa_otp_cookie(&secret, &pending, &forged),
            None,
            "{forged:?} must not parse"
        );
    }
}

#[test]
fn mfa_otp_cookie_clear_expires_it() {
    let c = clear_mfa_otp_cookie(true);
    assert!(c.starts_with(&format!("{MFA_OTP_COOKIE}=;")));
    assert!(c.contains("Max-Age=0") && c.contains("; Secure"));
}

#[test]
fn mac_tag_matches_round_trip() {
    let secret = CookieSecret::from_bytes([7u8; 32]);
    let sid = SessionId::new(Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888));
    let tid = RealmId::new(Uuid::from_u128(0xAAAA_BBBB_CCCC_DDDD_EEEE_FFFF_1234_5678));
    let mac = compute_mac(&secret, &sid, &tid);
    let value = format!("{}.{}.{mac}", sid.as_uuid(), tid.as_uuid());
    let parsed = parse_session_cookie(&secret, &value).expect("valid cookie");
    assert_eq!(parsed.0, sid);
    assert_eq!(parsed.1, tid);
}

#[test]
fn mac_tag_detects_realm_substitution() {
    let secret = CookieSecret::from_bytes([9u8; 32]);
    let sid = SessionId::generate();
    let tid = RealmId::generate();
    let other = RealmId::generate();
    let mac = compute_mac(&secret, &sid, &tid);
    let tampered = format!("{}.{}.{mac}", sid.as_uuid(), other.as_uuid());
    assert!(parse_session_cookie(&secret, &tampered).is_none());
}

#[test]
fn mac_tag_detects_session_substitution() {
    let secret = CookieSecret::from_bytes([3u8; 32]);
    let sid = SessionId::generate();
    let other = SessionId::generate();
    let tid = RealmId::generate();
    let mac = compute_mac(&secret, &sid, &tid);
    let tampered = format!("{}.{}.{mac}", other.as_uuid(), tid.as_uuid());
    assert!(parse_session_cookie(&secret, &tampered).is_none());
}

#[test]
fn mac_detects_key_substitution() {
    let secret_a = CookieSecret::from_bytes([1u8; 32]);
    let secret_b = CookieSecret::from_bytes([2u8; 32]);
    let sid = SessionId::generate();
    let tid = RealmId::generate();
    let mac_a = compute_mac(&secret_a, &sid, &tid);
    let value = format!("{}.{}.{mac_a}", sid.as_uuid(), tid.as_uuid());
    assert!(parse_session_cookie(&secret_b, &value).is_none());
}

#[test]
fn parse_rejects_malformed_values() {
    let secret = CookieSecret::from_bytes([1u8; 32]);
    assert!(parse_session_cookie(&secret, "").is_none());
    assert!(parse_session_cookie(&secret, "onlyone").is_none());
    assert!(parse_session_cookie(&secret, "one.two").is_none());
    assert!(parse_session_cookie(&secret, "one.two.three.four").is_none());
    assert!(parse_session_cookie(&secret, "not-a-uuid.not-a-uuid.mac").is_none());
}

#[test]
fn ct_eq_str_behaves_like_eq_for_equal_inputs() {
    assert!(ct_eq_str("abc", "abc"));
    assert!(!ct_eq_str("abc", "abd"));
    assert!(!ct_eq_str("abc", "abcd"));
    assert!(ct_eq_str("", ""));
}

#[test]
fn sanitize_return_to_accepts_ui_paths() {
    assert_eq!(
        sanitize_return_to("/ui/admin/users"),
        Some("/ui/admin/users".to_string())
    );
    assert_eq!(sanitize_return_to("/ui"), Some("/ui".to_string()));
}

#[test]
fn sanitize_return_to_rejects_open_redirects() {
    assert!(sanitize_return_to("//evil.com/phish").is_none());
    assert!(sanitize_return_to("https://evil.com").is_none());
    assert!(sanitize_return_to("/admin/api").is_none());
    assert!(sanitize_return_to("javascript:alert(1)").is_none());
    assert!(sanitize_return_to("/ui/\r\nSet-Cookie: evil").is_none());
    assert!(sanitize_return_to("/ui/\u{1}x").is_none());
    assert!(sanitize_return_to("/ui/\u{7f}x").is_none());
}

#[test]
fn mfa_pending_cookie_round_trip() {
    let secret = CookieSecret::from_bytes([5u8; 32]);
    let uid = UserId::generate();
    let tid = RealmId::generate();

    let full = issue_mfa_pending_cookie(
        &secret,
        &tid,
        &uid,
        None,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("prefix")
        .split(';')
        .next()
        .expect("value");

    let parsed = parse_mfa_pending_cookie(&secret, value, SystemClock.now()).expect("valid");
    assert_eq!(parsed.user_id, uid);
    assert_eq!(parsed.realm_id, tid);
    assert!(parsed.return_to.is_none());
}

#[test]
fn mfa_pending_cookie_detects_user_id_tampering() {
    let secret = CookieSecret::from_bytes([6u8; 32]);
    let uid = UserId::generate();
    let other = UserId::generate();
    let tid = RealmId::generate();

    let full = issue_mfa_pending_cookie(
        &secret,
        &tid,
        &uid,
        None,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("prefix")
        .split(';')
        .next()
        .expect("value");

    let tampered = value.replacen(&uid.as_uuid().to_string(), &other.as_uuid().to_string(), 1);
    assert!(
        parse_mfa_pending_cookie(&secret, &tampered, SystemClock.now()).is_none(),
        "tampered user_id should be rejected"
    );
}

#[test]
fn mfa_pending_cookie_detects_realm_id_tampering() {
    let secret = CookieSecret::from_bytes([7u8; 32]);
    let uid = UserId::generate();
    let tid = RealmId::generate();
    let other_tid = RealmId::generate();

    let full = issue_mfa_pending_cookie(
        &secret,
        &tid,
        &uid,
        None,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("prefix")
        .split(';')
        .next()
        .expect("value");

    let tampered = value.replacen(
        &tid.as_uuid().to_string(),
        &other_tid.as_uuid().to_string(),
        1,
    );
    assert!(
        parse_mfa_pending_cookie(&secret, &tampered, SystemClock.now()).is_none(),
        "tampered realm_id should be rejected"
    );
}

#[test]
fn mfa_pending_cookie_rejects_expired() {
    let secret = CookieSecret::from_bytes([8u8; 32]);
    let (uid, tid) = (UserId::generate(), RealmId::generate());
    let issued = SystemClock.now();
    let full = issue_mfa_pending_cookie(&secret, &tid, &uid, None, Uuid::nil(), false, issued);
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .expect("value");
    let after = |secs: u64| {
        let micros = i64::try_from(secs * 1_000_000).expect("small");
        parse_mfa_pending_cookie(
            &secret,
            value,
            Timestamp::from_micros(issued.as_micros() + micros),
        )
    };

    assert!(after(MFA_PENDING_TTL_SECS - 2).is_some(), "still valid");
    assert!(after(MFA_PENDING_TTL_SECS + 2).is_none(), "expired");
}

fn pending_value(set_cookie: &str) -> &str {
    set_cookie
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .expect("cookie value")
}

#[test]
fn mfa_pending_cookie_records_an_inbox_first_factor() {
    let secret = CookieSecret::from_bytes([10u8; 32]);
    let (uid, tid) = (UserId::generate(), RealmId::generate());
    let full = issue_mfa_pending_cookie_after(
        &secret,
        &tid,
        &uid,
        None,
        FirstFactor::Inbox,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let parsed =
        parse_mfa_pending_cookie(&secret, pending_value(&full), SystemClock.now()).expect("valid");
    assert_eq!(parsed.first_factor, FirstFactor::Inbox);
    let full = issue_mfa_pending_cookie(
        &secret,
        &tid,
        &uid,
        None,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let parsed =
        parse_mfa_pending_cookie(&secret, pending_value(&full), SystemClock.now()).expect("valid");
    assert_eq!(parsed.first_factor, FirstFactor::Password);
}

#[test]
fn mfa_pending_cookie_keeps_the_provider_and_its_session_end() {
    let secret = CookieSecret::from_bytes([10u8; 32]);
    let (uid, tid) = (UserId::generate(), RealmId::generate());
    let from = |until| {
        Some(crate::identity::ProviderSignIn::new(
            &IdpId::generate(),
            until,
        ))
    };
    let end = Timestamp::from_micros(1_900_000_000_000_000);
    let timed = |provider: Option<crate::identity::ProviderSignIn>| {
        provider.map(|provider| provider.authenticated(Some(Timestamp::from_micros(7))))
    };
    for provider in [
        None,
        from(None),
        from(Some(end)),
        timed(from(None)),
        timed(from(Some(end))),
    ] {
        let first = FirstFactor::Federated(provider);
        let now = SystemClock.now();
        let full = issue_mfa_pending_cookie_after(
            &secret,
            &tid,
            &uid,
            None,
            first,
            Uuid::nil(),
            false,
            now,
        );
        let parsed = parse_mfa_pending_cookie(&secret, pending_value(&full), now).expect("valid");
        assert_eq!(parsed.first_factor, first);
        assert_eq!(
            parsed.first_factor.sign_in_method(),
            provider.map_or(
                crate::identity::SignInMethod::Federated,
                crate::identity::SignInMethod::FederatedBy
            )
        );
    }
}

#[test]
fn mfa_pending_cookie_detects_first_factor_tampering() {
    let secret = CookieSecret::from_bytes([11u8; 32]);
    let (uid, tid) = (UserId::generate(), RealmId::generate());
    let full = issue_mfa_pending_cookie_after(
        &secret,
        &tid,
        &uid,
        None,
        FirstFactor::Inbox,
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = pending_value(&full);
    let mut parts: Vec<&str> = value.split('.').collect();
    assert_eq!(parts[5], "i");
    parts[5] = "p";
    assert!(
        parse_mfa_pending_cookie(&secret, &parts.join("."), SystemClock.now()).is_none(),
        "an inbox login must not be relabelled as a password login"
    );
}

#[test]
fn mfa_pending_cookie_preserves_return_to() {
    let secret = CookieSecret::from_bytes([9u8; 32]);
    let uid = UserId::generate();
    let tid = RealmId::generate();

    let full = issue_mfa_pending_cookie(
        &secret,
        &tid,
        &uid,
        Some("/ui/admin/users"),
        Uuid::nil(),
        false,
        SystemClock.now(),
    );
    let value = full
        .strip_prefix(&format!("{MFA_PENDING_COOKIE}="))
        .expect("prefix")
        .split(';')
        .next()
        .expect("value");

    let parsed = parse_mfa_pending_cookie(&secret, value, SystemClock.now()).expect("valid");
    assert_eq!(parsed.user_id, uid);
    assert_eq!(parsed.realm_id, tid);
    assert_eq!(parsed.return_to.as_deref(), Some("/ui/admin/users"));
}
