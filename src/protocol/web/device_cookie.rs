use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::http::HeaderMap;
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::auth::{cookie_secret_bytes_32, cookie_value_from_headers, CookieSecret};
use crate::config::DeviceCookiesYaml;
use crate::core::{ExpiringMap, LimiterClock, LockUnpoisoned, RealmId, Timestamp};
use crate::identity::validate_email;

const VERSION: u8 = 1;
const TAG_LEN: usize = 16;
const MAC_LEN: usize = 32;
const SIGNED_LEN: usize = 1 + TAG_LEN + size_of::<i64>() + TAG_LEN;
const DAY_SECS: u64 = 86_400;
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const MAX_CHECKS_PER_ACCOUNT: usize = 10;
const CHECKS_WINDOW: Duration = Duration::from_secs(900);

type Tag = [u8; TAG_LEN];

struct RealmKey(Zeroizing<[u8; MAC_LEN]>);

impl RealmKey {
    fn of(secret: &CookieSecret, realm_id: &RealmId) -> Self {
        let root = cookie_secret_bytes_32(secret);
        let label = b"hearth device cookie v1".as_slice();
        Self(Zeroizing::new(mac(
            root,
            &[label, realm_id.as_uuid().as_bytes()],
        )))
    }

    fn account(&self, address: &str) -> Option<Tag> {
        let address = validate_email(address).ok()?;
        let full = mac(&self.0, &[b"acct", address.as_bytes()]);
        full.first_chunk().copied()
    }
}

fn mac(key: &[u8; MAC_LEN], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any 32-byte key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

struct DeviceCookie {
    nonce: Tag,
    issued_at: i64,
    account: Tag,
}

impl DeviceCookie {
    fn seal(&self, key: &RealmKey) -> String {
        let mut raw = Vec::with_capacity(SIGNED_LEN + MAC_LEN);
        raw.push(VERSION);
        raw.extend(self.nonce);
        raw.extend(self.issued_at.to_be_bytes());
        raw.extend(self.account);
        raw.extend(mac(&key.0, &[&raw]));
        BASE64URL_NOPAD.encode(&raw)
    }

    fn open(key: &RealmKey, value: &str) -> Option<Self> {
        if value.len() != BASE64URL_NOPAD.encode_len(SIGNED_LEN + MAC_LEN) {
            return None;
        }
        let raw = BASE64URL_NOPAD.decode(value.as_bytes()).ok()?;
        let (signed, tag) = raw.split_at_checked(SIGNED_LEN)?;
        if !bool::from(mac(&key.0, &[signed]).ct_eq(tag)) {
            return None;
        }
        let (version, rest) = signed.split_first()?;
        let (nonce, rest) = rest.split_first_chunk()?;
        let (issued_at, rest) = rest.split_first_chunk()?;
        (*version == VERSION).then_some(Self {
            nonce: *nonce,
            issued_at: i64::from_be_bytes(*issued_at),
            account: rest.try_into().ok()?,
        })
    }
}

fn cookie_name(realm_id: &RealmId) -> String {
    format!("__Host-hearth_device_{}", realm_id.as_uuid().as_simple())
}

struct Devices {
    trying: HashSet<Tag>,
    checks: ExpiringMap<Tag, Vec<i64>, i64>,
    failures: ExpiringMap<Tag, usize, i64>,
    denied: ExpiringMap<Tag, (), i64>,
}

pub struct DeviceCookies {
    config: DeviceCookiesYaml,
    devices: Mutex<Devices>,
}

impl DeviceCookies {
    #[must_use]
    pub fn new(config: DeviceCookiesYaml) -> Self {
        let capacity = config.deny_list_capacity;
        Self {
            config,
            devices: Mutex::new(Devices {
                trying: HashSet::new(),
                checks: ExpiringMap::new(capacity, SWEEP_INTERVAL),
                failures: ExpiringMap::new(capacity, SWEEP_INTERVAL),
                denied: ExpiringMap::new(capacity, SWEEP_INTERVAL),
            }),
        }
    }

    fn ttl_secs(&self) -> u64 {
        u64::from(self.config.ttl_days) * DAY_SECS
    }

    pub(super) fn issue(
        &self,
        secret: &CookieSecret,
        realm_id: &RealmId,
        address: &str,
        now: Timestamp,
    ) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        let key = RealmKey::of(secret, realm_id);
        let mut nonce = Tag::default();
        SystemRandom::new().fill(&mut nonce).ok()?;
        let cookie = DeviceCookie {
            nonce,
            issued_at: now.as_micros(),
            account: key.account(address)?,
        };
        Some(format!(
            "{}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
            cookie_name(realm_id),
            cookie.seal(&key),
            self.ttl_secs()
        ))
    }

    pub(super) fn trust(
        self: &Arc<Self>,
        secret: &CookieSecret,
        realm_id: &RealmId,
        address: &str,
        headers: &HeaderMap,
        now: Timestamp,
    ) -> Option<TrustedAttempt> {
        if !self.config.enabled {
            return None;
        }
        let value = cookie_value_from_headers(headers, &cookie_name(realm_id))?;
        let key = RealmKey::of(secret, realm_id);
        let account = key.account(address)?;
        let cookie = DeviceCookie::open(&key, value)?;
        let now = now.as_micros();
        let expires_at = cookie.issued_at.plus(Duration::from_secs(self.ttl_secs()));
        if !bool::from(cookie.account.ct_eq(&account)) || now > expires_at {
            return None;
        }
        let mut devices = self.devices.lock_unpoisoned();
        let checks = devices.checks.get(&account).map_or(0, |checks| {
            let recent = |at: &&i64| at.plus(CHECKS_WINDOW) > now;
            checks.iter().filter(recent).count()
        });
        if checks >= MAX_CHECKS_PER_ACCOUNT
            || devices.denied.get(&cookie.nonce).is_some()
            || !devices.trying.insert(account)
        {
            return None;
        }
        Some(TrustedAttempt {
            cookies: Arc::clone(self),
            nonce: cookie.nonce,
            account,
            issued_at: cookie.issued_at,
            at: now,
            expires_at,
            began: false,
            proved: false,
        })
    }

    fn end(&self, attempt: &TrustedAttempt) {
        let mut devices = self.devices.lock_unpoisoned();
        devices.trying.remove(&attempt.account);
        if !attempt.began {
            return;
        }
        let at = attempt.at;
        devices
            .checks
            .upsert(attempt.account, at, Vec::new, |checks| {
                checks.retain(|earlier| earlier.plus(CHECKS_WINDOW) > at);
                checks.push(at);
                ((), at.plus(CHECKS_WINDOW))
            });
        if !attempt.proved {
            let failures = devices.failures.upsert(
                attempt.nonce,
                at,
                || 0,
                |failures| {
                    *failures += 1;
                    (*failures, attempt.expires_at)
                },
            );
            if failures >= self.config.max_failures {
                devices.failures.remove(&attempt.nonce);
                let denied = |(): &mut ()| ((), attempt.expires_at);
                devices.denied.upsert(attempt.nonce, at, || (), denied);
            }
        }
    }
}

pub(super) struct TrustedAttempt {
    cookies: Arc<DeviceCookies>,
    nonce: Tag,
    account: Tag,
    issued_at: i64,
    at: i64,
    expires_at: i64,
    began: bool,
    proved: bool,
}

impl TrustedAttempt {
    pub(super) fn begins_password_check(&mut self) {
        self.began = true;
    }

    pub(super) fn known_since(&self) -> Timestamp {
        Timestamp::from_micros(self.issued_at)
    }

    pub(super) fn proved(mut self) {
        self.proved = true;
    }
}

impl Drop for TrustedAttempt {
    fn drop(&mut self) {
        self.cookies.end(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::COOKIE;

    const ANN: &str = "ann@example.com";
    const START: i64 = 1_900_000_000_000_000;
    const SEC: i64 = 1_000_000;
    const DAY: i64 = 86_400 * SEC;

    struct Rig {
        cookies: Arc<DeviceCookies>,
        secret: CookieSecret,
        realm: RealmId,
    }

    fn at(micros: i64) -> Timestamp {
        Timestamp::from_micros(micros)
    }

    fn rig(yaml: &str) -> Rig {
        Rig {
            cookies: Arc::new(DeviceCookies::new(
                serde_norway::from_str(yaml).expect("yaml"),
            )),
            secret: CookieSecret::from_bytes([9; 32]),
            realm: RealmId::generate(),
        }
    }

    impl Rig {
        fn value(&self, address: &str, now: i64) -> String {
            let cookie = self
                .cookies
                .issue(&self.secret, &self.realm, address, at(now))
                .expect("issued");
            let pair = cookie.split(';').next().expect("pair");
            pair.split_once('=').expect("value").1.to_string()
        }

        fn trust(&self, value: &str, address: &str, now: i64) -> Option<TrustedAttempt> {
            self.trust_in(&self.realm, value, address, now)
        }

        fn trust_in(
            &self,
            realm: &RealmId,
            value: &str,
            address: &str,
            now: i64,
        ) -> Option<TrustedAttempt> {
            let mut headers = HeaderMap::new();
            let line = format!("{}={value}", cookie_name(realm));
            headers.insert(COOKIE, line.parse().expect("header"));
            self.cookies
                .trust(&self.secret, realm, address, &headers, at(now))
        }

        fn fail(&self, value: &str, now: i64) {
            self.trust(value, ANN, now)
                .expect("trusted")
                .begins_password_check();
        }

        fn is_trusted(&self, value: &str, now: i64) -> bool {
            self.trust(value, ANN, now).is_some()
        }
    }

    #[test]
    fn an_issued_cookie_is_trusted_for_its_account_until_it_expires() {
        let rig = rig("{ ttl_days: 3 }");
        let value = rig.value(ANN, START);
        assert!(rig.is_trusted(&value, START));
        assert!(rig.is_trusted(&value, START + 3 * DAY));
        assert!(!rig.is_trusted(&value, START + 3 * DAY + 1));
        assert!(rig.trust(&value, " Ann@Example.COM ", START).is_some());
        assert!(rig.trust(&value, "bob@example.com", START).is_none());
        assert!(rig.trust(&value, "", START).is_none());
    }

    #[test]
    fn a_cookie_of_another_realm_or_secret_is_untrusted() {
        let mut rig = rig("{}");
        let value = rig.value(ANN, START);
        let other = RealmId::generate();
        assert!(rig.trust_in(&other, &value, ANN, START).is_none());
        rig.secret = CookieSecret::from_bytes([8; 32]);
        assert!(!rig.is_trusted(&value, START));
    }

    #[test]
    fn a_change_of_any_byte_is_untrusted() {
        let rig = rig("{}");
        let value = rig.value(ANN, START);
        let raw = BASE64URL_NOPAD.decode(value.as_bytes()).expect("base64url");
        assert_eq!(raw.len(), SIGNED_LEN + MAC_LEN);
        for i in 0..raw.len() {
            let mut changed = raw.clone();
            changed[i] ^= 1;
            let changed = BASE64URL_NOPAD.encode(&changed);
            assert!(!rig.is_trusted(&changed, START), "byte {i}");
        }
    }

    #[test]
    fn an_unknown_version_is_untrusted_even_with_a_valid_tag() {
        let rig = rig("{}");
        let raw = BASE64URL_NOPAD
            .decode(rig.value(ANN, START).as_bytes())
            .expect("base64url");
        let key = RealmKey::of(&rig.secret, &rig.realm);
        for (version, trusted) in [(VERSION, true), (VERSION + 1, false)] {
            let mut signed = raw[..SIGNED_LEN].to_vec();
            signed[0] = version;
            signed.extend(mac(&key.0, &[&signed]));
            let value = BASE64URL_NOPAD.encode(&signed);
            assert_eq!(rig.is_trusted(&value, START), trusted);
        }
    }

    #[test]
    fn garbage_is_untrusted() {
        let rig = rig("{}");
        let value = rig.value(ANN, START);
        let longer = format!("{value}AAAA");
        let huge = "A".repeat(1 << 20);
        let same_length = "!".repeat(value.len());
        for garbage in ["", "x", &value[1..], &longer, &huge, &same_length] {
            assert!(!rig.is_trusted(garbage, START));
        }
    }

    #[test]
    fn the_guard_when_off_issues_and_trusts_nothing() {
        let mut rig = rig("{}");
        let value = rig.value(ANN, START);
        let off = serde_norway::from_str("{ enabled: false }").expect("yaml");
        rig.cookies = Arc::new(DeviceCookies::new(off));
        assert!(!rig.is_trusted(&value, START));
        let issued = rig.cookies.issue(&rig.secret, &rig.realm, ANN, at(START));
        assert_eq!(issued, None);
    }

    #[test]
    fn one_account_has_one_trusted_attempt_at_a_time() {
        let rig = rig("{}");
        let first = rig.value(ANN, START);
        let second = rig.value(ANN, START);
        let bob = "bob@example.com";
        let running = rig.trust(&first, ANN, START).expect("trusted");
        assert!(!rig.is_trusted(&first, START));
        assert!(!rig.is_trusted(&second, START));
        assert!(rig.trust(&rig.value(bob, START), bob, START).is_some());
        drop(running);
        assert!(rig.is_trusted(&second, START));
    }

    #[test]
    fn parallel_guesses_with_one_cookie_stop_at_the_limit() {
        let rig = rig("{ max_failures: 5 }");
        let value = rig.value(ANN, START);
        let guesses = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..200 {
                        if let Some(mut attempt) = rig.trust(&value, ANN, START) {
                            attempt.begins_password_check();
                            guesses.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });
        assert_eq!(guesses.into_inner(), 5);
    }

    #[test]
    fn only_an_unproved_password_check_is_a_failure() {
        let rig = rig("{ max_failures: 1 }");
        let value = rig.value(ANN, START);
        drop(rig.trust(&value, ANN, START));
        let mut attempt = rig.trust(&value, ANN, START).expect("trusted");
        attempt.begins_password_check();
        attempt.proved();
        rig.fail(&value, START);
        assert!(!rig.is_trusted(&value, START));
    }

    #[test]
    fn an_account_has_ten_trusted_password_checks_in_a_window() {
        let rig = rig("{}");
        let bob = "bob@example.com";
        let bobs = rig.value(bob, START);
        for i in 0..20 {
            let shed = rig.trust(&rig.value(ANN, START), ANN, START);
            assert!(
                shed.is_some(),
                "attempt {i} never reached the password check"
            );
        }
        for i in 0..10 {
            let value = rig.value(ANN, START + i * SEC);
            let mut attempt = rig.trust(&value, ANN, START + i * SEC).expect("trusted");
            attempt.begins_password_check();
            attempt.proved();
        }
        let value = rig.value(ANN, START);
        assert!(!rig.is_trusted(&value, START + 899 * SEC), "ten are used");
        assert!(rig.trust(&bobs, bob, START + 899 * SEC).is_some());
        assert!(rig.is_trusted(&value, START + 900 * SEC), "one is free");
    }

    #[test]
    fn slow_failures_of_a_cookie_add_up() {
        let rig = rig("{ max_failures: 5 }");
        let value = rig.value(ANN, START);
        for day in 0..5 {
            rig.fail(&value, START + day * DAY);
        }
        assert!(!rig.is_trusted(&value, START + 6 * DAY));
        let renewed = rig.value(ANN, START + 6 * DAY);
        assert!(rig.is_trusted(&renewed, START + 6 * DAY));
    }

    #[test]
    fn a_denied_cookie_stays_denied_until_it_expires() {
        let rig = rig("{ ttl_days: 2, max_failures: 1 }");
        let value = rig.value(ANN, START);
        rig.fail(&value, START + SEC);
        for i in 0..900 {
            let other = rig.value(ANN, START + DAY);
            rig.fail(&other, START + DAY + i * 91 * SEC);
        }
        assert!(!rig.is_trusted(&value, START + 2 * DAY));
        let fresh = rig.value(ANN, START + 2 * DAY + 61 * SEC);
        rig.fail(&fresh, START + 2 * DAY + 61 * SEC);
        let devices = rig.cookies.devices.lock_unpoisoned();
        assert_eq!(devices.denied.len(), 901, "only the expired one is gone");
    }

    #[test]
    fn typing_errors_do_not_push_out_a_denied_cookie() {
        let rig = rig("{ max_failures: 2, deny_list_capacity: 8 }");
        let denied = rig.value(ANN, START);
        rig.fail(&denied, START + SEC);
        rig.fail(&denied, START + SEC);
        for i in 1..100 {
            let at = START + DAY + i * 91 * SEC;
            rig.fail(&rig.value(ANN, at), at);
        }
        assert!(!rig.is_trusted(&denied, START + 3 * DAY));
    }

    #[test]
    fn a_full_deny_list_drops_the_cookie_that_expires_first() {
        let rig = rig("{ max_failures: 1, deny_list_capacity: 8 }");
        let values: Vec<_> = (0..9)
            .map(|i| rig.value(ANN, START + i64::from(i)))
            .collect();
        for value in &values {
            rig.fail(value, START + SEC);
        }
        assert_eq!(rig.cookies.devices.lock_unpoisoned().denied.len(), 8);
        assert!(rig.is_trusted(&values[0], START + SEC));
        for value in &values[1..] {
            assert!(!rig.is_trusted(value, START + SEC));
        }
    }
}
