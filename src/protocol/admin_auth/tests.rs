use super::*;
use uuid::Uuid;

fn user() -> UserId {
    UserId::new(Uuid::new_v4())
}

fn realm() -> RealmId {
    RealmId::new(Uuid::new_v4())
}

fn client() -> ClientId {
    ClientId::new(Uuid::new_v4())
}

#[test]
fn allows_under_limit() {
    let limiter = AdminRateLimiter::new();
    let u = user();
    for _ in 0..ADMIN_RATE_LIMIT {
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
    }
}

#[test]
fn rejects_over_limit() {
    let limiter = AdminRateLimiter::new();
    let u = user();
    for _ in 0..ADMIN_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
}

#[test]
fn resets_after_window() {
    let limiter = AdminRateLimiter::new();
    let u = user();
    for _ in 0..ADMIN_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
    let later = ADMIN_RATE_WINDOW_MICROS + 1;
    assert_eq!(limiter.check(&u, later), RateLimitOutcome::Allowed);
}

#[test]
fn separate_users_independent() {
    let limiter = AdminRateLimiter::new();
    let a = user();
    let b = user();
    for _ in 0..ADMIN_RATE_LIMIT {
        let _ = limiter.check(&a, 0);
    }
    assert_eq!(limiter.check(&a, 0), RateLimitOutcome::Exceeded);
    assert_eq!(limiter.check(&b, 0), RateLimitOutcome::Allowed);
}

#[test]
fn admin_limit_honours_configured_value() {
    let limiter = AdminRateLimiter::with_limit(3);
    let u = user();
    for _ in 0..3 {
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
    }
    assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
}

#[test]
fn admin_limit_zero_never_sheds() {
    let limiter = AdminRateLimiter::with_limit(0);
    let u = user();
    for _ in 0..(ADMIN_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
    }
}

#[test]
fn admin_default_still_caps_at_compiled_default() {
    let limiter = AdminRateLimiter::new();
    let u = user();
    for _ in 0..ADMIN_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Exceeded);
}

#[test]
fn token_limit_honours_configured_value() {
    let limiter = TokenRateLimiter::with_limit(2);
    let (r, c) = (realm(), client());
    for _ in 0..2 {
        assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
    }
    assert!(matches!(
        limiter.check(&r, &c, 0),
        TokenRateLimitOutcome::Exceeded { .. }
    ));
}

#[test]
fn token_limit_zero_never_sheds() {
    let limiter = TokenRateLimiter::with_limit(0);
    let (r, c) = (realm(), client());
    for _ in 0..(TOKEN_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
    }
}

#[test]
fn export_limit_honours_configured_value() {
    let limiter = ExportRateLimiter::with_limit(1);
    let u = user();
    assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
    assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
}

#[test]
fn export_limit_zero_never_sheds() {
    let limiter = ExportRateLimiter::with_limit(0);
    let u = user();
    for _ in 0..(EXPORT_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
    }
}

#[test]
fn token_allows_under_limit() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
    }
}

#[test]
fn token_rejects_over_limit() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r, &c, 0);
    }
    assert!(matches!(
        limiter.check(&r, &c, 0),
        TokenRateLimitOutcome::Exceeded { .. }
    ));
}

#[test]
fn token_retry_after_is_positive() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r, &c, 0);
    }
    match limiter.check(&r, &c, 0) {
        TokenRateLimitOutcome::Exceeded { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
        TokenRateLimitOutcome::Allowed => panic!("expected Exceeded"),
    }
}

#[test]
fn token_resets_after_window() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r, &c, 0);
    }
    assert!(matches!(
        limiter.check(&r, &c, 0),
        TokenRateLimitOutcome::Exceeded { .. }
    ));
    let later = TOKEN_RATE_WINDOW_MICROS + 1;
    assert_eq!(limiter.check(&r, &c, later), TokenRateLimitOutcome::Allowed);
}

#[test]
fn token_separate_clients_independent() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c1 = client();
    let c2 = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r, &c1, 0);
    }
    assert!(matches!(
        limiter.check(&r, &c1, 0),
        TokenRateLimitOutcome::Exceeded { .. }
    ));
    assert_eq!(limiter.check(&r, &c2, 0), TokenRateLimitOutcome::Allowed);
}

#[test]
fn token_separate_realms_independent() {
    let limiter = TokenRateLimiter::new();
    let r1 = realm();
    let r2 = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r1, &c, 0);
    }
    assert!(matches!(
        limiter.check(&r1, &c, 0),
        TokenRateLimitOutcome::Exceeded { .. }
    ));
    assert_eq!(limiter.check(&r2, &c, 0), TokenRateLimitOutcome::Allowed);
}

#[test]
fn export_allows_under_limit() {
    let limiter = ExportRateLimiter::new();
    let u = user();
    for _ in 0..EXPORT_RATE_LIMIT {
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
    }
}

#[test]
fn export_rejects_over_limit() {
    let limiter = ExportRateLimiter::new();
    let u = user();
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
}

#[test]
fn export_resets_after_hour_window() {
    let limiter = ExportRateLimiter::new();
    let u = user();
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&u, 0);
    }
    assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Exceeded);
    let later = EXPORT_RATE_WINDOW_MICROS + 1;
    assert_eq!(
        limiter.check(&u, later),
        ExportRateLimitOutcome::Allowed,
        "window must reset after 1 hour"
    );
}

#[test]
fn export_separate_users_are_independent() {
    let limiter = ExportRateLimiter::new();
    let a = user();
    let b = user();
    for _ in 0..EXPORT_RATE_LIMIT {
        let _ = limiter.check(&a, 0);
    }
    assert_eq!(limiter.check(&a, 0), ExportRateLimitOutcome::Exceeded);
    assert_eq!(
        limiter.check(&b, 0),
        ExportRateLimitOutcome::Allowed,
        "different users must have independent quotas"
    );
}

#[test]
fn admin_disabled_never_limits() {
    let limiter = AdminRateLimiter::disabled();
    let u = user();
    for _ in 0..(ADMIN_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&u, 0), RateLimitOutcome::Allowed);
    }
}

#[test]
fn token_disabled_never_limits() {
    let limiter = TokenRateLimiter::disabled();
    let r = realm();
    let c = client();
    for _ in 0..(TOKEN_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&r, &c, 0), TokenRateLimitOutcome::Allowed);
    }
}

#[test]
fn export_disabled_never_limits() {
    let limiter = ExportRateLimiter::disabled();
    let u = user();
    for _ in 0..(EXPORT_RATE_LIMIT * 10) {
        assert_eq!(limiter.check(&u, 0), ExportRateLimitOutcome::Allowed);
    }
}

#[test]
fn new_default_is_enabled() {
    let limiter = TokenRateLimiter::new();
    let r = realm();
    let c = client();
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = limiter.check(&r, &c, 0);
    }
    assert!(
        matches!(
            limiter.check(&r, &c, 0),
            TokenRateLimitOutcome::Exceeded { .. }
        ),
        "new() must be rate-limited; only disabled() bypasses"
    );
}

#[test]
fn jwks_allows_under_limit() {
    let limiter = JwksRateLimiter::with_rps_limit(5);
    for _ in 0..5 {
        assert!(
            limiter.check("1.2.3.4", 0),
            "requests within limit must be allowed"
        );
    }
}

#[test]
fn jwks_rejects_over_limit() {
    let limiter = JwksRateLimiter::with_rps_limit(3);
    for _ in 0..3 {
        let _ = limiter.check("1.2.3.4", 0);
    }
    assert!(
        !limiter.check("1.2.3.4", 0),
        "request beyond limit must be rejected"
    );
}

#[test]
fn jwks_resets_after_one_second_window() {
    let limiter = JwksRateLimiter::with_rps_limit(2);
    for _ in 0..2 {
        let _ = limiter.check("1.2.3.4", 0);
    }
    assert!(!limiter.check("1.2.3.4", 0), "must be limited in-window");
    let later = JWKS_RATE_WINDOW_MICROS + 1;
    assert!(
        limiter.check("1.2.3.4", later),
        "window must reset after 1 second"
    );
}

#[test]
fn jwks_separate_ips_are_independent() {
    let limiter = JwksRateLimiter::with_rps_limit(1);
    assert!(limiter.check("10.0.0.1", 0));
    assert!(!limiter.check("10.0.0.1", 0), "ip1 must be limited");
    assert!(
        limiter.check("10.0.0.2", 0),
        "different IP must have independent quota"
    );
}

#[test]
fn jwks_custom_rps_limit_respected() {
    let limit: u32 = 10;
    let limiter = JwksRateLimiter::with_rps_limit(limit);
    for i in 0..limit {
        assert!(
            limiter.check("5.5.5.5", 0),
            "request {i} must be allowed (limit={limit})"
        );
    }
    assert!(
        !limiter.check("5.5.5.5", 0),
        "request {limit} must be rejected (over limit)"
    );
}

#[test]
fn jwks_limit_zero_never_sheds() {
    let limiter = JwksRateLimiter::with_rps_limit(0);
    for i in 0..(JWKS_RATE_LIMIT_PER_SEC * 10) {
        assert!(
            limiter.check("6.6.6.6", 0),
            "request {i} must be allowed — 0 means unlimited, not deny-all"
        );
    }
}

#[test]
fn jwks_disabled_never_sheds() {
    let limiter = JwksRateLimiter::disabled();
    for i in 0..(JWKS_RATE_LIMIT_PER_SEC * 10) {
        assert!(limiter.check("7.7.7.7", 0), "request {i} must be allowed");
    }
}

fn held(trackers: &Mutex<TrackerMap>) -> usize {
    trackers.lock().expect("tracker lock").len()
}

#[test]
fn jwks_trackers_are_swept_after_their_window() {
    let limiter = JwksRateLimiter::new();
    for i in 0..5_000u32 {
        assert!(limiter.check(&std::net::Ipv4Addr::from(i).to_string(), 0));
    }
    assert_eq!(held(&limiter.trackers), 5_000);
    assert!(limiter.check("198.51.100.1", 3 * JWKS_RATE_WINDOW_MICROS));
    assert_eq!(
        held(&limiter.trackers),
        1,
        "expired per-IP windows are dropped"
    );
}

#[test]
fn token_trackers_are_swept_after_their_window() {
    let limiter = TokenRateLimiter::new();
    let realm = realm();
    for _ in 0..3_000 {
        let client = ClientId::new(Uuid::new_v4());
        assert_eq!(
            limiter.check(&realm, &client, 0),
            TokenRateLimitOutcome::Allowed
        );
    }
    assert_eq!(held(&limiter.trackers), 3_000);
    let later = 2 * TOKEN_RATE_WINDOW_MICROS + 1;
    assert_eq!(
        limiter.check(&realm, &client(), later),
        TokenRateLimitOutcome::Allowed
    );
    assert_eq!(held(&limiter.trackers), 1);
}

#[test]
fn token_trackers_are_hard_capped_under_invented_client_ids() {
    let limiter = TokenRateLimiter::new();
    let realm = realm();
    for i in 0..(LIMITER_CAPACITY + 2_000) {
        let _ = limiter.check_bucket(&realm, &format!("c{i}"), 0);
    }
    assert!(held(&limiter.trackers) <= LIMITER_CAPACITY);
}

#[test]
fn admin_and_export_trackers_are_swept_after_their_window() {
    let admin = AdminRateLimiter::new();
    let export = ExportRateLimiter::new();
    for _ in 0..2_000 {
        let u = UserId::new(Uuid::new_v4());
        assert_eq!(admin.check(&u, 0), RateLimitOutcome::Allowed);
        assert_eq!(export.check(&u, 0), ExportRateLimitOutcome::Allowed);
    }
    assert_eq!(held(&admin.trackers), 2_000);
    assert_eq!(held(&export.trackers), 2_000);
    let _ = admin.check(&user(), 2 * ADMIN_RATE_WINDOW_MICROS + 1);
    let _ = export.check(&user(), 2 * EXPORT_RATE_WINDOW_MICROS + 1);
    assert_eq!(held(&admin.trackers), 1);
    assert_eq!(held(&export.trackers), 1);
}

#[test]
fn jwks_counts_an_ipv6_slash64_as_one_caller() {
    let limiter = JwksRateLimiter::with_rps_limit(2);
    assert!(limiter.check("2001:db8:0:1::1", 0));
    assert!(limiter.check("2001:db8:0:1::2", 0));
    assert!(
        !limiter.check("2001:db8:0:1::3", 0),
        "a third address in the same /64 exceeds the shared budget"
    );
    assert!(
        limiter.check("2001:db8:0:2::1", 0),
        "another /64 is another caller"
    );
}

#[test]
fn anonymous_token_bucket_is_per_slash64() {
    assert_eq!(
        TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1::1"),
        TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1:ffff::9"),
    );
    assert_ne!(
        TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:1::1"),
        TokenRateLimiter::anonymous_ip_bucket("2001:db8:0:2::1"),
    );
    assert_eq!(
        TokenRateLimiter::anonymous_ip_bucket("203.0.113.5"),
        "ip:203.0.113.5"
    );
}

#[test]
fn every_seeded_admin_permission_is_admin_grade() {
    let seeded_admin: Vec<&str> = crate::rbac::SEED_PERMISSIONS
        .iter()
        .map(|(name, _)| *name)
        .filter(|n| {
            let parts: Vec<&str> = n.split('.').collect();
            *n == SUPERUSER_PERMISSION || matches!(parts.as_slice(), ["hearth", _, "admin"])
        })
        .collect();
    assert_eq!(seeded_admin.len(), ADMIN_PERMISSIONS.len());
    for name in seeded_admin {
        assert!(
            is_admin_permission(name),
            "{name} missing from ADMIN_PERMISSIONS"
        );
    }
}

#[test]
fn every_admin_permission_is_seeded() {
    for name in ADMIN_PERMISSIONS {
        assert!(
            crate::rbac::seed_permission_description(name).is_some(),
            "{name} is not a seeded permission"
        );
    }
}

#[test]
fn non_admin_permissions_are_not_admin_grade() {
    for name in ["hearth.export", "realm.admin", "user.write", ""] {
        assert!(!is_admin_permission(name), "{name} must not be admin-grade");
    }
}

fn owned(ps: &[&str]) -> Vec<String> {
    ps.iter().map(|p| (*p).to_string()).collect()
}

#[test]
fn ceiling_superuser_outranks_everyone() {
    let actor = owned(&["hearth.admin"]);
    assert_eq!(
        admin_ceiling_gap(&actor, ADMIN_PERMISSIONS.iter().copied()),
        None
    );
}

#[test]
fn ceiling_sub_admin_may_not_act_on_a_superuser() {
    let actor = owned(&["hearth.users.admin", "hearth.realm.admin"]);
    assert_eq!(
        admin_ceiling_gap(&actor, ["hearth.admin"]),
        Some("hearth.admin")
    );
}

#[test]
fn ceiling_sub_admin_needs_every_admin_permission_the_target_holds() {
    let actor = owned(&["hearth.users.admin"]);
    assert_eq!(
        admin_ceiling_gap(&actor, ["hearth.users.admin", "hearth.clients.admin"]),
        Some("hearth.clients.admin")
    );
    assert_eq!(
        admin_ceiling_gap(&actor, ["hearth.users.admin"]),
        None,
        "same level"
    );
}

#[test]
fn ceiling_ignores_non_admin_permissions_and_plain_targets() {
    let provisioning_token: Vec<String> = Vec::new();
    assert_eq!(
        admin_ceiling_gap(&provisioning_token, ["user.write", "hearth.export"]),
        None
    );
    assert_eq!(
        admin_ceiling_gap(&provisioning_token, ["hearth.agents.admin"]),
        Some("hearth.agents.admin"),
        "an empty actor set may act on no admin principal"
    );
}

#[test]
fn grants_admin_permission_requires_superuser_or_the_named_permission() {
    let perms = |ps: &[&str]| ps.iter().map(|p| (*p).to_string()).collect::<Vec<_>>();

    assert!(grants_admin_permission(
        &perms(&["hearth.users.admin"]),
        "hearth.users.admin"
    ));
    assert!(grants_admin_permission(
        &perms(&["hearth.admin"]),
        "hearth.users.admin"
    ));
    assert!(!grants_admin_permission(
        &perms(&["hearth.clients.admin", "hearth.realm.admin"]),
        "hearth.users.admin"
    ));
    assert!(!grants_admin_permission(&[], "hearth.users.admin"));
}

const SECOND: i64 = 1_000_000;
const START: i64 = 1_700_000_000 * SECOND;

#[test]
fn an_admin_who_hit_the_limit_waits_the_whole_minute() {
    let limiter = AdminRateLimiter::with_limit(1);
    let u = user();
    assert_eq!(limiter.check(&u, START), RateLimitOutcome::Allowed);
    for later in [59 * SECOND, 60 * SECOND - 1] {
        assert_eq!(
            limiter.check(&u, START + later),
            RateLimitOutcome::Exceeded,
            "{later} micros into the window"
        );
    }
    assert_eq!(
        limiter.check(&u, START + 60 * SECOND),
        RateLimitOutcome::Allowed
    );
}

#[test]
fn an_exporter_who_hit_the_limit_waits_the_whole_hour() {
    let limiter = ExportRateLimiter::with_limit(1);
    let u = user();
    assert_eq!(limiter.check(&u, START), ExportRateLimitOutcome::Allowed);
    assert_eq!(
        limiter.check(&u, START + 3_599 * SECOND),
        ExportRateLimitOutcome::Exceeded
    );
    assert_eq!(
        limiter.check(&u, START + 3_600 * SECOND + 1),
        ExportRateLimitOutcome::Allowed
    );
}

#[test]
fn a_refused_token_request_learns_the_seconds_left_in_the_minute() {
    let limiter = TokenRateLimiter::with_limit(1);
    let (r, c) = (realm(), client());
    assert_eq!(limiter.check(&r, &c, START), TokenRateLimitOutcome::Allowed);
    let mut now = START;
    for (later, retry_after_secs) in [
        (0, 60),
        (15 * SECOND, 45),
        (15 * SECOND + SECOND / 2, 45),
        (60 * SECOND - 1, 1),
    ] {
        now = START + later;
        assert_eq!(
            limiter.check(&r, &c, now),
            TokenRateLimitOutcome::Exceeded { retry_after_secs },
            "{later} micros into the minute"
        );
    }
    assert_eq!(
        limiter.check(&r, &c, now + SECOND),
        TokenRateLimitOutcome::Allowed,
        "a request after the time that was given"
    );
}

#[test]
fn a_token_request_given_back_is_not_counted() {
    let limiter = TokenRateLimiter::with_limit(1);
    let r = realm();
    assert_eq!(
        limiter.check_bucket(&r, "app", START),
        TokenRateLimitOutcome::Allowed
    );
    limiter.give_back(&r, "app");
    assert_eq!(
        limiter.check_bucket(&r, "app", START),
        TokenRateLimitOutcome::Allowed
    );
    assert_eq!(
        limiter.check_bucket(&r, "app", START),
        TokenRateLimitOutcome::Exceeded {
            retry_after_secs: 60
        }
    );
}

struct Ceiling {
    _dir: tempfile::TempDir,
    state: std::sync::Arc<crate::protocol::http::AppState>,
    realm: RealmId,
}

impl Ceiling {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = crate::protocol::http::tests::test_state(dir.path());
        let request = crate::identity::CreateRealmRequest {
            name: "ceiling".to_string(),
            config: None,
        };
        let realm = state.identity.create_realm(&request).await.expect("realm");
        Self {
            _dir: dir,
            state,
            realm: realm.id().clone(),
        }
    }

    fn walk<'a>(&'a self, actor: &'a [String]) -> CeilingWalk<'a> {
        CeilingWalk::new(
            &self.state.identity,
            self.state.rbac.as_ref(),
            &self.realm,
            actor,
        )
        .expect("walk")
    }

    fn import(&self, records: crate::rbac::RbacImportRecords<'_>) {
        let imported = self.state.rbac.import_records(&self.realm, records, false);
        let refused = imported.into_iter().find_map(Result::err);
        assert!(refused.is_none(), "{refused:?}");
    }

    fn admin_holders(&self) -> Option<usize> {
        let holders = admin_holders(self.state.rbac.as_ref(), &self.realm);
        holders.ok().map(|holders| holders.len())
    }
}

#[test]
fn only_the_superuser_permission_makes_a_superuser() {
    assert!(is_superuser(&owned(&["app.read", SUPERUSER_PERMISSION])));
    assert!(!is_superuser(&owned(&["hearth.users.admin"])));
}

#[tokio::test]
async fn the_ceiling_check_stops_when_its_budget_is_spent() {
    let c = Ceiling::new().await;
    for (mut budget, left) in [(2, Ok(1)), (1, Ok(0)), (0, Err(()))] {
        let held = target_admin_permissions(
            &c.state.identity,
            c.state.rbac.as_ref(),
            &c.realm,
            &user(),
            &mut budget,
            &mut |_| (),
        )
        .await;
        assert_eq!(held.map(|_| budget).map_err(drop), left);
    }
}

#[tokio::test]
async fn an_addition_is_checked_for_admin_holders_only() {
    let c = Ceiling::new().await;
    let actor = owned(&["hearth.users.admin"]);
    let holder = user();
    let mut walk = c.walk(&actor);
    walk.addition = Some(RoleAddition::default());
    walk.holders = Some(std::collections::HashSet::from([holder.clone()]));

    walk.user(&user()).await.expect("no admin");
    assert_eq!(walk.budget, MAX_CEILING_RESOLUTIONS, "nothing resolved");
    walk.user(&holder).await.expect("holds nothing any more");
    assert_eq!(walk.budget, MAX_CEILING_RESOLUTIONS - 1);
}

#[tokio::test]
async fn after_the_first_users_the_ceiling_check_looks_up_the_admin_holders() {
    let c = Ceiling::new().await;
    let actor = owned(&["hearth.users.admin"]);
    let mut walk = c.walk(&actor);
    walk.holders = Some(std::collections::HashSet::new());
    for _ in 0..CEILING_DIRECT_CHECKS + 2 {
        walk.user(&user()).await.expect("no admin");
    }
    assert_eq!(
        walk.budget,
        MAX_CEILING_RESOLUTIONS - CEILING_DIRECT_CHECKS,
        "only the first {CEILING_DIRECT_CHECKS} users are resolved"
    );
}

#[tokio::test]
async fn the_ceiling_check_takes_as_many_users_as_its_bound() {
    let c = Ceiling::new().await;
    let actor = owned(&["hearth.users.admin"]);
    let mut walk = c.walk(&actor);
    walk.holders = Some(std::collections::HashSet::new());
    walk.users = (1..MAX_CEILING_AFFECTED_USERS).map(|_| user()).collect();
    walk.user(&user()).await.expect("the last one in the bound");
    let refused = walk.user(&user()).await;
    assert!(matches!(refused, Err(UserCeilingError::Unresolved)));
}

#[tokio::test]
async fn the_list_of_admin_holders_is_whole_or_refused() {
    use crate::rbac::{OrganizationRoleGrant, Permission, RbacImportRecords, Scope};

    let by_permission = Ceiling::new().await;
    let grants: Vec<_> = (0..=MAX_CEILING_USERS)
        .map(|_| crate::rbac::UserPermissionGrant {
            realm_id: by_permission.realm.clone(),
            user_id: user(),
            permission: Permission::new("hearth.users.admin").expect("permission"),
            scope: Scope::Realm,
            granted_at: crate::core::Timestamp::from_micros(1),
            granted_by: None,
        })
        .collect();
    let (last, bound) = grants.split_last().expect("grants");
    by_permission.import(RbacImportRecords::UserPermissions(bound));
    assert_eq!(by_permission.admin_holders(), Some(MAX_CEILING_USERS));
    by_permission.import(RbacImportRecords::UserPermissions(std::slice::from_ref(
        last,
    )));
    assert_eq!(by_permission.admin_holders(), None);

    let by_org_role = Ceiling::new().await;
    let rbac = by_org_role.state.rbac.as_ref();
    rbac.seed_realm(&by_org_role.realm).expect("seed");
    let role = rbac.get_role_by_name(&by_org_role.realm, "hearth.users.admin");
    let role = role.expect("read").expect("a built-in role");
    let org_id = crate::core::OrganizationId::generate();
    let grants: Vec<_> = (0..=MAX_CEILING_USERS)
        .map(|_| OrganizationRoleGrant {
            org_id: org_id.clone(),
            user_id: user(),
            role_name: role.name.clone(),
            role_id: Some(role.id.clone()),
        })
        .collect();
    by_org_role.import(RbacImportRecords::OrganizationRoles(&grants));
    assert_eq!(by_org_role.admin_holders(), None);
}
