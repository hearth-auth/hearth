use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use goose::goose::GooseResponse;
use goose::prelude::*;

use crate::handle::SeedHandle;
use crate::latency;

const REALM_HEADER: &str = "X-Realm-ID";

static CONTEXT: OnceLock<Arc<LoadContext>> = OnceLock::new();

pub struct LoadContext {
    realm_id: String,
    cc_client_id: String,
    cc_client_secret: String,
    live_tokens: Vec<String>,
    user_ids: Vec<String>,
    admin_token: String,
    cursor: AtomicUsize,
}

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum ContextError {
    NoRealms,
    NoLiveTokens,
    NoUsers,
    NoAdminToken,
    NoConfidentialClient,
}

impl std::fmt::Display for ContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRealms => write!(f, "seed handle has no realms; run the seed step first"),
            Self::NoLiveTokens => write!(
                f,
                "seed handle has no live (non-revoked) tokens; increase --sessions-frac when seeding"
            ),
            Self::NoUsers => write!(f, "seed handle has no seeded users; increase --users-per-realm"),
            Self::NoAdminToken => write!(
                f,
                "seed handle has no admin token; re-run the seed step to regenerate the handle"
            ),
            Self::NoConfidentialClient => write!(
                f,
                "seed handle has no confidential client (/introspect requires one); \
                 re-run the seed step to regenerate the handle"
            ),
        }
    }
}

impl std::error::Error for ContextError {}

impl LoadContext {
    pub fn from_handle(handle: &SeedHandle) -> Result<Self, ContextError> {
        let realm = handle.realms.first().ok_or(ContextError::NoRealms)?;
        let live_tokens: Vec<String> = realm
            .tokens
            .iter()
            .filter(|t| !t.revoked)
            .map(|t| t.access_token.clone())
            .collect();
        if live_tokens.is_empty() {
            return Err(ContextError::NoLiveTokens);
        }
        let user_ids: Vec<String> = realm.users.iter().map(|u| u.id.clone()).collect();
        if user_ids.is_empty() {
            return Err(ContextError::NoUsers);
        }
        if handle.admin_token.is_empty() {
            return Err(ContextError::NoAdminToken);
        }
        if realm.cc_client_id.is_empty() || realm.cc_client_secret.is_empty() {
            return Err(ContextError::NoConfidentialClient);
        }
        Ok(Self {
            realm_id: realm.realm_id.clone(),
            cc_client_id: realm.cc_client_id.clone(),
            cc_client_secret: realm.cc_client_secret.clone(),
            live_tokens,
            user_ids,
            admin_token: handle.admin_token.clone(),
            cursor: AtomicUsize::new(0),
        })
    }

    pub fn with_client_auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.basic_auth(&self.cc_client_id, Some(&self.cc_client_secret))
    }

    fn next(&self) -> usize {
        self.cursor.fetch_add(1, Ordering::Relaxed)
    }

    fn live_token(&self) -> &str {
        &self.live_tokens[self.next() % self.live_tokens.len()]
    }

    fn user_id(&self) -> &str {
        &self.user_ids[self.next() % self.user_ids.len()]
    }

    pub fn realm_id(&self) -> &str {
        &self.realm_id
    }

    pub fn cc_client_id(&self) -> &str {
        &self.cc_client_id
    }

    pub fn cc_client_secret(&self) -> &str {
        &self.cc_client_secret
    }

    pub fn live_tokens_len(&self) -> usize {
        self.live_tokens.len()
    }

    pub fn live_token_cloned(&self) -> String {
        self.live_tokens[self.next() % self.live_tokens.len()].clone()
    }

    pub fn user_id_cloned(&self) -> String {
        self.user_ids[self.next() % self.user_ids.len()].clone()
    }
}

pub fn set_context(ctx: Arc<LoadContext>) {
    let _ = CONTEXT.set(ctx);
}

#[allow(clippy::expect_used)]
fn ctx() -> &'static Arc<LoadContext> {
    // INVARIANT: `set_context` is called in `crate::load::run_load` before
    // `GooseAttack::execute`, so the cell is always populated when a
    // transaction runs.
    CONTEXT
        .get()
        .expect("load context must be set before the attack starts")
}

async fn request_timed(
    user: &mut GooseUser,
    req: GooseRequest<'_>,
    name: &str,
) -> Result<GooseResponse, Box<TransactionError>> {
    let start = Instant::now();
    let result = user.request(req).await;
    latency::record(name, start.elapsed());
    result
}

fn introspect_body(token: &str) -> serde_json::Value {
    serde_json::json!({ "token": token })
}

async fn journey_validate(user: &mut GooseUser) -> TransactionResult {
    let ctx = ctx();
    let rb = user
        .get_request_builder(&GooseMethod::Post, "/introspect")?
        .header(REALM_HEADER, &ctx.realm_id)
        .json(&introspect_body(ctx.live_token()));
    let rb = ctx.with_client_auth(rb);
    let req = GooseRequest::builder()
        .set_request_builder(rb)
        .name("validate")
        .build();
    let goose = request_timed(user, req, "validate").await?;
    expect_active(user, goose, true, "validate").await
}

async fn journey_session_lookup(user: &mut GooseUser) -> TransactionResult {
    let ctx = ctx();
    let rb = user
        .get_request_builder(&GooseMethod::Get, "/userinfo")?
        .header(REALM_HEADER, &ctx.realm_id)
        .bearer_auth(ctx.live_token());
    let req = GooseRequest::builder()
        .set_request_builder(rb)
        .name("session_lookup")
        .build();
    let goose = request_timed(user, req, "session_lookup").await?;
    expect_ok(user, goose, "session_lookup").await
}

async fn journey_user_lookup(user: &mut GooseUser) -> TransactionResult {
    let ctx = ctx();
    let path = format!("/admin/users/{}", ctx.user_id());
    let rb = user
        .get_request_builder(&GooseMethod::Get, &path)?
        .header(REALM_HEADER, &ctx.realm_id)
        .bearer_auth(&ctx.admin_token);
    let req = GooseRequest::builder()
        .set_request_builder(rb)
        .name("user_lookup")
        .build();
    let goose = request_timed(user, req, "user_lookup").await?;
    expect_ok(user, goose, "user_lookup").await
}

async fn journey_issuance(user: &mut GooseUser) -> TransactionResult {
    mint_token(user, "issuance").await.map(|_| ())
}

async fn journey_revoke_revalidate(user: &mut GooseUser) -> TransactionResult {
    let ctx = ctx();

    let rb = user
        .get_request_builder(&GooseMethod::Post, "/token")?
        .header(REALM_HEADER, &ctx.realm_id)
        .form(&[("grant_type", "client_credentials"), ("scope", "openid")]);
    let req = GooseRequest::builder()
        .set_request_builder(ctx.with_client_auth(rb))
        .name("revoke_mint")
        .build();
    let goose = request_timed(user, req, "revoke_mint").await?;
    let token = read_access_token(user, goose, "revoke_mint").await?;

    let rb = user
        .get_request_builder(&GooseMethod::Post, "/introspect")?
        .header(REALM_HEADER, &ctx.realm_id)
        .json(&introspect_body(&token));
    let req = GooseRequest::builder()
        .set_request_builder(ctx.with_client_auth(rb))
        .name("revoke_precheck")
        .build();
    let goose = request_timed(user, req, "revoke_precheck").await?;
    expect_active(user, goose, true, "revoke_precheck").await?;

    let revoke_body = serde_json::json!({
        "token": token,
        "token_type_hint": "access_token",
    });
    let rb = user
        .get_request_builder(&GooseMethod::Post, "/revoke")?
        .header(REALM_HEADER, &ctx.realm_id)
        .json(&revoke_body);
    let req = GooseRequest::builder()
        .set_request_builder(ctx.with_client_auth(rb))
        .name("revoke")
        .build();
    let goose = request_timed(user, req, "revoke").await?;
    expect_ok(user, goose, "revoke").await?;

    let rb = user
        .get_request_builder(&GooseMethod::Post, "/introspect")?
        .header(REALM_HEADER, &ctx.realm_id)
        .json(&introspect_body(&token));
    let req = GooseRequest::builder()
        .set_request_builder(ctx.with_client_auth(rb))
        .name("revoke_revalidate")
        .build();
    let goose = request_timed(user, req, "revoke_revalidate").await?;
    expect_active(user, goose, false, "revoke_revalidate").await
}

async fn mint_token(
    user: &mut GooseUser,
    name: &'static str,
) -> Result<String, Box<TransactionError>> {
    let ctx = ctx();
    let user_id = ctx.user_id();
    let rb = user
        .get_request_builder(&GooseMethod::Post, "/dev/seed-token")?
        .header(REALM_HEADER, &ctx.realm_id)
        .json(&serde_json::json!({"user_id": user_id}));
    let req = GooseRequest::builder()
        .set_request_builder(rb)
        .name(name)
        .build();
    let goose = request_timed(user, req, name).await?;
    read_access_token(user, goose, name).await
}

async fn read_access_token(
    user: &mut GooseUser,
    goose: GooseResponse,
    name: &'static str,
) -> Result<String, Box<TransactionError>> {
    let GooseResponse {
        mut request,
        response,
    } = goose;

    let resp = match response {
        Ok(r) => r,
        Err(e) => {
            return Err(fail(
                user,
                &mut request,
                &format!("{name}: transport error: {e}"),
            ))
        }
    };
    if !resp.status().is_success() {
        let status = resp.status();
        return Err(fail(user, &mut request, &format!("{name}: HTTP {status}")));
    }
    let json = match resp.json::<serde_json::Value>().await {
        Ok(j) => j,
        Err(e) => {
            return Err(fail(
                user,
                &mut request,
                &format!("{name}: invalid JSON: {e}"),
            ))
        }
    };
    match json.get("access_token").and_then(serde_json::Value::as_str) {
        Some(t) if !t.is_empty() => Ok(t.to_string()),
        _ => Err(fail(
            user,
            &mut request,
            &format!("{name}: no access_token in response"),
        )),
    }
}

fn fail(
    user: &GooseUser,
    request: &mut goose::metrics::GooseRequestMetric,
    tag: &str,
) -> Box<TransactionError> {
    match user.set_failure(tag, request, None, None) {
        Err(e) => e,
        Ok(()) => Box::new(TransactionError::RequestFailed {
            raw_request: request.clone(),
        }),
    }
}

async fn expect_ok(user: &GooseUser, goose: GooseResponse, tag: &str) -> TransactionResult {
    let GooseResponse {
        mut request,
        response,
    } = goose;
    match response {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => {
            let status = resp.status();
            user.set_failure(&format!("{tag}: HTTP {status}"), &mut request, None, None)
        }
        Err(e) => user.set_failure(
            &format!("{tag}: transport error: {e}"),
            &mut request,
            None,
            None,
        ),
    }
}

async fn expect_active(
    user: &GooseUser,
    goose: GooseResponse,
    expected: bool,
    tag: &str,
) -> TransactionResult {
    let GooseResponse {
        mut request,
        response,
    } = goose;
    let resp = match response {
        Ok(r) => r,
        Err(e) => {
            return user.set_failure(
                &format!("{tag}: transport error: {e}"),
                &mut request,
                None,
                None,
            )
        }
    };
    if !resp.status().is_success() {
        let status = resp.status();
        return user.set_failure(&format!("{tag}: HTTP {status}"), &mut request, None, None);
    }
    let json = match resp.json::<serde_json::Value>().await {
        Ok(j) => j,
        Err(e) => {
            return user.set_failure(
                &format!("{tag}: invalid JSON: {e}"),
                &mut request,
                None,
                None,
            )
        }
    };
    let active = json.get("active").and_then(serde_json::Value::as_bool);
    if active == Some(expected) {
        Ok(())
    } else {
        user.set_failure(
            &format!("{tag}: expected active={expected}, got {active:?}"),
            &mut request,
            None,
            None,
        )
    }
}

static TIER_CONTEXT: OnceLock<Arc<TierMissContext>> = OnceLock::new();

#[derive(Debug)]
pub struct TierMissContext {
    realm_id: String,
    email_domain: String,
    corpus_size: u64,
    hot_set_size: u64,
    cursor: AtomicU64,
}

impl TierMissContext {
    #[must_use]
    pub fn new(
        realm_id: String,
        email_domain: String,
        corpus_size: u64,
        hot_set_size: u64,
    ) -> Self {
        Self {
            realm_id,
            email_domain,
            corpus_size,
            hot_set_size,
            cursor: AtomicU64::new(0),
        }
    }

    fn email(&self, index: u64) -> String {
        format!("user{index:07}@{}", self.email_domain)
    }

    fn hot_index(&self) -> u64 {
        let n = self.cursor.fetch_add(1, Ordering::Relaxed);
        (n % self.hot_set_size) + 1
    }

    fn cold_index(&self) -> u64 {
        let n = self.cursor.fetch_add(1, Ordering::Relaxed);
        (splitmix64(n) % self.corpus_size) + 1
    }
}

pub fn set_tier_context(ctx: Arc<TierMissContext>) {
    let _ = TIER_CONTEXT.set(ctx);
}

#[allow(clippy::expect_used)]
fn tier_ctx() -> &'static Arc<TierMissContext> {
    // INVARIANT: `set_tier_context` is called in `crate::load::run_tier_miss`
    // before `GooseAttack::execute`, so the cell is populated when a tier
    // transaction runs.
    TIER_CONTEXT
        .get()
        .expect("tier-miss context must be set before the attack starts")
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

async fn tier_lookup(user: &mut GooseUser, index: u64, name: &'static str) -> TransactionResult {
    let ctx = tier_ctx();
    let email = ctx.email(index);
    let rb = user
        .get_request_builder(&GooseMethod::Get, "/dev/probe-user")?
        .query(&[
            ("realm_id", ctx.realm_id.as_str()),
            ("email", email.as_str()),
        ]);
    let req = GooseRequest::builder()
        .set_request_builder(rb)
        .name(name)
        .build();
    let GooseResponse {
        mut request,
        response,
    } = request_timed(user, req, name).await?;
    let resp = match response {
        Ok(r) => r,
        Err(e) => {
            return user.set_failure(
                &format!("{name}: transport error: {e}"),
                &mut request,
                None,
                None,
            )
        }
    };
    if !resp.status().is_success() {
        let status = resp.status();
        return user.set_failure(&format!("{name}: HTTP {status}"), &mut request, None, None);
    }
    let json = match resp.json::<serde_json::Value>().await {
        Ok(j) => j,
        Err(e) => {
            return user.set_failure(
                &format!("{name}: invalid JSON: {e}"),
                &mut request,
                None,
                None,
            )
        }
    };
    if probe_found_user(&json) {
        Ok(())
    } else {
        user.set_failure(
            &format!("{name}: no user for {email} — the corpus is smaller than --tier-miss-corpus-size, or was never seeded"),
            &mut request,
            None,
            None,
        )
    }
}

fn probe_found_user(body: &serde_json::Value) -> bool {
    body.get("user_id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

async fn journey_lookup_hot(user: &mut GooseUser) -> TransactionResult {
    let index = tier_ctx().hot_index();
    tier_lookup(user, index, "lookup_hot").await
}

async fn journey_lookup_cold(user: &mut GooseUser) -> TransactionResult {
    let index = tier_ctx().cold_index();
    tier_lookup(user, index, "lookup_cold").await
}

pub fn build_tier_scenario(hot_weight: usize, cold_weight: usize) -> Result<Scenario, GooseError> {
    if hot_weight + cold_weight == 0 {
        return Err(GooseError::InvalidWeight {
            weight: 0,
            detail: "both tier-miss weights are 0; at least one tier must have weight >= 1"
                .to_string(),
        });
    }
    let tiers: [(usize, Transaction, &str); 2] = [
        (hot_weight, transaction!(journey_lookup_hot), "lookup_hot"),
        (
            cold_weight,
            transaction!(journey_lookup_cold),
            "lookup_cold",
        ),
    ];
    let mut scenario = scenario!("HearthTierMiss");
    for (weight, transaction, name) in tiers {
        if weight == 0 {
            continue;
        }
        scenario = scenario.register_transaction(transaction.set_name(name).set_weight(weight)?);
    }
    Ok(scenario)
}

#[derive(Debug, Clone, Copy)]
pub struct Weights {
    pub validate: usize,
    pub session: usize,
    pub user: usize,
    pub issuance: usize,
    pub revoke: usize,
}

impl Weights {
    #[must_use]
    pub fn total(&self) -> usize {
        self.validate + self.session + self.user + self.issuance + self.revoke
    }
}

pub fn build_scenario(weights: &Weights) -> Result<Scenario, GooseError> {
    if weights.total() == 0 {
        return Err(GooseError::InvalidWeight {
            weight: 0,
            detail: "all journey weights are 0; at least one journey must have weight >= 1"
                .to_string(),
        });
    }

    let journeys: [(usize, Transaction, &str); 5] = [
        (weights.validate, transaction!(journey_validate), "validate"),
        (
            weights.session,
            transaction!(journey_session_lookup),
            "session_lookup",
        ),
        (
            weights.user,
            transaction!(journey_user_lookup),
            "user_lookup",
        ),
        (weights.issuance, transaction!(journey_issuance), "issuance"),
        (
            weights.revoke,
            transaction!(journey_revoke_revalidate),
            "revoke_revalidate",
        ),
    ];

    let mut scenario = scenario!("HearthJourneys");
    for (weight, transaction, name) in journeys {
        if weight == 0 {
            continue;
        }
        scenario = scenario.register_transaction(transaction.set_name(name).set_weight(weight)?);
    }
    Ok(scenario)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{SeededRealm, SeededToken, SeededUser};

    fn handle_with(live: usize, revoked: usize, users: usize) -> SeedHandle {
        let mut tokens = Vec::new();
        for i in 0..live {
            tokens.push(SeededToken {
                user_email: "admin@dev.local".into(),
                access_token: format!("live-{i}"),
                revoked: false,
            });
        }
        for i in 0..revoked {
            tokens.push(SeededToken {
                user_email: "admin@dev.local".into(),
                access_token: format!("revoked-{i}"),
                revoked: true,
            });
        }
        let users = (0..users)
            .map(|i| SeededUser {
                id: format!("user-{i}"),
                email: format!("u{i}@loadtest.test"),
            })
            .collect();
        SeedHandle {
            target_host: "http://127.0.0.1:8420".into(),
            seed: 1,
            dataset_shape: "test".into(),
            admin_token: "test-admin-token".into(),
            realms: vec![SeededRealm {
                realm_id: "realm-1".into(),
                realm_name: "dev-realm".into(),
                client_id: "client-1".into(),
                cc_client_id: "cc-1".into(),
                cc_client_secret: "cc-secret".into(),
                users,
                tokens,
                sessions: Vec::new(),
            }],
        }
    }

    #[test]
    fn context_selects_only_live_tokens() {
        let h = handle_with(3, 2, 4);
        let ctx = LoadContext::from_handle(&h).expect("context");
        assert_eq!(ctx.live_tokens.len(), 3, "revoked tokens must be excluded");
        assert!(ctx.live_tokens.iter().all(|t| t.starts_with("live-")));
        assert_eq!(ctx.user_ids.len(), 4);
    }

    #[test]
    fn context_round_robins_across_the_corpus() {
        let h = handle_with(2, 0, 3);
        let ctx = LoadContext::from_handle(&h).expect("context");
        let t0 = ctx.live_token().to_string();
        let t1 = ctx.live_token().to_string();
        assert_ne!(t0, t1, "consecutive picks should advance");
        assert!(ctx.live_tokens.contains(&t0));
        assert!(ctx.user_ids.contains(&ctx.user_id().to_string()));
    }

    #[test]
    fn context_requires_live_tokens() {
        let h = handle_with(0, 3, 4);
        assert!(matches!(
            LoadContext::from_handle(&h),
            Err(ContextError::NoLiveTokens)
        ));
    }

    #[test]
    fn context_requires_users() {
        let h = handle_with(2, 0, 0);
        assert!(matches!(
            LoadContext::from_handle(&h),
            Err(ContextError::NoUsers)
        ));
    }

    #[test]
    fn context_requires_a_realm() {
        let mut h = handle_with(2, 0, 2);
        h.realms.clear();
        assert!(matches!(
            LoadContext::from_handle(&h),
            Err(ContextError::NoRealms)
        ));
    }

    #[test]
    fn context_requires_admin_token() {
        let mut h = handle_with(2, 0, 2);
        h.admin_token = String::new();
        assert!(matches!(
            LoadContext::from_handle(&h),
            Err(ContextError::NoAdminToken)
        ));
    }

    #[test]
    fn context_requires_a_confidential_client() {
        let mut h = handle_with(2, 0, 2);
        h.realms[0].cc_client_id.clear();
        h.realms[0].cc_client_secret.clear();
        assert!(matches!(
            LoadContext::from_handle(&h),
            Err(ContextError::NoConfidentialClient)
        ));
    }

    #[test]
    fn requests_authenticate_as_the_confidential_client() {
        let ctx = LoadContext::from_handle(&handle_with(1, 0, 1)).expect("context");
        let req = ctx
            .with_client_auth(reqwest::Client::new().post("http://127.0.0.1:9/introspect"))
            .build()
            .expect("request");
        let auth = req
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .expect("an Authorization header")
            .to_str()
            .expect("ascii");
        assert_eq!(auth, "Basic Y2MtMTpjYy1zZWNyZXQ=");
    }

    #[test]
    fn the_introspect_body_carries_only_the_token() {
        let body = introspect_body("tok");
        assert_eq!(body, serde_json::json!({ "token": "tok" }));
    }

    #[test]
    fn default_weights_register_all_five_journeys() {
        let w = Weights {
            validate: 70,
            session: 12,
            user: 8,
            issuance: 8,
            revoke: 2,
        };
        assert_eq!(w.total(), 100);
        let scenario = build_scenario(&w).expect("scenario");
        assert_eq!(
            scenario.transactions.len(),
            5,
            "all five journeys should be registered"
        );
    }

    #[test]
    fn zero_weight_journeys_are_dropped() {
        let w = Weights {
            validate: 100,
            session: 0,
            user: 0,
            issuance: 0,
            revoke: 0,
        };
        let scenario = build_scenario(&w).expect("scenario");
        assert_eq!(
            scenario.transactions.len(),
            1,
            "only the weighted journey should be registered"
        );
    }

    #[test]
    fn all_zero_weights_are_rejected() {
        let w = Weights {
            validate: 0,
            session: 0,
            user: 0,
            issuance: 0,
            revoke: 0,
        };
        assert!(build_scenario(&w).is_err(), "empty run must be rejected");
    }

    fn tier_ctx_for(corpus: u64, hot: u64) -> TierMissContext {
        TierMissContext::new("realm-1".into(), "bulk.demo".into(), corpus, hot)
    }

    #[test]
    fn a_probe_that_found_no_user_is_not_a_successful_lookup() {
        assert!(!probe_found_user(
            &serde_json::json!({"ok": true, "user_id": null})
        ));
        assert!(!probe_found_user(&serde_json::json!({"ok": true})));
        assert!(!probe_found_user(
            &serde_json::json!({"ok": true, "user_id": ""})
        ));
        assert!(!probe_found_user(&serde_json::json!("not an object")));
        assert!(probe_found_user(&serde_json::json!({
            "ok": true,
            "user_id": "11111111-1111-1111-1111-111111111111"
        })));
    }

    #[test]
    fn tier_email_matches_the_bulk_seeder_format() {
        let ctx = tier_ctx_for(1_000_000, 1_000);
        assert_eq!(ctx.email(1), "user0000001@bulk.demo");
        assert_eq!(ctx.email(1_000_000), "user1000000@bulk.demo");
    }

    #[test]
    fn hot_index_stays_within_the_resident_working_set() {
        let ctx = tier_ctx_for(1_000_000, 4);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20 {
            let idx = ctx.hot_index();
            assert!((1..=4).contains(&idx), "hot index {idx} out of working set");
            seen.insert(idx);
        }
        assert_eq!(seen.len(), 4, "hot draw should cycle the whole working set");
    }

    #[test]
    fn cold_index_spans_the_whole_corpus() {
        let ctx = tier_ctx_for(1_000_000, 1_000);
        let mut max_seen = 0;
        for _ in 0..2_000 {
            let idx = ctx.cold_index();
            assert!(
                (1..=1_000_000).contains(&idx),
                "cold index {idx} out of range"
            );
            max_seen = max_seen.max(idx);
        }
        assert!(
            max_seen > 1_000,
            "cold draw should reach well past the hot working set, got max {max_seen}"
        );
    }

    #[test]
    fn tier_scenario_registers_both_tiers_by_default() {
        let scenario = build_tier_scenario(50, 50).expect("scenario");
        assert_eq!(scenario.transactions.len(), 2);
    }

    #[test]
    fn tier_scenario_drops_a_zero_weight_tier() {
        let scenario = build_tier_scenario(0, 100).expect("scenario");
        assert_eq!(scenario.transactions.len(), 1);
    }

    #[test]
    fn tier_scenario_rejects_all_zero_weights() {
        assert!(
            build_tier_scenario(0, 0).is_err(),
            "an empty tier-miss run must be rejected"
        );
    }
}
