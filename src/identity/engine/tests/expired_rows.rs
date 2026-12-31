use super::*;

use crate::core::{AgentId, InvitationId};
use crate::identity::cleanup::CleanupConfig;
use crate::identity::realm_rounds::sweep_all_realms;
use crate::identity::types::{AatToolPermission, IssueAatRequest};
use crate::identity::{
    AgentOwner, CreateAgentRequest, CreateApprovalRequestInput, CreateInvitationRequest,
    CreateTransactionTokenRequest, DeriveAatRequest, InvitationAcceptor,
};
use crate::storage::{ScanEntry, StorageError};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
const START: i64 = 2_000_000_000;

type Row = (Vec<u8>, Vec<u8>);

struct Rig {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    realm: RealmId,
}

impl Rig {
    fn new() -> Self {
        Self::with_limit(CleanupConfig::default().max_per_type)
    }

    fn with_limit(max_per_type: usize) -> Self {
        let (dir, engine, clock) = setup_engine_with(IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            cleanup: CleanupConfig {
                max_per_type,
                ..CleanupConfig::default()
            },
            ..IdentityConfig::default()
        });
        clock.advance(START * SECOND - clock.now().as_micros());
        let realm = create_test_realm(&engine);
        Self {
            _dir: dir,
            engine,
            clock,
            realm,
        }
    }

    fn go_to(&self, secs: i64) {
        self.clock
            .advance(secs * SECOND - self.clock.now().as_micros());
    }

    fn sweep(&self) -> crate::identity::cleanup::CleanupStats {
        let stats = self.engine.sweep_expired(&self.realm).expect("sweep");
        assert_eq!(stats.errors, 0);
        stats
    }

    fn put(&self, realm: &RealmId, rows: &[Row]) {
        self.engine.storage.put_batch(realm, rows).expect("put");
    }

    fn count(&self, realm: &RealmId, prefix: &[u8]) -> usize {
        let rows = self
            .engine
            .storage
            .scan(realm, prefix, &keys::prefix_end(prefix));
        rows.expect("scan").len()
    }

    fn keys_with(&self, text: &str) -> Vec<String> {
        let rows = self.engine.storage.scan(&self.realm, b"", &[0xFF; 64]);
        rows.expect("scan")
            .iter()
            .map(|row| {
                (
                    String::from_utf8_lossy(&row.key),
                    String::from_utf8_lossy(&row.value),
                )
            })
            .filter(|(key, value)| key.contains(text) || value.contains(text))
            .map(|(key, _)| key.into_owned())
            .collect()
    }

    fn agent(&self, owner: &UserId) -> AgentId {
        let request = CreateAgentRequest {
            display_name: "agent".to_string(),
            description: None,
            owner: AgentOwner::User(owner.clone()),
            capabilities: vec![],
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        let agent = self.engine.create_agent(&self.realm, &request, None);
        agent.expect("agent").id().clone()
    }
}

fn json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("json")
}

fn denied_after_a_minute(request: &serde_json::Value) -> serde_json::Value {
    let mut decided = request.clone();
    decided["request_id"] = "s".into();
    decided["status"] = "denied".into();
    decided["resolved_at"] = ((START + 60) * SECOND).into();
    decided
}

fn rows_with_an_end() -> Vec<(Vec<Row>, i64)> {
    let user = UserId::generate();
    let link = serde_json::json!({
        "user_id": user.as_uuid().to_string(),
        "email": "a@example.com",
        "new_email": "b@example.com",
        "old_email": "a@example.com",
        "created_at_micros": START * SECOND,
        "used": true,
    });
    let mut set_up = link.clone();
    set_up["purpose"] = "setup".into();
    let name = serde_json::json!({
        "slug": "gone", "expires_at_micros": (START + DAY) * SECOND,
    });
    let grant = serde_json::json!({
        "delegation_id": "d", "actor_sub": "x", "user_sub": user.to_string(),
        "granted_scope": "", "created_at": START * SECOND, "expires_at": (START + HOUR) * SECOND,
        "revoked": true, "token_jti": "t",
    });
    let request = serde_json::json!({
        "request_id": "r", "agent_id": AgentId::generate(), "tool": "t", "action": "a",
        "delegation_chain": [], "status": "pending", "requested_at": START * SECOND,
        "expires_at": (START + HOUR) * SECOND, "resolved_at": null, "denial_reason": null,
    });
    let decided = denied_after_a_minute(&request);
    let one = |key, value: &serde_json::Value| vec![(key, json(value))];
    let delivery = format!("wh:dlv:{}:{:019}:x", uuid::Uuid::new_v4(), START * SECOND);
    vec![
        (
            one(
                keys::encode_email_pending_otp("n"),
                &serde_json::json!({"hmac_hex": "00", "expiry_unix_ts": START + 600}),
            ),
            600,
        ),
        (
            one(
                keys::encode_email_resend_count("h"),
                &serde_json::json!({"count": 9, "window_start_unix_ts": START}),
            ),
            i64::try_from(crate::identity::otp::RESEND_WINDOW_SECS).expect("window"),
        ),
        (one(keys::encode_email_verify_token("h"), &link), DAY),
        (one(keys::encode_email_change_token("h"), &link), DAY),
        (one(keys::encode_password_reset_token("h"), &link), HOUR / 2),
        (
            one(keys::encode_password_reset_token("i"), &set_up),
            crate::identity::magic_link::SET_PASSWORD_EXPIRY_MICROS / SECOND,
        ),
        (
            vec![(
                keys::encode_mfa_nonce_key("n"),
                (START + 900).to_le_bytes().to_vec(),
            )],
            900,
        ),
        (
            vec![(
                keys::encode_jwt_bearer_jti("j"),
                (START + 300).to_be_bytes().to_vec(),
            )],
            360,
        ),
        (
            one(
                keys::encode_org_slug_reservation(&RealmId::generate(), "gone"),
                &name,
            ),
            DAY,
        ),
        (one(keys::encode_realm_slug_reservation("gone"), &name), DAY),
        (
            vec![
                (keys::encode_delegation_grant("d"), json(&grant)),
                (
                    keys::encode_delegation_grant_user_index(&user.to_string(), "d"),
                    b"1".to_vec(),
                ),
            ],
            HOUR,
        ),
        (
            vec![
                (keys::encode_approval_request_id("r"), json(&request)),
                (keys::encode_approval_request_list("r"), b"1".to_vec()),
                (keys::encode_capability_jti("r"), b"1".to_vec()),
            ],
            HOUR + 90 * DAY,
        ),
        (
            vec![
                (keys::encode_approval_request_id("s"), json(&decided)),
                (keys::encode_approval_request_list("s"), b"1".to_vec()),
            ],
            60 + 90 * DAY,
        ),
        (vec![(delivery.into_bytes(), b"{}".to_vec())], 30 * DAY),
    ]
}

#[test]
fn a_row_goes_at_its_end_and_not_before() {
    for (rows, lasts) in rows_with_an_end() {
        let rig = Rig::new();
        rig.put(&rig.realm, &rows);
        let left = |rig: &Rig| -> Vec<String> {
            let found = rows.iter().filter(|(key, _)| {
                let row = rig.engine.storage.get(&rig.realm, key);
                row.expect("get").is_some()
            });
            found
                .map(|(key, _)| String::from_utf8_lossy(key).into_owned())
                .collect()
        };
        let all = left(&rig);
        assert_eq!(all.len(), rows.len());

        rig.go_to(START + lasts - 1);
        rig.sweep();
        assert_eq!(left(&rig), all, "a second before the end");

        rig.go_to(START + lasts + 3);
        assert!(rig.sweep().total_deleted() > 0, "{all:?}");
        assert_eq!(left(&rig), Vec::<String>::new());
    }
}

#[test]
fn a_used_mfa_nonce_is_kept_while_its_ticket_lives() {
    let rig = Rig::new();
    let ends = u64::try_from(START + 900).expect("time");
    let redeem = || {
        let used = rig.engine.redeem_mfa_nonce(&rig.realm, "n", ends);
        used.expect("redeem")
    };
    assert!(redeem());
    for at in [START + 1, START + 899, START + 900, START + 901] {
        rig.go_to(at);
        rig.sweep();
        assert!(!redeem(), "a second use at {}", at - START);
    }
}

#[test]
fn an_assertion_used_under_an_old_version_is_refused_while_it_lives() {
    let rig = Rig::new();
    let exp = START + 300;
    let used = (keys::encode_jwt_bearer_jti("j"), exp.to_be_bytes().to_vec());
    rig.put(&rig.realm, &[used]);
    for at in [START + 1, exp, exp + 60, exp + 61] {
        rig.go_to(at);
        rig.sweep();
        let again = rig
            .engine
            .check_and_consume_jwt_bearer_jti(&rig.realm, "j", exp);
        assert!(
            matches!(again, Err(IdentityError::JwtBearerAssertionInvalid { .. })),
            "a second use at {}: {again:?}",
            at - START
        );
    }
}

#[test]
fn a_revoked_agent_token_stays_refused_after_the_cleanup() {
    let rig = Rig::new();
    let owner = create_test_user(&rig.engine, &rig.realm).id().clone();
    let request = IssueAatRequest {
        agent_id: rig.agent(&owner),
        tools: vec![AatToolPermission {
            tool: "search".to_string(),
            actions: vec!["invoke".to_string()],
            constraints: crate::identity::types::AatConstraints::Unconstrained,
        }],
        scope: vec![],
        aud: None,
        expires_in_secs: Some(600),
    };
    let token = rig.engine.issue_aat(&rig.realm, &request).expect("issue");
    let claims = rig
        .engine
        .validate_aat(&rig.realm, &token.aat, None)
        .expect("valid");
    rig.engine
        .revoke_aat(&rig.realm, &claims.jti)
        .expect("revoke");
    let refused_everywhere = |what: &str| {
        let validated = rig.engine.validate_aat(&rig.realm, &token.aat, None);
        validated.expect_err(what);
        let derive = DeriveAatRequest {
            parent_aat: token.aat.clone(),
            tools: request.tools.clone(),
            scope: vec![],
            aud: None,
            expires_in_secs: None,
        };
        let derived = rig.engine.derive_aat(&rig.realm, &derive);
        derived.expect_err(what);
        let ordinary = rig.engine.validate_token(&rig.realm, &token.aat);
        ordinary.expect_err(what);
        let introspected = rig.engine.introspect_token(
            &rig.realm,
            &crate::identity::oidc::TokenIntrospectionRequest {
                token: token.aat.clone(),
                token_type_hint: None,
                introspecting_client_id: None,
            },
        );
        assert!(!introspected.is_ok_and(|answer| answer.active), "{what}");
    };

    rig.go_to(START + 590);
    rig.sweep();
    assert_eq!(rig.count(&rig.realm, b"aat:rev:"), 1);
    refused_everywhere("a revoked token");

    let record = keys::encode_aat_record(&claims.jti);
    rig.engine
        .storage
        .delete(&rig.realm, &record)
        .expect("delete");
    rig.sweep();
    assert_eq!(rig.count(&rig.realm, b"aat:rev:"), 0);
    refused_everywhere("a token without a record");
}

#[test]
fn a_used_approval_stays_used_after_the_cleanup() {
    let rig = Rig::new();
    let user = deployer(&rig.engine, &rig.realm);
    let agent = rig.agent(&user);
    let input = CreateApprovalRequestInput {
        call: deploy_call(),
        context: None,
        expires_in_secs: None,
    };
    let claims = delegated_claims(&rig.realm, &user, &agent, START);
    let engine = &rig.engine;
    let request = engine.create_approval_request(&rig.realm, &claims, &input);
    let id = request.expect("request").request_id;
    engine
        .approve_approval_request(&rig.realm, &id, &some_agent_admin(), Some(3600))
        .expect("approve");
    let (_, token) = engine
        .get_approval_request_of_agent(&rig.realm, &agent, &id)
        .expect("token");
    let token = token.expect("token").token;
    let call = || engine.authorize_approved_call(&rig.realm, &claims, &token, &deploy_call());
    assert_eq!(
        call().expect("first use"),
        crate::identity::ToolCaller::Agent(agent)
    );

    for at in [1, HOUR - 1, HOUR + 5, 89 * DAY, 91 * DAY] {
        rig.go_to(START + at);
        rig.sweep();
        let again = call();
        assert!(
            matches!(again, Err(IdentityError::ToolApprovalRequired { .. })),
            "a second use after {at} s: {again:?}"
        );
    }
    assert_eq!(rig.count(&rig.realm, b"appreq:"), 0);
}

fn markers(n: usize) -> Vec<Row> {
    (0..n)
        .map(|i| {
            (
                keys::encode_consumed_code(&format!("{i:05}")),
                START.to_le_bytes().to_vec(),
            )
        })
        .collect()
}

#[test]
fn one_run_takes_turns_until_nothing_expired_is_left_in_any_realm() {
    let rig = Rig::with_limit(1_000);
    let small = create_test_realm(&rig.engine);
    let system = keys::system_realm_id();
    rig.put(&rig.realm, &markers(5_000));
    rig.put(&small, &markers(10));
    rig.put(&system, &markers(1_500));
    let left =
        |rig: &Rig| [&rig.realm, &small, &system].map(|realm| rig.count(realm, b"consumed:code:"));
    rig.go_to(START + 10);

    let stats = rig.sweep();
    assert_eq!(
        (stats.consumed_markers_deleted, stats.unfinished.clone()),
        (1_000, vec!["single-use redemption marker"])
    );
    assert_eq!(left(&rig), [4_000, 10, 1_500]);

    let nonce = keys::encode_mfa_nonce_key("n");
    rig.put(&rig.realm, &[(nonce, START.to_le_bytes().to_vec())]);
    let again = rig
        .engine
        .sweep_expired_kinds(&rig.realm, &stats.unfinished)
        .expect("sweep");
    assert_eq!(
        (again.consumed_markers_deleted, again.total_deleted()),
        (1_000, 1_000),
        "a further turn covers only the kinds that were not finished"
    );
    assert_eq!(left(&rig), [3_000, 10, 1_500]);

    sweep_all_realms(&rig.engine);
    assert_eq!(left(&rig), [0, 0, 0]);
}

#[test]
fn a_deleted_user_leaves_the_address_only_in_the_reservation() {
    let rig = Rig::new();
    let user = create_test_user(&rig.engine, &rig.realm);
    let other = create_test_user(&rig.engine, &rig.realm);
    for user in [&user, &other] {
        rig.engine
            .request_password_reset(&rig.realm, user.email())
            .expect("password link");
        rig.engine
            .request_magic_link(&rig.realm, user.email())
            .expect("magic link");
        rig.engine
            .issue_email_verification_token(&rig.realm, user.id())
            .expect("verification link");
    }
    let rows_with = |rig: &Rig, text: &str| -> Vec<String> {
        let mut rows = rig.keys_with(text);
        rows.retain(|key| !key.starts_with("audit:"));
        rows
    };
    let change = serde_json::json!({
        "user_id": user.id().as_uuid().to_string(),
        "new_email": "new@example.com",
        "old_email": user.email(),
        "created_at_micros": START * SECOND,
    });
    rig.put(
        &rig.realm,
        &[(keys::encode_email_change_token("h"), json(&change))],
    );
    for (slug, invited) in [("joined", &user), ("open", &user), ("others", &other)] {
        let organization = rig.engine.create_organization(
            &rig.realm,
            &CreateOrganizationRequest {
                name: slug.to_string(),
                slug: slug.to_string(),
                ..CreateOrganizationRequest::default()
            },
        );
        let request = CreateInvitationRequest {
            org_id: organization.expect("organization").id().clone(),
            email: invited.email().to_string(),
            role: OrganizationRole::Member,
            invited_by: UserId::generate(),
        };
        let (_, token) = rig
            .engine
            .create_invitation(&rig.realm, &request)
            .expect("invite");
        if slug == "joined" {
            let acceptor = InvitationAcceptor::SignedIn(user.id().clone());
            rig.engine
                .accept_invitation(&rig.realm, &token, &acceptor)
                .expect("accept");
        }
    }
    let of_other = rows_with(&rig, other.email());

    rig.engine
        .delete_user(&rig.realm, user.id())
        .expect("delete");

    let reservation = format!("email:reserved:{}", user.email());
    assert_eq!(rows_with(&rig, user.email()), [reservation]);
    assert_eq!(rig.keys_with("new@example.com"), Vec::<String>::new());
    assert_eq!(rows_with(&rig, other.email()), of_other);
    assert_eq!(rig.count(&rig.realm, b"orgi:list:"), 1, "of the other user");
    assert_eq!(
        rig.count(&rig.realm, b"orgi:token:"),
        1,
        "of the other user"
    );
    rig.go_to(START + 91 * DAY);
    rig.sweep();
    assert_eq!(rows_with(&rig, user.email()), Vec::<String>::new());
}

fn invitation_rig() -> (Rig, CreateInvitationRequest) {
    let rig = Rig::new();
    let organization = rig.engine.create_organization(
        &rig.realm,
        &CreateOrganizationRequest {
            name: "Org".to_string(),
            slug: "org".to_string(),
            ..CreateOrganizationRequest::default()
        },
    );
    let request = CreateInvitationRequest {
        org_id: organization.expect("organization").id().clone(),
        email: "guest@example.com".to_string(),
        role: OrganizationRole::Member,
        invited_by: UserId::generate(),
    };
    (rig, request)
}

fn invite(rig: &Rig, request: &CreateInvitationRequest) -> Result<InvitationId, IdentityError> {
    let sent = rig.engine.create_invitation(&rig.realm, request)?;
    Ok(sent.0.id().clone())
}

#[test]
fn an_expired_invitation_does_not_block_a_new_one() {
    let (rig, request) = invitation_rig();
    let first = invite(&rig, &request).expect("first");
    rig.go_to(START + 7 * DAY - 1);
    let early = invite(&rig, &request);
    assert!(matches!(early, Err(IdentityError::DuplicateInvitation)));

    rig.go_to(START + 7 * DAY);
    let second = invite(&rig, &request).expect("after the first expired");
    rig.engine
        .revoke_invitation(&rig.realm, &first)
        .expect("revoke the expired one");
    let third = invite(&rig, &request);
    assert!(
        matches!(third, Err(IdentityError::DuplicateInvitation)),
        "the second one is still open"
    );

    rig.go_to(START + 98 * DAY);
    rig.sweep();
    let row = |id: &InvitationId| {
        let row = rig
            .engine
            .storage
            .get(&rig.realm, &keys::encode_invitation_id(id));
        row.expect("get").is_some()
    };
    assert_eq!((row(&first), row(&second)), (false, true));
    assert_eq!(rig.count(&rig.realm, b"orgi:org:"), 1);
    rig.go_to(START + 105 * DAY);
    rig.sweep();
    assert_eq!(rig.count(&rig.realm, b"orgi:"), 0);
}

#[test]
fn an_invitation_that_expired_and_was_sent_again_goes_with_the_user() {
    let (rig, mut request) = invitation_rig();
    let user = create_test_user(&rig.engine, &rig.realm);
    request.email = user.email().to_string();
    invite(&rig, &request).expect("first");
    rig.go_to(START + 7 * DAY);
    invite(&rig, &request).expect("after the first expired");
    assert_eq!(rig.count(&rig.realm, b"orgi:id:"), 2);

    rig.engine
        .delete_user(&rig.realm, user.id())
        .expect("delete");

    assert_eq!(rig.count(&rig.realm, b"orgi:"), 0);
}

#[test]
fn an_old_signing_key_goes_after_its_grace_period_and_stays_marked() {
    let rig = Rig::new();
    let old = rig.engine.get_or_load_realm_signing_key(&rig.realm);
    let old = old.expect("key").key_id().to_string();
    rig.engine
        .rotate_realm_signing_key(&rig.realm, 3_600)
        .expect("rotate");
    let system = keys::system_realm_id();
    let mark = keys::encode_realm_retired_signing_kid(&rig.realm, &old);
    let kept = keys::realm_retiring_key_scan_prefix(&rig.realm);
    rig.engine.storage.delete(&system, &mark).expect("delete");

    rig.go_to(START + HOUR);
    rig.sweep();
    assert_eq!(rig.count(&system, &kept), 1, "in the margin");
    rig.go_to(START + HOUR + 3);
    assert_eq!(rig.sweep().retired_keys_deleted, 1);
    assert_eq!(rig.count(&system, &kept), 0);
    let marked = rig.engine.storage.get(&system, &mark).expect("get");
    assert_ne!(marked, None, "a restore still refuses the key");
}

pub(super) struct Follower(pub(super) Arc<dyn StorageEngine>);

impl StorageEngine for Follower {
    fn write_window(&self) -> std::time::Duration {
        self.0.write_window()
    }

    fn accepts_writes(&self) -> bool {
        false
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.0.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.0.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.0.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.0.scan(realm, start, end)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.0.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.0.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.0.complete_snapshot_restore()
    }
}

#[test]
fn only_the_leader_sweeps_shared_rows_and_each_node_its_own() {
    let rig = Rig::new();
    let clock = Arc::clone(&rig.clock) as Arc<dyn Clock>;
    let storage = Arc::new(Follower(Arc::clone(&rig.engine.storage))) as Arc<dyn StorageEngine>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&storage), Arc::clone(&clock));
    let follower = EmbeddedIdentityEngine::new(
        storage,
        clock,
        IdentityConfig::default(),
        Arc::new(audit) as Arc<dyn AuditEngine>,
    )
    .expect("follower");
    let failure = serde_json::json!({
        "failed_count": 1, "last_failure_micros": START * SECOND, "recent_micros": [],
    });
    let own = keys::encode_ip_login_tracker("192.0.2.1");
    rig.put(&rig.realm, &[(own, json(&failure))]);
    rig.put(&rig.realm, &markers(3));
    rig.go_to(START + DAY);

    let left = |rig: &Rig| {
        (
            rig.count(&rig.realm, b"consumed:"),
            rig.count(&rig.realm, b"rl:"),
        )
    };
    assert_eq!(left(&rig), (3, 1));
    follower.sweep_expired(&rig.realm).expect("follower");
    assert_eq!(left(&rig), (3, 0));
    rig.sweep();
    assert_eq!(left(&rig), (0, 0));
}

fn exchanging_client(rig: &Rig) -> crate::core::ClientId {
    let request = crate::identity::RegisterClientRequest {
        client_name: "exchanger".to_string(),
        redirect_uris: vec!["https://client.example.com/cb".to_string()],
        client_secret: Some("exchanger-secret-1!".to_string()),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
        require_consent: false,
        ..Default::default()
    };
    let client = rig.engine.register_client(&rig.realm, &request);
    client.expect("client").client_id().clone()
}

#[test]
fn a_revoked_delegation_stays_revoked_while_the_user_token_lives() {
    let rig = Rig::new();
    let engine = &rig.engine;
    let token_lifetime = |secs: i64| {
        let config = RealmConfig {
            access_token_ttl_micros: Some(secs * SECOND),
            ..RealmConfig::default()
        };
        let change = crate::identity::UpdateRealmRequest {
            config: Some(config),
            ..Default::default()
        };
        engine.update_realm(&rig.realm, &change).expect("lifetime");
    };
    token_lifetime(2 * HOUR);
    declare_test_scopes(engine, &rig.realm, &["mcp:tools:invoke"]);
    let user = create_test_user(engine, &rig.realm);
    let client_id = exchanging_client(&rig);
    let session = engine.create_session(&rig.realm, user.id(), &SessionContext::default());
    let context = crate::identity::TokenIssuanceContext {
        amr: Vec::new(),
        client_id: Some(client_id.clone()),
        granted_scopes: std::iter::once("mcp:tools:invoke".to_string()).collect(),
        oid: None,
        resource: None,
        dpop_jkt: None,
    };
    let session = session.expect("session");
    let issued = engine.issue_tokens_with_context(&rig.realm, user.id(), session.id(), &context);
    let subject = issued.expect("token").access_token().to_string();
    token_lifetime(HOUR / 4);
    let request = crate::identity::Rfc8693Request {
        client_id,
        subject_token: subject.clone(),
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("mcp:tools:invoke".to_string()),
        resource: None,
        audience: None,
        dpop_jkt: None,
        dpop_jti: None,
    };
    let exchange = || engine.rfc8693_token_exchange(&rig.realm, &request);
    let first = exchange().expect("exchange");
    let user_sub = user.id().to_string();
    let grants = engine.list_delegation_grants(&rig.realm, &user_sub);
    let id = grants.expect("grants")[0].delegation_id.clone();
    engine
        .revoke_delegation_grant(&rig.realm, &id, &user_sub)
        .expect("revoke");

    assert!(first.expires_in < 2 * HOUR - 60);
    for at in [1, first.expires_in + 10, 2 * HOUR - 10] {
        rig.go_to(START + at);
        rig.sweep();
        let subject_lives = engine.validate_token(&rig.realm, &subject);
        subject_lives.expect("the token of the user still works");
        let again = exchange();
        assert!(
            matches!(again, Err(IdentityError::TokenExchangeRejected { .. })),
            "after {at} s: {again:?}"
        );
    }
    rig.go_to(START + 2 * HOUR + 10);
    rig.sweep();
    assert_eq!(rig.count(&rig.realm, b"dgrant:"), 0);
}

#[test]
fn a_password_link_stays_when_the_realm_cannot_be_read() {
    let rig = Rig::new();
    let three_days = RealmConfig {
        password_reset_token_ttl_micros: Some(3 * DAY * SECOND),
        ..RealmConfig::default()
    };
    let change = crate::identity::UpdateRealmRequest {
        config: Some(three_days),
        ..Default::default()
    };
    let changed = rig.engine.update_realm(&rig.realm, &change);
    changed.expect("lifetime");
    let user = create_test_user(&rig.engine, &rig.realm);
    rig.engine
        .request_password_reset(&rig.realm, user.email())
        .expect("link");
    let links = || rig.count(&rig.realm, &keys::password_reset_scan_prefix());
    assert_eq!(links(), 1);

    let system = keys::system_realm_id();
    let key = keys::encode_realm_id(&rig.realm);
    let row = rig.engine.storage.get(&system, &key).expect("read");
    rig.put(&system, &[(key.clone(), b"damaged".to_vec())]);
    rig.go_to(START + DAY);
    let mut stats = crate::identity::cleanup::CleanupStats::default();
    let now = rig.clock.now();
    rig.engine
        .sweep_password_links_and_keys(&rig.realm, now, &["password link"], &mut stats);
    assert_eq!((links(), stats.errors), (1, 1));

    rig.put(&system, &[(key, row.expect("realm"))]);
    rig.sweep();
    assert_eq!(links(), 1);
    rig.go_to(START + 3 * DAY + 10);
    rig.sweep();
    assert_eq!(links(), 0);
}

struct Transaction {
    rig: Rig,
    request: CreateTransactionTokenRequest,
}

impl Transaction {
    fn new() -> Self {
        let rig = Rig::new();
        rig.go_to(START);
        let owner = create_test_user(&rig.engine, &rig.realm);
        let request = CreateTransactionTokenRequest {
            requesting_agent_id: rig.agent(owner.id()),
            target_agent_id: rig.agent(owner.id()),
            txn_id: "order-1".to_string(),
            delegation_context: None,
        };
        Self { rig, request }
    }

    fn issue(&self) -> Result<String, IdentityError> {
        let issued = self
            .rig
            .engine
            .issue_transaction_token(&self.rig.realm, &self.request);
        issued.map(|answer| answer.token)
    }

    fn consume(&self, token: &str) -> Result<String, IdentityError> {
        let consumed = self
            .rig
            .engine
            .consume_transaction_token(&self.rig.realm, token);
        consumed.map(|claims| claims.txn)
    }

    fn assert_refused(&self, when: &str) {
        let answer = self.issue();
        assert!(
            matches!(answer, Err(IdentityError::TransactionTokenReplayed)),
            "{when}: {answer:?}"
        );
    }
}

#[test]
fn a_transaction_id_is_refused_for_24_hours_and_then_free_without_a_cleanup() {
    let t = Transaction::new();
    let first = t.issue().expect("first token");
    t.consume(&first).expect("consume");
    t.assert_refused("at once");
    t.rig.go_to(START + 60 + DAY - 1);
    t.assert_refused("a second before the end");

    t.rig.go_to(START + 60 + DAY);
    let second = t.issue().expect("the ID is free again");
    t.assert_refused("right after the second token");
    let old = t.consume(&first);
    assert!(matches!(old, Err(IdentityError::TokenExpired)), "{old:?}");
    assert_eq!(t.consume(&second).expect("consume"), "order-1");
    let again = t.consume(&second);
    assert!(
        matches!(again, Err(IdentityError::TransactionTokenReplayed)),
        "{again:?}"
    );
    t.rig.go_to(START + 2 * (60 + DAY) - 1);
    t.rig.sweep();
    t.assert_refused("the second token counts for 24 hours too");
}

#[test]
fn the_cleanup_does_not_free_a_transaction_id_early_or_revive_a_token() {
    let t = Transaction::new();
    let first = t.issue().expect("first token");
    t.consume(&first).expect("consume");
    t.rig.go_to(START + 60 + DAY - 1);
    t.rig.sweep();
    t.assert_refused("a second before the end, after a cleanup");

    t.rig.go_to(START + 60 + DAY + 3);
    t.rig.sweep();
    let row = keys::encode_txn_token_used("order-1");
    assert_eq!(t.rig.count(&t.rig.realm, &row), 0);
    let old = t.consume(&first);
    assert!(matches!(old, Err(IdentityError::TokenExpired)), "{old:?}");
    t.rig.go_to(START + 1);
    let clock_set_back = t.consume(&first);
    assert!(
        matches!(clock_set_back, Err(IdentityError::InvalidToken)),
        "{clock_set_back:?}"
    );
}

#[test]
fn a_transaction_id_with_an_unreadable_end_stays_refused() {
    let t = Transaction::new();
    let row = keys::encode_txn_token_used("order-1");
    t.rig.put(&t.rig.realm, &[(row.clone(), b"?".to_vec())]);
    t.rig.go_to(START + 400 * DAY);
    t.rig.sweep();
    t.assert_refused("unreadable");
}

#[test]
fn the_used_mark_of_the_first_release_goes_too() {
    let rig = Rig::new();
    let row = keys::encode_txn_token_used("consumed:0b1f");
    rig.put(&rig.realm, &[(row.clone(), b"1".to_vec())]);
    rig.sweep();
    assert_eq!(rig.count(&rig.realm, &row), 0);
}

#[test]
fn one_of_many_gets_a_transaction_id_that_is_free_again() {
    let t = Transaction::new();
    t.issue().expect("first token");
    t.rig.go_to(START + 60 + DAY);
    let start = std::sync::Barrier::new(8);
    let issued = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    t.issue().is_ok()
                })
            })
            .collect();
        let answers = threads.into_iter().map(|t| t.join().expect("thread"));
        answers.filter(|issued| *issued).count()
    });
    assert_eq!(issued, 1);
}

struct ReissuedDuringTheSweep {
    inner: Follower,
    row: Row,
}

impl StorageEngine for ReissuedDuringTheSweep {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        let seen = self.inner.scan(realm, start, end)?;
        if start == b"txn:used:" {
            self.inner.put(realm, &self.row.0, &self.row.1)?;
        }
        Ok(seen)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[test]
fn the_cleanup_leaves_a_transaction_id_that_was_used_again_meanwhile() {
    let rig = Rig::new();
    let (again, other) = (
        keys::encode_txn_token_used("again"),
        keys::encode_txn_token_used("other"),
    );
    let end = |secs: i64| secs.to_string().into_bytes();
    let old = end(START + 60);
    rig.put(
        &rig.realm,
        &[(again.clone(), old.clone()), (other.clone(), old)],
    );
    rig.go_to(START + 2 * DAY);
    let new = end(START + 2 * DAY + 60);
    let storage = ReissuedDuringTheSweep {
        inner: Follower(Arc::clone(&rig.engine.storage)),
        row: (again.clone(), new.clone()),
    };
    let config = CleanupConfig::default();
    let clock = rig.clock.as_ref();
    crate::identity::cleanup::sweep_expired(&rig.realm, &storage, clock, &config, &[]);

    let left = |key: &[u8]| rig.engine.storage.get(&rig.realm, key).expect("get");
    assert_eq!(left(&again), Some(new), "the new mark stays");
    assert_eq!(left(&other), None, "the rest of the batch goes");
}

#[test]
fn many_old_transaction_ids_go_in_rounds() {
    let rig = Rig::with_limit(700);
    let rows: Vec<Row> = (0..1_000)
        .map(|n| {
            (
                keys::encode_txn_token_used(&n.to_string()),
                (START + 60).to_string().into_bytes(),
            )
        })
        .collect();
    rig.put(&rig.realm, &rows);
    rig.go_to(START + 2 * DAY);
    let first = rig.sweep();
    assert_eq!(first.total_deleted(), 700);
    assert_eq!(first.unfinished, ["transaction ID"]);
    assert_eq!(rig.sweep().total_deleted(), 300);
    assert_eq!(rig.count(&rig.realm, b"txn:used:"), 0);
}
