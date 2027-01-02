use super::*;

use crate::identity::tokens::issued_client_id;
use crate::identity::{
    ApplicationStatus, ApprovalDecider, ApprovalRequest, ClientTrustLevel, ConsentGrant,
    ConsentKey, ConsentSurface, CreateApprovalRequestInput, TokenIssuanceContext, ToolCaller,
    UpdateClientRequest,
};

const DEPLOY: &str = "tool.deploy.invoke_with_approval";
const SCOPE: &str = "deploy";
const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const DAY: i64 = 24 * 60 * MINUTE;

struct World {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    realm: RealmId,
    user: UserId,
}

impl World {
    fn new() -> Self {
        let (dir, engine, clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = deployer(&engine, &realm);
        let scope = crate::rbac::ScopeSpec {
            name: SCOPE.to_string(),
            permissions: Some(vec![DEPLOY.to_string()]),
        };
        engine
            .rbac
            .reconcile_scopes(&realm, &[scope])
            .expect("scope");
        Self {
            _dir: dir,
            engine,
            clock,
            realm,
            user,
        }
    }

    fn app(&self, trust_level: ClientTrustLevel) -> ClientId {
        let request = RegisterClientRequest {
            client_name: format!("app-{}", uuid::Uuid::new_v4()),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            declared_scopes: vec![SCOPE.to_string()],
            trust_level,
            ..RegisterClientRequest::default()
        };
        let app = self.engine.register_client(&self.realm, &request);
        let app = app.expect("app").client_id().clone();
        let consent = ConsentGrant {
            key: ConsentKey {
                user_id: self.user.clone(),
                client_id: app.clone(),
                org_id: None,
                resource: None,
            },
            scopes: vec![SCOPE.to_string()],
            via: ConsentSurface::Web,
        };
        self.engine
            .grant_consent(&self.realm, &consent)
            .expect("consent");
        app
    }

    fn token(&self, app: &ClientId) -> TokenClaims {
        let session = self
            .engine
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .expect("sign in");
        let context = TokenIssuanceContext {
            client_id: Some(app.clone()),
            granted_scopes: BTreeSet::from([SCOPE.to_string()]),
            ..TokenIssuanceContext::default()
        };
        let pair = self
            .engine
            .issue_tokens_with_context(&self.realm, &self.user, session.id(), &context)
            .expect("tokens");
        tokens::decode_claims_unverified(pair.access_token()).expect("decode")
    }

    fn ask(&self, token: &TokenClaims) -> Result<ApprovalRequest, IdentityError> {
        let input = CreateApprovalRequestInput {
            call: deploy_call(),
            context: None,
            expires_in_secs: None,
        };
        self.engine
            .create_approval_request(&self.realm, token, &input)
    }

    fn approved(&self, app: &ClientId) -> (TokenClaims, String) {
        let token = self.token(app);
        let id = self.ask(&token).expect("ask").request_id;
        let user = ApprovalDecider::User(self.user.clone());
        self.engine
            .approve_approval_request(&self.realm, &id, &user, None)
            .expect("approve");
        let (_, capability) = self
            .engine
            .get_approval_request_of_app(&self.realm, &token, &id)
            .expect("request");
        (token, capability.expect("capability").token)
    }

    fn turn(&self, app: &ClientId, status: ApplicationStatus) {
        let request = UpdateClientRequest {
            status: Some(status),
            ..UpdateClientRequest::default()
        };
        self.engine
            .update_client(&self.realm, app, &request)
            .expect("status");
    }

    fn asks_kept(&self, app: &ClientId) -> bool {
        let key = keys::encode_approvals_asked(&self.user, app);
        let row = self.engine.storage.get(&self.realm, &key);
        row.expect("read").is_some()
    }

    fn sweep(&self) -> u64 {
        self.engine
            .sweep_approval_requests(&self.realm)
            .expect("sweep")
    }

    fn listed(&self) -> Vec<String> {
        let page = self
            .engine
            .list_approval_requests(&self.realm, Some(&self.user), None, None, 10)
            .expect("list");
        page.items.into_iter().map(|r| r.request_id).collect()
    }
}

#[test]
fn an_outside_app_asks_a_user_a_hundred_times_a_day() {
    let w = World::new();
    let app = w.app(ClientTrustLevel::ThirdParty);
    let token = w.token(&app);
    for _ in 0..100 {
        w.ask(&token).expect("one of the hundred");
    }
    let limited = || matches!(w.ask(&token), Err(IdentityError::RateLimited));
    assert!(limited());

    w.clock.advance(DAY - 1);
    w.sweep();
    assert!(w.asks_kept(&app));
    assert!(limited(), "the last moment of the day");

    w.clock.advance(1);
    w.ask(&token).expect("the next day");

    w.clock.advance(DAY);
    w.sweep();
    assert!(!w.asks_kept(&app));
}

#[test]
fn a_user_gets_one_notice_in_five_minutes() {
    let w = World::new();
    let claim = || {
        w.engine
            .claim_approval_notice(&w.realm, &w.user)
            .expect("claim")
    };
    assert!(claim());
    w.clock.advance(5 * MINUTE - 1);
    assert!(!claim());
    assert_eq!(w.sweep(), 0);
    assert!(!claim(), "the sweep keeps a notice that still counts");

    w.clock.advance(1);
    assert!(claim());
    w.clock.advance(5 * MINUTE);
    assert_eq!(w.sweep(), 1);
}

#[test]
fn a_list_of_a_user_holds_requests_from_before_the_index() {
    let w = World::new();
    let token = w.token(&w.app(ClientTrustLevel::ThirdParty));
    let id = w.ask(&token).expect("ask").request_id;
    let of_user = keys::encode_approval_request_of_user(&w.user, &id);
    w.engine
        .storage
        .delete(&w.realm, &of_user)
        .expect("a request of an older version");
    assert_eq!(w.listed(), [id.as_str()]);
    w.sweep();
    assert_eq!(w.listed(), [id.as_str()]);

    w.engine
        .storage
        .delete(&w.realm, &of_user)
        .expect("remove the index row");
    assert!(w.listed().is_empty(), "the list reads the index now");
    w.sweep();
    assert!(w.listed().is_empty(), "the index is built once");
}

#[test]
fn who_calls_a_tool_depends_on_who_holds_the_token() {
    let w = World::new();
    let caller =
        |claims: &TokenClaims| w.engine.tool_caller(&w.realm, claims).expect("tool caller");
    let own = w.app(ClientTrustLevel::FirstParty);
    let outside = w.app(ClientTrustLevel::ThirdParty);
    let given_to = |app: &ClientId| w.token(app);
    assert_eq!(
        caller(&given_to(&outside)),
        Some(ToolCaller::App(outside.clone()))
    );
    assert_eq!(caller(&given_to(&own)), None, "an app of the realm itself");

    let delegated_to = |app: &ClientId| TokenClaims {
        act: Some(crate::identity::tokens::ActClaim {
            sub: format!("client_{}", issued_client_id(app)),
            act: None,
        }),
        ..given_to(app)
    };
    for app in [&own, &outside] {
        assert_eq!(
            caller(&delegated_to(app)),
            Some(ToolCaller::App(app.clone()))
        );
    }

    let token = given_to(&outside);
    w.turn(&outside, ApplicationStatus::Archived);
    assert_eq!(caller(&token), None, "an app that is switched off");
}

#[test]
fn an_app_reads_only_its_own_requests() {
    let w = World::new();
    let [asking, other] = [(); 2].map(|()| w.token(&w.app(ClientTrustLevel::ThirdParty)));
    let id = w.ask(&asking).expect("ask").request_id;
    let read = |claims: &TokenClaims| {
        w.engine
            .get_approval_request_of_app(&w.realm, claims, &id)
            .map(|(record, _)| record.request_id)
    };
    assert_eq!(read(&asking).expect("its own"), id);
    let refused = read(&other);
    assert!(
        matches!(refused, Err(IdentityError::ApprovalRequestNotFound)),
        "{refused:?}"
    );
}

#[test]
fn the_record_of_an_approved_call_names_the_app_and_the_user() {
    let w = World::new();
    let app = w.app(ClientTrustLevel::ThirdParty);
    let (token, capability) = w.approved(&app);
    w.engine
        .authorize_approved_call(&w.realm, &token, &capability, &deploy_call())
        .expect("call");

    let query = crate::audit::AuditQuery {
        realm_id: w.realm.clone(),
        start_time: None,
        end_time: None,
        actor: None,
        action: Some(crate::audit::AuditAction::AgentToolInvocation),
        limit: None,
        agent_id: None,
        tool: None,
    };
    let events = w.engine.audit.query(&query).expect("audit");
    assert_eq!(events.len(), 1);
    let about = serde_json::to_value(&events[0].metadata).expect("metadata");
    assert_eq!(
        about["actor"],
        crate::core::TokenSubject::Client(app).to_string()
    );
    assert_eq!(about["on_behalf_of"], w.user.to_string());
}

#[test]
fn an_approval_from_before_an_app_was_switched_off_opens_nothing() {
    for switched_off in [false, true] {
        let w = World::new();
        let app = w.app(ClientTrustLevel::ThirdParty);
        let (token, capability) = w.approved(&app);
        let token = if switched_off {
            for status in [ApplicationStatus::Archived, ApplicationStatus::Active] {
                w.turn(&app, status);
            }
            w.clock.advance(MINUTE);
            w.token(&app)
        } else {
            token
        };
        let called =
            w.engine
                .authorize_approved_call(&w.realm, &token, &capability, &deploy_call());
        assert_eq!(called.is_ok(), !switched_off, "{called:?}");
    }
}
