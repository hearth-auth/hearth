use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{AgentId, ClientId, Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    AgentLoginRequest, AgentOwner, CreateAgentRequest, CreateApprovalRequestInput,
    CreateOrganizationRequest, CreateRealmRequest, CreateTransactionTokenRequest,
    CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError,
    IssueAatRequest, ListAgentsQuery, SessionContext, UpdateAgentRequest, UpdateUserRequest,
    UserStatus,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::approvals;
use hearth_test_support::hooked_storage::HookedStorage;

struct Fixture {
    storage: Arc<HookedStorage>,
    engine: Arc<EmbeddedIdentityEngine>,
    clock: Arc<FakeClock>,
    rbac: EmbeddedRbacEngine,
    realm: RealmId,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage = Arc::new(HookedStorage::new(Arc::new(
        EmbeddedStorageEngine::open(config).unwrap(),
    )));
    let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_800_000_000_000_000,
    )));
    let time = Arc::clone(&clock) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&shared), Arc::clone(&time));
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(audit) as Arc<dyn AuditEngine>;
    let rbac = || EmbeddedRbacEngine::new(Arc::clone(&shared), Arc::clone(&time));
    let for_identity = Arc::new(rbac()) as Arc<dyn RbacEngine>;
    let rbac = rbac();
    let engine =
        EmbeddedIdentityEngine::with_rbac(shared, time, config, for_identity, audit).unwrap();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "owners".into(),
            config: None,
        })
        .unwrap()
        .id()
        .clone();
    Fixture {
        storage,
        engine: Arc::new(engine),
        clock,
        rbac,
        realm,
        _dir: dir,
    }
}

fn set_status(engine: &EmbeddedIdentityEngine, realm: &RealmId, user: &UserId, to: UserStatus) {
    let request = UpdateUserRequest {
        status: Some(to),
        ..UpdateUserRequest::default()
    };
    engine.update_user(realm, user, &request).unwrap();
}

fn give(engine: &EmbeddedIdentityEngine, realm: &RealmId, agent: &AgentId, owner: &UserId) {
    let request = UpdateAgentRequest {
        owner: Some(AgentOwner::User(owner.clone())),
        ..UpdateAgentRequest::default()
    };
    engine.update_agent(realm, agent, &request, None).unwrap();
}

impl Fixture {
    fn user(&self) -> UserId {
        let request = CreateUserRequest {
            email: format!("{}@example.com", uuid::Uuid::new_v4()),
            display_name: "Owner".into(),
            ..CreateUserRequest::default()
        };
        let user = self.engine.create_user(&self.realm, &request).unwrap();
        user.id().clone()
    }

    fn agent(&self, owner: AgentOwner) -> AgentId {
        let request = CreateAgentRequest {
            display_name: "Agent".into(),
            description: None,
            owner,
            capabilities: vec![],
            max_delegation_depth: 2,
            endpoint_url: None,
        };
        let login = AgentLoginRequest::default();
        self.engine
            .create_agent_with_login(&self.realm, &request, &login, None)
            .unwrap()
            .agent
            .id()
            .clone()
    }

    fn aat(&self, agent: &AgentId) -> Result<String, IdentityError> {
        let request = IssueAatRequest {
            agent_id: agent.clone(),
            aud: None,
            tools: vec![],
            scope: vec![],
            expires_in_secs: None,
        };
        self.engine.issue_aat(&self.realm, &request).map(|t| t.aat)
    }

    fn accepts_aat(&self, aat: &str) -> bool {
        self.engine.validate_aat(&self.realm, aat, None).is_ok()
    }

    fn exists(&self, agent: &AgentId) -> bool {
        let found = self.engine.get_agent(&self.realm, agent).unwrap();
        found.is_some()
    }
}

#[test]
fn an_agent_that_moves_while_its_old_owner_is_deleted_stays() {
    for at_the_write in [false, true] {
        let f = fixture();
        let (old, new) = (f.user(), f.user());
        let agent = f.agent(AgentOwner::User(old.clone()));
        let (engine, realm) = (Arc::clone(&f.engine), f.realm.clone());
        let (moving, to) = (agent.clone(), new.clone());
        let act = move || give(&engine, &realm, &moving, &to);
        let row = format!("agt:id:{}", agent.as_uuid());
        if at_the_write {
            f.storage.before_next_write(&row, act);
        } else {
            f.storage.after_next_read(&row, act);
        }
        f.engine.delete_user(&f.realm, &old).unwrap();
        f.storage.assert_hook_ran();

        assert!(f.exists(&agent), "at the write: {at_the_write}");
        let login = ClientId::new(*agent.as_uuid());
        let login = f.engine.get_client(&f.realm, &login).unwrap();
        assert!(login.is_some(), "the login is gone");
        let query = ListAgentsQuery {
            owner_id: Some(AgentOwner::User(new)),
            ..ListAgentsQuery::default()
        };
        let listed = f.engine.list_agents(&f.realm, &query, None, 10).unwrap();
        assert_eq!(listed.items.len(), 1);
    }
}

#[test]
fn an_agent_deleted_in_the_middle_does_not_stop_the_disabling() {
    for delete_owner in [false, true] {
        let f = fixture();
        let owner = f.user();
        let agents = [0, 1].map(|_| f.agent(AgentOwner::User(owner.clone())));
        let session = f
            .engine
            .create_session(&f.realm, &owner, &SessionContext::default())
            .unwrap();
        let tokens = f
            .engine
            .issue_tokens(&f.realm, &owner, session.id())
            .unwrap();
        let accepted = |token: &str| f.engine.validate_token(&f.realm, token).is_ok();
        assert!(accepted(tokens.access_token()), "control");
        let aats = agents.each_ref().map(|agent| f.aat(agent).unwrap());

        for agent in &agents[..1] {
            let (engine, realm, gone) = (Arc::clone(&f.engine), f.realm.clone(), agent.clone());
            let row = format!("agt:id:{}", agent.as_uuid());
            f.storage.after_next_read(&row, move || {
                engine.delete_agent(&realm, &gone, None).unwrap();
            });
        }
        if delete_owner {
            f.engine.delete_user(&f.realm, &owner).unwrap();
            assert!(!f.exists(&agents[1]));
        } else {
            set_status(&f.engine, &f.realm, &owner, UserStatus::Disabled);
        }
        f.storage.assert_hook_ran();
        assert!(!accepted(tokens.access_token()), "the owner's own token");
        assert!(aats.iter().all(|aat| !f.accepts_aat(aat)));
    }
}

#[test]
fn an_agent_given_to_a_user_who_is_disabled_at_that_moment_is_cut_off() {
    let f = fixture();
    let (old, new) = (f.user(), f.user());
    let agent = f.agent(AgentOwner::User(old));
    let aat = f.aat(&agent).unwrap();
    assert!(f.accepts_aat(&aat), "control");
    let (engine, realm, stopped) = (Arc::clone(&f.engine), f.realm.clone(), new.clone());
    f.storage.before_next_write("agt:id:", move || {
        set_status(&engine, &realm, &stopped, UserStatus::Disabled);
    });
    give(&f.engine, &f.realm, &agent, &new);
    f.storage.assert_hook_ran();
    set_status(&f.engine, &f.realm, &new, UserStatus::Active);
    assert!(!f.accepts_aat(&aat), "the old token works again");
}

#[test]
fn an_agent_of_a_disabled_owner_gets_nothing_after_the_cut_off_either() {
    let f = fixture();
    let owner = f.user();
    let agent = f.agent(AgentOwner::User(owner.clone()));
    let other = f.agent(AgentOwner::User(f.user()));
    let permission = "tool.mail.invoke_with_approval";
    let person = approvals::user_with(&*f.engine, &f.rbac, &f.realm, permission);
    let ask = || {
        let input = CreateApprovalRequestInput {
            call: approvals::call("mail"),
            context: None,
            expires_in_secs: None,
        };
        let claims = approvals::delegated_claims(&f.realm, &person, &agent, permission);
        f.engine.create_approval_request(&f.realm, &claims, &input)
    };
    let transaction = |from: &AgentId, to: &AgentId| {
        let request = CreateTransactionTokenRequest {
            txn_id: uuid::Uuid::new_v4().to_string(),
            requesting_agent_id: from.clone(),
            target_agent_id: to.clone(),
            delegation_context: None,
        };
        f.engine.issue_transaction_token(&f.realm, &request)
    };
    let everything = || {
        [
            f.aat(&agent).map(drop),
            ask().map(drop),
            transaction(&agent, &other).map(drop),
            transaction(&other, &agent).map(drop),
        ]
    };
    assert!(everything().iter().all(Result::is_ok), "control");
    set_status(&f.engine, &f.realm, &owner, UserStatus::Disabled);
    f.clock.advance(61_000_000);
    for (n, answer) in everything().iter().enumerate() {
        assert!(
            matches!(answer, Err(IdentityError::AgentOwnerInactive)),
            "{n}: {answer:?}"
        );
    }
}

#[test]
fn deleting_an_organization_deletes_its_agents() {
    let f = fixture();
    let request = CreateOrganizationRequest {
        name: "Org".into(),
        slug: "org".into(),
        ..CreateOrganizationRequest::default()
    };
    let org = f.engine.create_organization(&f.realm, &request).unwrap();
    let agent = f.agent(AgentOwner::Organization(org.id().clone()));
    let aat = f.aat(&agent).unwrap();
    f.engine.delete_organization(&f.realm, org.id()).unwrap();
    assert!(!f.exists(&agent));
    assert!(!f.accepts_aat(&aat));
}

#[test]
fn a_revoked_agent_keeps_its_owner() {
    let f = fixture();
    let owner = AgentOwner::User(f.user());
    let agent = f.agent(owner.clone());
    f.engine.revoke_agent(&f.realm, &agent, None).unwrap();
    let request = UpdateAgentRequest {
        owner: Some(AgentOwner::User(f.user())),
        ..UpdateAgentRequest::default()
    };
    let moved = f.engine.update_agent(&f.realm, &agent, &request, None);
    assert!(matches!(moved, Err(IdentityError::AgentRevoked)));
    let found = f.engine.get_agent(&f.realm, &agent).unwrap().unwrap();
    assert_eq!(*found.owner(), owner);
}
