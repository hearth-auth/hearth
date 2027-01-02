use super::*;

use crate::audit::{Actor, CreateAuditEvent};
use crate::cluster::test_fs::TestFs;
use crate::cluster::{ClusterEngine, ClusterStorageAdapter};
use crate::core::{AgentId, IdpId, InvitationId};
use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use crate::identity::oidc::TokenRevocationRequest;
use crate::identity::{
    AgentOwner, ApplicationStatus, CreateAgentRequest, CreateCrossRealmPolicyRequest,
    CreateInvitationRequest, IssueAatRequest, RegisterProtectedResourceRequest,
    UpdateAgentLoginRequest, UpdateClientRequest, UpdateScimUserRequest,
};
use crate::rbac::{
    AccessRemoval, AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupId, GroupMember,
    Permission, RoleId, RoleScopeKind, Scope, Subject, UpdateRoleRequest,
};
use crate::storage::{RetryClass, StorageError};

const ALMOST_FULL: u64 = 52 << 20;
const A_QUARTER_OF_THE_RESERVE_GONE: u64 = 50 << 20;
const PASSKEY: &[u8] = b"key";

struct World {
    _dir: tempfile::TempDir,
    fs: Arc<TestFs>,
    storage: Arc<dyn StorageEngine>,
    clock: Arc<FakeClock>,
    audit: Arc<dyn AuditEngine>,
    engine: EmbeddedIdentityEngine,
    realm: RealmId,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let fs = TestFs::new();
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let mut config = StorageConfig::dev(dir.path().to_path_buf());
        config.clock = Arc::clone(&clock) as Arc<dyn Clock>;
        let store = EmbeddedStorageEngine::open_with_fs(config, Arc::clone(&fs) as _);
        let single = ClusterEngine::single_node(Arc::new(store.expect("open")));
        let storage =
            Arc::new(ClusterStorageAdapter::new(Arc::new(single))) as Arc<dyn StorageEngine>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )) as Arc<dyn AuditEngine>;
        let engine = EmbeddedIdentityEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&audit),
        )
        .expect("engine")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        let realm = create_test_realm(&engine);
        Self {
            _dir: dir,
            fs,
            storage,
            clock,
            audit,
            engine,
            realm,
        }
    }

    fn set_free_space(&self, bytes: u64) {
        self.fs.set_space(bytes);
        self.clock.advance(1_000_000);
    }

    fn user(&self) -> UserId {
        create_test_user(&self.engine, &self.realm).id().clone()
    }

    fn session(&self, user: &UserId) -> SessionId {
        self.engine
            .create_session(&self.realm, user, &SessionContext::default())
            .expect("session")
            .id()
            .clone()
    }

    fn passkey(&self) -> UserId {
        let user = self.user();
        let password = CleartextPassword::from_string("a long enough password 1".to_string());
        self.engine
            .set_password(&self.realm, &user, &password)
            .expect("password");
        let id = URL_SAFE_NO_PAD.encode(PASSKEY);
        let row = crate::identity::webauthn::StoredWebAuthnCredential {
            credential_id_b64: id.clone(),
            cose_public_key_b64: String::new(),
            algorithm: -8,
            sign_count: 0,
            discoverable: false,
            rp_id: "example.com".to_string(),
            created_at: 0,
            name: None,
        };
        let row = serde_json::to_vec(&row).expect("passkey");
        self.storage
            .put(
                &self.realm,
                &keys::encode_webauthn_credential(&user, &id),
                &row,
            )
            .expect("passkey row");
        user
    }

    fn agent(&self) -> AgentId {
        let request = CreateAgentRequest {
            display_name: "agent".to_string(),
            description: None,
            owner: AgentOwner::User(self.user()),
            capabilities: Vec::new(),
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        self.engine
            .create_agent(&self.realm, &request, None)
            .expect("agent")
            .id()
            .clone()
    }

    fn own_token(&self, agent: &AgentId) -> std::sync::Arc<crate::identity::TokenClaims> {
        let login = self.engine.issue_agent_secret(&self.realm, agent, None);
        let (login, secret) = login.expect("login");
        let request = crate::identity::ClientCredentialsRequest {
            client_id: login.client_id().clone(),
            client_secret: Some(secret.expose().to_string()),
            scope: None,
            resource: None,
            dpop_jkt: None,
            client_assertion: None,
            client_assertion_type: None,
        };
        let token = self.engine.client_credentials_token(&self.realm, &request);
        self.engine
            .validate_token(&self.realm, token.expect("token").access_token())
            .expect("claims")
    }

    fn organization(&self) -> OrganizationId {
        let name = format!("org-{}", uuid::Uuid::new_v4());
        self.engine
            .create_organization(
                &self.realm,
                &CreateOrganizationRequest {
                    name: name.clone(),
                    slug: name,
                    ..CreateOrganizationRequest::default()
                },
            )
            .expect("organization")
            .id()
            .clone()
    }

    fn member(&self) -> (OrganizationId, UserId) {
        let (org, user) = (self.organization(), self.user());
        self.engine
            .add_member(&self.realm, &org, &user, OrganizationRole::Member)
            .expect("member");
        (org, user)
    }

    fn invitation(&self) -> InvitationId {
        let (org, member) = self.member();
        let request = CreateInvitationRequest {
            org_id: org,
            email: "new@example.com".to_string(),
            role: OrganizationRole::Member,
            invited_by: member,
        };
        let (invitation, _) = self
            .engine
            .create_invitation(&self.realm, &request)
            .expect("invitation");
        invitation.id().clone()
    }

    fn linked(&self) -> (UserId, IdpId) {
        let idp = IdpId::generate();
        let config = IdpConfig {
            id: idp.clone(),
            realm_id: self.realm.clone(),
            name: format!("idp-{}", uuid::Uuid::new_v4()),
            kind: IdpKind::Oidc,
            display_name: "Upstream".to_string(),
            issuer: "https://idp.example".to_string(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: Vec::new(),
            client_id: "client".to_string(),
            client_secret: FederationSecret::new("secret".to_string()),
            claim_mappings: BTreeMap::new(),
            leeway_seconds: 60,
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            allow_new_users: false,
            apple: None,
            disabled: false,
            created_at: self.clock.now(),
            updated_at: self.clock.now(),
        };
        self.engine.register_idp(&config).expect("provider");
        let user = self.passkey();
        self.engine
            .link_external_identity(&self.realm, &user, &idp, "https://idp.example", "subject")
            .expect("link");
        (user, idp)
    }

    fn consented(&self) -> (UserId, ClientId) {
        let user = create_test_user(&self.engine, &self.realm);
        let client = register_test_client(&self.engine, &self.realm);
        grant_openid_consent(&self.engine, &self.realm, &user, &client);
        (user.id().clone(), client.client_id().clone())
    }

    fn tokens(&self) -> TokenPair {
        let user = self.user();
        let session = self.session(&user);
        self.engine
            .issue_tokens(&self.realm, &user, &session)
            .expect("tokens")
    }

    fn delegated(&self) -> (UserId, ClientId, String) {
        let user = self.user();
        let session = self.session(&user);
        let client = self.engine.register_client(
            &self.realm,
            &RegisterClientRequest {
                client_name: "exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("an exchanger secret 1!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        );
        let client = client.expect("client").client_id().clone();
        let context = crate::identity::TokenIssuanceContext {
            client_id: Some(client.clone()),
            granted_scopes: BTreeSet::from(["openid".to_string()]),
            ..Default::default()
        };
        let subject = self
            .engine
            .issue_tokens_with_context(&self.realm, &user, &session, &context)
            .expect("tokens");
        let request = crate::identity::Rfc8693Request {
            client_id: client.clone(),
            subject_token: subject.access_token().to_string(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: Some("openid".to_string()),
            resource: None,
            audience: None,
            dpop_jti: None,
            dpop_jkt: None,
        };
        self.engine
            .rfc8693_token_exchange(&self.realm, &request)
            .expect("exchange");
        let grants = self
            .engine
            .list_delegation_grants(&self.realm, &user.to_string())
            .expect("grants");
        (user, client, grants[0].delegation_id.clone())
    }

    fn role(&self) -> RoleId {
        let request = CreateRoleRequest {
            name: format!("role-{}", uuid::Uuid::new_v4()),
            description: None,
            permissions: Vec::new(),
            parent_roles: Vec::new(),
            scope_kind: RoleScopeKind::Any,
        };
        self.engine
            .rbac
            .create_role(&self.realm, &request)
            .expect("role")
            .id
    }

    fn group(&self) -> (GroupId, GroupMember) {
        let request = CreateGroupRequest {
            name: "Group".to_string(),
            slug: format!("group-{}", uuid::Uuid::new_v4()),
            description: None,
        };
        let group = self.engine.rbac.create_group(&self.realm, &request);
        let (group, member) = (group.expect("group").id, GroupMember::User(self.user()));
        self.engine
            .rbac
            .add_group_member(&self.realm, &group, &member)
            .expect("member");
        (group, member)
    }
}

type Removal<'w> = (&'static str, Box<dyn FnOnce() -> Result<(), String> + 'w>);

fn removal<'w, T, E: std::fmt::Debug>(
    name: &'static str,
    call: impl FnOnce() -> Result<T, E> + 'w,
) -> Removal<'w> {
    let call = move || call().map(|_| ()).map_err(|e| format!("{e:?}"));
    (name, Box::new(call))
}

fn session_and_user_removals(w: &World) -> Vec<Removal<'_>> {
    let (engine, realm) = (&w.engine, &w.realm);
    let ctx = || crate::audit::AuditContext {
        actor: Actor::System,
        metadata: None,
    };
    let disable = || UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    let users: Vec<UserId> = (0..8).map(|_| w.user()).collect();
    let sessions: Vec<SessionId> = users.iter().map(|user| w.session(user)).collect();
    let (access, refresh) = (w.tokens(), w.tokens());
    let revocation = |token: &str| TokenRevocationRequest {
        token: token.to_string(),
        token_type_hint: None,
        revoking_client_id: None,
    };
    let access = revocation(access.access_token());
    let refresh = revocation(refresh.refresh_token());
    let (admin_removes, user_removes) = (w.passkey(), w.passkey());
    let second_factor = w.user();
    enrol_totp(engine, &w.clock, realm, &second_factor);
    let (linked, idp) = w.linked();
    let [session_owner, disabled, disabled_by_admin, deleted, deleted_by_admin, bulk, by_scim, leaving] =
        <[UserId; 8]>::try_from(users).expect("eight users");
    let waiting = w.user();
    w.session(&waiting);
    let session = sessions[0].clone();
    vec![
        removal("revoke_session", move || {
            engine.revoke_session(realm, &session)
        }),
        removal("sign_out", {
            let session = w.session(&leaving);
            move || engine.sign_out(realm, &session)
        }),
        removal("initiate_logout", {
            let session = w.session(&session_owner);
            move || {
                let request = crate::identity::oidc::RpLogoutRequest {
                    id_token_hint: None,
                    session_id: Some(session),
                    post_logout_redirect_uri: None,
                    client_id: None,
                    state: None,
                };
                engine.initiate_logout(realm, &request)
            }
        }),
        removal("revoke_all_user_sessions", {
            let _more = w.session(&session_owner);
            move || engine.revoke_all_user_sessions(realm, &session_owner, None)
        }),
        removal("revoke_token", move || engine.revoke_token(realm, &access)),
        removal("revoke_token", move || engine.revoke_token(realm, &refresh)),
        removal("update_user", move || {
            engine.update_user(realm, &disabled, &disable())
        }),
        removal("update_user", move || {
            let request = UpdateUserRequest {
                status: Some(UserStatus::PendingVerification),
                ..UpdateUserRequest::default()
            };
            engine.update_user(realm, &waiting, &request)
        }),
        removal("update_user_attributed", move || {
            engine.update_user_attributed(realm, &disabled_by_admin, &disable(), &ctx())
        }),
        removal("update_scim_user", move || {
            let request = UpdateScimUserRequest {
                user: disable(),
                ..UpdateScimUserRequest::default()
            };
            engine.update_scim_user(realm, &by_scim, &request, None)
        }),
        removal("delete_user", move || engine.delete_user(realm, &deleted)),
        removal("delete_user_attributed", move || {
            engine.delete_user_attributed(realm, &deleted_by_admin, &ctx())
        }),
        removal("bulk_disable_users", move || {
            let results = engine
                .bulk_disable_users(realm, &[bulk])
                .map_err(|e| e.to_string())?;
            results.into_iter().try_for_each(|r| r.result)
        }),
        removal("revoke_webauthn_credential", move || {
            engine.revoke_webauthn_credential(realm, &admin_removes, PASSKEY)
        }),
        removal("remove_own_passkey", move || {
            engine.remove_own_passkey(realm, &user_removes, PASSKEY)
        }),
        removal("disable_mfa", move || {
            engine.disable_mfa(realm, &second_factor)
        }),
        removal("unlink_external_identity", {
            let idp = idp.clone();
            move || engine.unlink_external_identity(realm, &linked, &idp)
        }),
        removal("disable_idp", move || engine.disable_idp(realm, &idp)),
    ]
}

fn client_and_agent_removals(w: &World) -> Vec<Removal<'_>> {
    let (engine, realm) = (&w.engine, &w.realm);
    let (consented, consented_client) = w.consented();
    let (all_consents, deleted_client) = w.consented();
    let (delegator, _, delegation) = w.delegated();
    let (delegating, actor, _) = w.delegated();
    let (suspended, revoked, deleted, with_key) = (w.agent(), w.agent(), w.agent(), w.agent());
    let issued = IssueAatRequest {
        agent_id: with_key.clone(),
        tools: Vec::new(),
        scope: vec!["a".to_string()],
        aud: None,
        expires_in_secs: Some(600),
    };
    let aat = engine.issue_aat(realm, &issued).expect("aat").aat;
    let jti = engine.validate_aat(realm, &aat, None).expect("valid").jti;
    let aat = engine.issue_aat(realm, &issued).expect("aat").aat;
    let own_jti = engine.validate_aat(realm, &aat, None).expect("valid").jti;
    let own_token = w.own_token(&with_key);
    let resource = RegisterProtectedResourceRequest {
        resource_uri: "https://mcp.example.com".to_string(),
        display_name: "MCP".to_string(),
        scopes: Vec::new(),
        required_claims: Vec::new(),
        introspection_client_id: None,
    };
    let resource = engine
        .register_protected_resource(realm, &resource)
        .expect("resource")
        .id;
    let policy = CreateCrossRealmPolicyRequest {
        source_realm_id: RealmId::system(),
        allowed_capabilities: vec!["a".to_string()],
        expires_in_secs: None,
    };
    let policy = engine
        .create_cross_realm_policy(realm, &policy)
        .expect("policy")
        .policy_id;
    vec![
        removal("revoke_consent", move || {
            engine.revoke_consent(realm, &consented, &consented_client, &Actor::System)
        }),
        removal("revoke_all_consents_for_user", move || {
            engine.revoke_all_consents_for_user(realm, &all_consents)
        }),
        removal("delete_client", move || {
            engine.delete_client(realm, &deleted_client)
        }),
        removal("revoke_delegation_grant", move || {
            engine.revoke_delegation_grant(realm, &delegation, &delegator.to_string())
        }),
        removal("revoke_delegations_of_actor", move || {
            engine.revoke_delegations_of_actor(realm, &delegating, &actor)
        }),
        removal("suspend_agent", move || {
            engine.suspend_agent(realm, &suspended, None)
        }),
        removal("revoke_agent", move || {
            engine.revoke_agent(realm, &revoked, None)
        }),
        removal("delete_agent", move || {
            engine.delete_agent(realm, &deleted, None)
        }),
        removal("revoke_aat", move || engine.revoke_aat(realm, &jti)),
        removal("revoke_own_aat", move || {
            engine
                .revoke_own_aat(realm, &own_token, &own_jti)
                .map(|ended| assert!(ended, "the agent's own token"))
        }),
        removal("delete_protected_resource", move || {
            engine.delete_protected_resource(realm, &resource)
        }),
        removal("delete_cross_realm_policy", move || {
            engine.delete_cross_realm_policy(realm, &policy)
        }),
    ]
}

fn removals_in_a_turn_or_of_a_copy(w: &World) -> Vec<Removal<'_>> {
    let (engine, realm) = (&w.engine, &w.realm);
    let disable = UpdateUserRequest {
        status: Some(UserStatus::Disabled),
        ..UpdateUserRequest::default()
    };
    vec![
        removal("require_new_sign_in", {
            let session = w.session(&w.user());
            move || engine.require_new_sign_in(realm, &session)
        }),
        removal("update_user_in_turn", {
            let administrator = w.user();
            move || {
                let turn = engine.rbac.operator_turn(realm).expect("turn");
                engine.update_user_in_turn(realm, &administrator, &disable, None, Some(&turn))
            }
        }),
        removal("delete_user_in_turn", {
            let administrator = w.user();
            move || {
                let turn = engine.rbac.operator_turn(realm).expect("turn");
                engine.delete_user_in_turn(realm, &administrator, None, Some(&turn))
            }
        }),
        removal("remove_moved_user", {
            let moved = w.user();
            move || engine.remove_moved_user(realm, &moved)
        }),
        removal("remove_unfinished_copy", {
            let copy = w.user();
            move || engine.remove_unfinished_copy(realm, &copy)
        }),
    ]
}

fn updates_that_take_away(w: &World) -> Vec<Removal<'_>> {
    let (engine, realm) = (&w.engine, &w.realm);
    vec![
        removal("update_client", {
            let (_, archived) = w.consented();
            let request = UpdateClientRequest {
                status: Some(ApplicationStatus::Archived),
                ..UpdateClientRequest::default()
            };
            move || engine.update_client(realm, &archived, &request)
        }),
        removal("update_client", {
            let (_, client) = w.consented();
            let exchangers = |clients: &[&ClientId]| UpdateClientRequest {
                token_exchange_clients: Some(clients.iter().copied().cloned().collect()),
                ..UpdateClientRequest::default()
            };
            let two = exchangers(&[&ClientId::generate(), &client]);
            engine
                .update_client(realm, &client, &two)
                .expect("exchange clients");
            move || engine.update_client(realm, &client, &exchangers(&[&client]))
        }),
        removal("update_client", {
            let (_, client) = w.consented();
            let scopes = |names: &[&str]| UpdateClientRequest {
                declared_scopes: Some(names.iter().map(ToString::to_string).collect()),
                ..UpdateClientRequest::default()
            };
            engine
                .update_client(realm, &client, &scopes(&["openid", "email"]))
                .expect("scopes");
            move || engine.update_client(realm, &client, &scopes(&["openid"]))
        }),
        removal("update_agent_login", {
            let agent = w.agent();
            engine
                .issue_agent_secret(realm, &agent, None)
                .expect("login");
            let exchangers = |clients: Vec<ClientId>| UpdateAgentLoginRequest {
                token_exchange_clients: Some(clients),
                ..UpdateAgentLoginRequest::default()
            };
            engine
                .update_agent_login(realm, &agent, &exchangers(vec![ClientId::generate()]), None)
                .expect("exchange clients");
            move || engine.update_agent_login(realm, &agent, &exchangers(Vec::new()), None)
        }),
        removal("remove_client_for_import", {
            let (_, client) = w.consented();
            move || engine.remove_client_for_import(realm, &client)
        }),
    ]
}

fn organization_and_realm_removals(w: &World) -> Vec<Removal<'_>> {
    let (engine, realm) = (&w.engine, &w.realm);
    let (org, member) = w.member();
    let (deleted_org, _) = w.member();
    let invitation = w.invitation();
    let hook = crate::identity::CreateWebhookRequest {
        url: "https://hooks.example.com/in".to_string(),
        secret: Some("a webhook secret that is long".to_string()),
        events: Vec::new(),
        enabled: true,
    };
    let hook = engine
        .create_webhook(realm, &hook)
        .expect("webhook")
        .id()
        .clone();
    let (suspended, archived, deleted) = (
        create_test_realm(engine),
        create_test_realm(engine),
        create_test_realm(engine),
    );
    archive_test_realm(engine, &deleted);
    vec![
        removal("remove_member", move || {
            engine.remove_member(realm, &org, &member)
        }),
        removal("delete_organization", move || {
            engine.delete_organization(realm, &deleted_org)
        }),
        removal("revoke_invitation", move || {
            engine.revoke_invitation(realm, &invitation)
        }),
        removal("delete_webhook", move || {
            engine.delete_webhook(realm, &hook)
        }),
        removal("set_realm_suspended", move || {
            let ctx = crate::audit::AuditContext {
                actor: Actor::System,
                metadata: None,
            };
            engine.set_realm_suspended(&suspended, true, &ctx)
        }),
        removal("update_realm", move || {
            let request = UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..UpdateRealmRequest::default()
            };
            engine.update_realm(&archived, &request)
        }),
        removal("delete_realm", move || engine.delete_realm(&deleted)),
    ]
}

fn role_removals(w: &World) -> Vec<Removal<'_>> {
    let (rbac, realm) = (&w.engine.rbac, &w.realm);
    let (user, role, unused_role) = (w.user(), w.role(), w.role());
    let request = AssignRoleRequest {
        subject: Subject::User(user.clone()),
        role_id: role,
        scope: Scope::Realm,
        assigned_by: None,
    };
    let assignment = rbac.assign_role(realm, &request).expect("assignment").id;
    let permission = Permission::new("app.read").expect("permission");
    let grant = crate::rbac::UserPermissionGrant {
        realm_id: realm.clone(),
        user_id: user.clone(),
        permission: permission.clone(),
        scope: Scope::Realm,
        granted_at: w.clock.now(),
        granted_by: None,
    };
    rbac.grant_user_permission(realm, &grant)
        .expect("permission grant");
    let ((group, member), (deleted_group, _)) = (w.group(), w.group());
    let (org, holder) = w.member();
    let extra = rbac
        .get_role(realm, &w.role())
        .expect("role")
        .expect("role");
    rbac.add_additional_role(realm, &org, &holder, &extra.name, None)
        .expect("additional role");
    let request = AssignRoleRequest {
        role_id: w.role(),
        ..request
    };
    let administrator = rbac.assign_role(realm, &request).expect("assignment").id;
    let (narrowed, archived) = (w.role(), w.role());
    let permissions = |names: &[&str]| UpdateRoleRequest {
        permissions: Some(
            names
                .iter()
                .map(|name| Permission::new(*name).expect("permission"))
                .collect(),
        ),
        ..UpdateRoleRequest::default()
    };
    rbac.update_role(realm, &narrowed, &permissions(&["app.read", "app.write"]))
        .expect("permissions");
    vec![
        removal("remove_access", move || {
            let turn = rbac.operator_turn(realm).expect("turn");
            let removal = AccessRemoval::Assignment(administrator);
            rbac.remove_access(realm, &removal, Some(&turn))
        }),
        removal("update_role", move || {
            rbac.update_role(realm, &narrowed, &permissions(&["app.read"]))
        }),
        removal("update_role", move || {
            let request = UpdateRoleRequest {
                status: Some(crate::rbac::RoleStatus::Archived),
                ..UpdateRoleRequest::default()
            };
            rbac.update_role(realm, &archived, &request)
        }),
        removal("unassign_role", move || {
            rbac.unassign_role(realm, &assignment)
        }),
        removal("revoke_user_permission", move || {
            rbac.revoke_user_permission(realm, &user, &permission, &Scope::Realm)
        }),
        removal("remove_additional_role", move || {
            rbac.remove_additional_role(realm, &org, &holder, &extra.name)
        }),
        removal("remove_group_member", move || {
            rbac.remove_group_member(realm, &group, &member)
        }),
        removal("delete_group", move || {
            rbac.delete_group(realm, &deleted_group)
        }),
        removal("delete_role", move || {
            rbac.delete_role(realm, &unused_role, false)
        }),
    ]
}

fn is_refused_for_space(error: &IdentityError) -> bool {
    matches!(error, IdentityError::Storage(e)
        if StorageError::retry_class_of(&**e) == Some(RetryClass::DiskFull))
}

#[test]
fn a_store_on_an_almost_full_disk_takes_removals_and_refuses_the_rest() {
    let w = World::new();
    let mut removals = session_and_user_removals(&w);
    removals.extend(removals_in_a_turn_or_of_a_copy(&w));
    removals.extend(client_and_agent_removals(&w));
    removals.extend(updates_that_take_away(&w));
    removals.extend(organization_and_realm_removals(&w));
    removals.extend(role_removals(&w));
    let user = w.user();
    let new_user = CreateUserRequest {
        email: "new@example.com".to_string(),
        display_name: "New".to_string(),
        ..CreateUserRequest::default()
    };

    w.set_free_space(ALMOST_FULL);

    assert!(w.storage.is_disk_full() && !w.storage.is_write_fenced());
    let refused = w.engine.create_user(&w.realm, &new_user);
    assert!(is_refused_for_space(&refused.expect_err("a new user")));
    let refused = w
        .engine
        .create_session(&w.realm, &user, &SessionContext::default());
    assert!(is_refused_for_space(&refused.expect_err("a new session")));

    let failed: Vec<String> = removals
        .into_iter()
        .filter_map(|(name, call)| call().err().map(|e| format!("{name}: {e}")))
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");

    w.set_free_space(u64::MAX / 2);
    w.engine
        .create_user(&w.realm, &new_user)
        .expect("a new user once there is space again");
}

#[test]
fn a_used_refresh_token_ends_its_grant_on_an_almost_full_disk() {
    let w = World::new();
    let first = w.tokens();
    let refresh = |token: &str| w.engine.refresh_tokens(&w.realm, token, None, None);
    let second = refresh(first.refresh_token()).expect("refresh");

    w.set_free_space(ALMOST_FULL);
    let replayed = refresh(first.refresh_token()).expect_err("a used token");

    assert!(
        matches!(replayed, IdentityError::TokenRevoked),
        "{replayed:?}"
    );
    w.set_free_space(u64::MAX / 2);
    let ended = refresh(second.refresh_token()).expect_err("the grant is over");
    assert!(matches!(ended, IdentityError::TokenRevoked), "{ended:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cleanup_deletes_an_old_reservation_on_an_almost_full_disk() {
    let w = World::new();
    let user = w.user();
    let found = w.engine.get_user(&w.realm, &user).expect("read");
    let email = found.expect("user").email().to_string();
    w.engine.delete_user(&w.realm, &user).expect("delete");
    let reservation = keys::encode_email_reserved(&email);
    let held = |w: &World| w.storage.get(&w.realm, &reservation).expect("read");
    assert_ne!(held(&w), None);

    w.clock.advance(91 * 24 * 60 * 60 * 1_000_000);
    w.set_free_space(ALMOST_FULL);
    let refused = w.storage.put(&w.realm, b"probe", b"1");
    assert!(matches!(refused, Err(StorageError::DiskFull)));
    let config = crate::identity::cleanup::CleanupConfig::default();
    let clock: &dyn Clock = w.clock.as_ref();
    crate::identity::cleanup::sweep_expired(&w.realm, w.storage.as_ref(), clock, &config, &[]);

    assert_eq!(held(&w), None);
}

#[test]
fn an_old_signing_key_is_deleted_on_an_almost_full_disk() {
    let w = World::new();
    let old = w.engine.get_or_load_realm_signing_key(&w.realm);
    let old = old.expect("key").key_id().to_string();
    w.engine
        .rotate_realm_signing_key(&w.realm, 60)
        .expect("rotate");
    let system = keys::system_realm_id();
    let mark = keys::encode_realm_retired_signing_kid(&w.realm, &old);
    w.storage.delete(&system, &mark).expect("delete");
    w.clock.advance(120 * 1_000_000);
    w.set_free_space(ALMOST_FULL);

    let swept = w.engine.sweep_expired(&w.realm).expect("sweep");

    assert_eq!((swept.retired_keys_deleted, swept.errors), (1, 0));
    assert_ne!(w.storage.get(&system, &mark).expect("get"), None);
}

#[test]
fn every_call_that_ends_access_is_tried_on_an_almost_full_disk() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = ["identity/facade.rs", "identity/facade/agents.rs"]
        .map(|file| std::fs::read_to_string(src.join(file)).unwrap())
        .to_vec();
    for api in ["identity/api", "rbac/api"] {
        for file in std::fs::read_dir(src.join(api)).unwrap() {
            sources.push(std::fs::read_to_string(file.unwrap().path()).unwrap());
        }
    }
    let tried = include_str!("disk_reserve.rs");
    let missing: BTreeSet<&str> = sources
        .iter()
        .flat_map(|source| source.lines())
        .filter_map(|line| line.trim().strip_prefix("fn ")?.split('(').next())
        .filter(|name| {
            [
                "revoke_",
                "sign_out",
                "delete_",
                "end_",
                "remove_",
                "disable_",
                "suspend_",
                "unlink_",
                "unassign_",
            ]
            .iter()
            .any(|verb| name.starts_with(verb))
        })
        .filter(|name| !tried.contains(&format!("removal(\"{name}\"")))
        .collect();
    assert!(missing.is_empty(), "not tried: {missing:?}");
}

#[test]
fn the_jobs_that_free_space_run_on_an_almost_full_disk() {
    let w = World::new();
    let config = RealmConfig {
        idle_timeout_secs: Some(60),
        ..RealmConfig::default()
    };
    let request = CreateRealmRequest {
        name: "idle".to_string(),
        config: Some(config),
    };
    let realm = w.engine.create_realm(&request).expect("realm").id().clone();
    let user = create_test_user(&w.engine, &realm).id().clone();
    let context = SessionContext::default();
    let session = w.engine.create_session(&realm, &user, &context);
    let session = session.expect("session").id().clone();
    let stored = w.audit.count_events(&realm).expect("count");
    assert!(stored > 1, "{stored} events to prune");

    w.clock.advance(120_000_000);
    w.set_free_space(ALMOST_FULL);
    let refused = w.engine.create_session(&realm, &user, &context);
    assert!(is_refused_for_space(&refused.expect_err("a new session")));

    let swept = w.engine.sweep_expired(&realm).expect("sweep");
    assert_eq!((swept.sessions_evicted, swept.errors), (1, 0));
    let live = w.engine.get_session(&realm, &session).expect("read");
    assert!(
        live.is_none_or(|s| s.is_revoked()),
        "the idle session ended"
    );

    let before = w.audit.count_events(&realm).expect("count");
    assert_eq!(before, stored + 2, "the end of the session and the sweep");
    let pruned = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "admin".to_string(),
        action: AuditAction::AuditLogPruned,
        resource_type: "audit_log".to_string(),
        resource_id: realm.as_uuid().to_string(),
        metadata: None,
    };
    w.audit.append(&pruned).expect("who pruned is recorded");
    let deleted = w.audit.prune_oldest(&realm, stored).expect("prune");
    assert_eq!(deleted, stored);
    assert_eq!(w.audit.count_events(&realm).expect("count"), 3);
    assert!(w
        .audit
        .verify_integrity(&realm, None, None)
        .expect("verify"));
}

#[test]
fn pruning_leaves_three_quarters_of_the_disk_reserve() {
    let w = World::new();
    for _ in 0..4 {
        w.user();
    }
    let stored = w.audit.count_events(&w.realm).expect("count");
    assert!(stored > 3, "{stored} events to prune");
    let prune = |n| w.audit.prune_oldest(&w.realm, n);

    w.set_free_space(ALMOST_FULL);
    assert_eq!(prune(1).expect("three quarters are there"), 1);

    w.set_free_space(A_QUARTER_OF_THE_RESERVE_GONE);
    let refused = prune(1).expect_err("a quarter is gone");
    assert!(
        matches!(refused.into_storage(), StorageError::DiskFull),
        "the job says why it stopped"
    );
    assert_eq!(w.audit.count_events(&w.realm).expect("count"), stored - 1);
    let key = b"ends access";
    {
        let _ending = crate::storage::ending_access();
        w.storage
            .put(&w.realm, key, b"")
            .expect("the rest of the reserve");
    }

    w.set_free_space(ALMOST_FULL);
    assert_eq!(prune(stored).expect("the next run goes on"), stored - 1);
}

#[test]
fn a_bump_made_up_later_goes_through_on_an_almost_full_disk() {
    let w = World::new();
    let (sys, key) = (keys::system_realm_id(), keys::encode_control_epoch());
    let epoch = || {
        let row = w.storage.get(&sys, &key).expect("read the epoch");
        crate::storage::decode_u64_counter(row.as_deref()).expect("epoch")
    };
    w.set_free_space(ALMOST_FULL);
    let refused = w.storage.increment_u64(&sys, &key);
    assert!(
        matches!(refused, Err(StorageError::DiskFull)),
        "{refused:?}"
    );

    let control = &w.engine.control;
    let owe = || control.owe_bump();
    let win_an_election = || control.on_leadership_acquired();
    let causes: [(&str, &dyn Fn()); 2] = [("owed", &owe), ("election", &win_an_election)];
    for (cause, happens) in causes {
        let before = epoch();
        happens();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while (epoch() == before || control.owed_bumps() > 0)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(epoch(), before + 1, "{cause}: other nodes are never told");
        assert_eq!(control.owed_bumps(), 0, "{cause}");
    }
}

#[test]
fn blocking_a_dpop_key_goes_through_on_an_almost_full_disk() {
    let w = World::new();
    let row = keys::encode_blocked_dpop_jkt("jkt");
    w.set_free_space(ALMOST_FULL);
    let refused = w.storage.put(&w.realm, b"new data", b"");
    assert!(
        matches!(refused, Err(StorageError::DiskFull)),
        "{refused:?}"
    );

    w.engine.block_dpop_jkt(&w.realm, "jkt").expect("block");

    assert!(w.storage.get(&w.realm, &row).expect("read").is_some());
    assert!(w.engine.blocked_dpop_jkt_cache.contains_key("jkt"));
    assert_eq!(w.engine.control.owed_bumps(), 0, "the first bump passes");
}

#[test]
fn an_agent_ends_its_own_capability_token_and_no_other() {
    let w = World::new();
    let agents = [w.agent(), w.agent()];
    let [(own, own_id), (foreign, foreign_id)] = agents.each_ref().map(|agent| {
        let request = IssueAatRequest {
            agent_id: agent.clone(),
            tools: Vec::new(),
            scope: vec!["a".to_string()],
            aud: None,
            expires_in_secs: Some(600),
        };
        let aat = w.engine.issue_aat(&w.realm, &request).expect("aat").aat;
        let id = w
            .engine
            .validate_aat(&w.realm, &aat, None)
            .expect("valid")
            .jti;
        (aat, id)
    });
    let token = w.own_token(&agents[0]);
    for (jti, ends) in [(&own_id, true), (&foreign_id, false)] {
        let ended = w.engine.revoke_own_aat(&w.realm, &token, jti);
        assert_eq!(ended.expect("answer"), ends);
    }
    let valid = |aat: &str| w.engine.validate_aat(&w.realm, aat, None).is_ok();
    assert!(!valid(&own));
    assert!(valid(&foreign));
}

#[test]
fn a_user_ends_all_that_an_app_got_by_exchange() {
    let w = World::new();
    let (user, actor, _) = w.delegated();
    let listed = || {
        w.engine
            .list_delegation_grants(&w.realm, &user.to_string())
            .expect("grants")
            .len()
    };
    assert_eq!(listed(), 1);
    w.engine
        .revoke_delegations_of_actor(&w.realm, &user, &actor)
        .expect("end");
    assert_eq!(listed(), 0);
}
