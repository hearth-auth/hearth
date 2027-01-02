use super::*;

use crate::audit::AuditQuery;
use crate::core::{ClaimMapping, ClaimProfile, ClaimSource, ClaimValue};
use crate::identity::claims_config::ClaimTarget;
use crate::identity::engine::token_claims::validate_claim_payload;
use crate::identity::oidc::{
    AccessTokenAuthorization, ClientTrustLevel, DeviceAuthorizationRequest, RefreshBindContext,
    StoredDeviceCode, UpdateClientRequest, GRANT_DEVICE_CODE,
};
use crate::identity::MfaProof;
use crate::rbac::{
    AssignRoleRequest, CreateGroupRequest, CreateRoleRequest, GroupMember, Permission,
    ResolvedPermissions, Scope, Subject,
};

const SECOND: i64 = 1_000_000;

struct World {
    _dir: tempfile::TempDir,
    engine: EmbeddedIdentityEngine,
    clock: Arc<FakeClock>,
    audit: Arc<EmbeddedAuditEngine>,
    realm: RealmId,
    user: User,
}

impl World {
    fn new() -> Self {
        let (dir, engine, clock, audit) = setup_engine_with_audit();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        Self {
            _dir: dir,
            engine,
            clock,
            audit,
            realm,
            user,
        }
    }

    fn now_secs(&self) -> i64 {
        self.clock.now().as_micros() / SECOND
    }

    fn client(&self) -> OAuthClient {
        let request = RegisterClientRequest {
            client_name: "App".to_string(),
            trust_level: ClientTrustLevel::FirstParty,
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
                GRANT_DEVICE_CODE.to_string(),
            ],
            access_token_authorization: AccessTokenAuthorization::Embedded,
            ..Default::default()
        };
        self.engine
            .register_client(&self.realm, &request)
            .expect("client")
    }

    fn sign_in(&self) -> Session {
        let context = SessionContext {
            ip_address: Some("192.0.2.7".to_string()),
            ..SessionContext::default()
        };
        self.engine
            .create_session(&self.realm, self.user.id(), &context)
            .expect("sign in")
    }

    fn configure(&self, change: impl FnOnce(&mut RealmConfig)) {
        let realm = self
            .engine
            .get_realm(&self.realm)
            .expect("realm")
            .expect("realm");
        let mut config = realm.config().clone();
        change(&mut config);
        let request = UpdateRealmRequest {
            config: Some(config),
            ..UpdateRealmRequest::default()
        };
        self.engine
            .update_realm(&self.realm, &request)
            .expect("configure the realm");
    }

    fn role(&self, name: &str, permissions: &[&str]) {
        let role = CreateRoleRequest {
            name: name.to_string(),
            permissions: permissions
                .iter()
                .map(|p| Permission::new(*p).expect("permission"))
                .collect(),
            ..CreateRoleRequest::default()
        };
        let role_id = self
            .engine
            .rbac
            .create_role(&self.realm, &role)
            .expect("role")
            .id;
        let assignment = AssignRoleRequest {
            subject: Subject::User(self.user.id().clone()),
            role_id,
            scope: Scope::Realm,
            assigned_by: None,
        };
        self.engine
            .rbac
            .assign_role(&self.realm, &assignment)
            .expect("assign");
    }

    fn group(&self, slug: &str) {
        let group = CreateGroupRequest {
            name: slug.to_string(),
            slug: slug.to_string(),
            description: None,
        };
        let id = self
            .engine
            .rbac
            .create_group(&self.realm, &group)
            .expect("group")
            .id;
        self.engine
            .rbac
            .add_group_member(&self.realm, &id, &GroupMember::User(self.user.id().clone()))
            .expect("member");
    }

    fn organization(&self, slug: &str) -> OrganizationId {
        let request = CreateOrganizationRequest {
            name: slug.to_string(),
            slug: slug.to_string(),
            ..Default::default()
        };
        let org = self
            .engine
            .create_organization(&self.realm, &request)
            .expect("organization")
            .id()
            .clone();
        self.engine
            .add_member(&self.realm, &org, self.user.id(), OrganizationRole::Member)
            .expect("member");
        org
    }

    fn code(&self, client: &OAuthClient, organization: Option<&str>) -> String {
        let session = self.sign_in();
        let request = AuthorizationRequest {
            dpop_jkt: None,
            organization: organization.map(str::to_string),
            client_id: client.client_id().clone(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid".to_string(),
            state: "state".to_string(),
            response_type: "code".to_string(),
            user_id: self.user.id().clone(),
            code_challenge: Some(pkce_challenge(TEST_PKCE_VERIFIER)),
            code_challenge_method: Some(CodeChallengeMethod::S256),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            response_mode: None,
            request: None,
        };
        self.engine
            .authorize_from_session(
                &self.realm,
                &request,
                MfaProof::None,
                Some(session.id()),
                None,
                false,
            )
            .expect("authorize")
            .code()
            .to_string()
    }

    fn family(&self, refresh_token: &str) -> StoredGrantFamily {
        let fid = decoded(refresh_token).fid.expect("fid");
        super::refresh_races::load_family(&self.engine, &self.realm, &fid).expect("family")
    }

    fn assert_family_ends_with(&self, refresh_token: &str) {
        let left = self.family(refresh_token).expires_at.as_micros() - self.clock.now().as_micros();
        let claims = decoded(refresh_token);
        assert_eq!(left, (claims.exp - claims.iat) * SECOND);
    }

    fn events(&self, action: AuditAction) -> Vec<crate::audit::AuditEvent> {
        let query = AuditQuery {
            realm_id: self.realm.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(action),
            limit: None,
            agent_id: None,
            tool: None,
        };
        self.audit.query(&query).expect("audit query")
    }
}

fn decoded(token: &str) -> TokenClaims {
    tokens::decode_claims_unverified(token).expect("decode")
}

fn mapping(claim: &str, source: ClaimSource) -> ClaimMapping {
    ClaimMapping {
        claim: claim.to_string(),
        source,
        include_in_access_token: false,
        include_in_id_token: true,
        include_in_userinfo: false,
        first_party_only: false,
        required_scopes: None,
        allowed_clients: None,
    }
}

#[test]
fn the_tokens_of_a_code_live_as_long_as_configured() {
    let w = World::new();
    let client = w.client();
    let code = w.code(&client, None);
    let signed_in_at = w.now_secs();
    w.clock.advance(59 * SECOND);

    let answer = w
        .engine
        .exchange_authorization_code(&w.realm, &test_code_exchange(&client, &code))
        .expect("a code is valid for 60 seconds");

    let config = TokenConfig::default();
    let (access, refresh, id) = (
        decoded(answer.access_token()),
        decoded(answer.refresh_token()),
        decoded(answer.id_token()),
    );
    for (claims, ttl) in [
        (&access, config.access_token_ttl_secs),
        (&refresh, config.refresh_token_ttl_secs),
        (&id, config.access_token_ttl_secs),
    ] {
        assert_eq!(claims.iat, w.now_secs(), "{}", claims.token_type);
        assert_eq!(claims.exp - claims.iat, ttl, "{}", claims.token_type);
    }
    assert_eq!(
        id.custom.get("auth_time"),
        Some(&ClaimValue::number(signed_in_at))
    );
    w.assert_family_ends_with(answer.refresh_token());
}

#[test]
fn the_groups_of_an_organization_name_it_in_new_and_refreshed_tokens() {
    let w = World::new();
    w.organization("team");
    w.group("engineers");
    let client = w.client();
    let code = w.code(&client, Some("team"));
    let answer = w
        .engine
        .exchange_authorization_code(&w.realm, &test_code_exchange(&client, &code))
        .expect("exchange");
    let of_org = ["/team/engineers"];
    assert_eq!(decoded(answer.access_token()).org_groups, of_org);

    let refreshed = w
        .engine
        .refresh_tokens(&w.realm, answer.refresh_token(), None, None)
        .expect("refresh");
    assert_eq!(decoded(refreshed.access_token()).org_groups, of_org);
}

#[test]
fn a_code_from_after_the_return_of_an_app_is_accepted() {
    let w = World::new();
    let client = w.client();
    for status in [
        crate::identity::oidc::ApplicationStatus::Archived,
        crate::identity::oidc::ApplicationStatus::Active,
    ] {
        let request = UpdateClientRequest {
            status: Some(status),
            ..UpdateClientRequest::default()
        };
        w.engine
            .update_client(&w.realm, client.client_id(), &request)
            .expect("status");
    }
    w.clock.advance(5 * SECOND);
    let code = w.code(&client, None);
    let exchange = test_code_exchange(&client, &code);
    let answer = w.engine.exchange_authorization_code(&w.realm, &exchange);
    assert!(answer.is_ok_and(|a| !a.access_token().is_empty()));
}

#[test]
fn a_realm_sets_how_long_its_tokens_live() {
    let w = World::new();
    w.configure(|config| {
        config.access_token_ttl_micros = Some(120 * SECOND);
        config.refresh_token_ttl_micros = Some(7_200 * SECOND);
    });
    let session = w.sign_in();
    let pair = w
        .engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    let (access, refresh) = (decoded(pair.access_token()), decoded(pair.refresh_token()));
    assert_eq!(access.exp - access.iat, 120);
    assert_eq!(refresh.exp - refresh.iat, 7_200);
    w.assert_family_ends_with(pair.refresh_token());
}

#[test]
fn issuing_tokens_is_recorded_with_the_address_of_the_sign_in() {
    let w = World::new();
    let session = w.sign_in();
    w.engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    let events = w.events(AuditAction::TokenIssued);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].resource_id, session.id().as_uuid().to_string());
    let metadata = events[0].metadata.as_ref().expect("metadata").to_string();
    assert!(metadata.contains("192.0.2.7"), "{metadata}");
}

#[test]
fn the_token_of_an_app_for_itself_lives_as_long_as_configured() {
    let w = World::new();
    let id = ClientId::generate();
    let claims = w.engine.client_access_claims(
        &w.realm,
        &id,
        300,
        tokens::Audience::single("hearth"),
        w.now_secs(),
        None,
        Vec::new(),
        None,
    );
    assert_eq!(claims.exp - claims.iat, 300);
}

fn device_tokens(
    w: &World,
    client: &OAuthClient,
    signed_in_at: i64,
) -> (TokenClaims, TokenClaims, i64) {
    let request = DeviceAuthorizationRequest {
        client_id: client.client_id().clone(),
        scope: Some("openid".to_string()),
        resource: None,
    };
    let device = w
        .engine
        .device_authorize(&w.realm, &request)
        .expect("device authorize");
    w.engine
        .approve_device(&w.realm, &device.user_code, w.user.id())
        .expect("approve");
    let key = keys::encode_device_code(&EmbeddedIdentityEngine::sha256_hex(
        device.device_code.as_bytes(),
    ));
    let row = w.engine.storage.get(&w.realm, &key).expect("get");
    let mut stored: StoredDeviceCode =
        serde_json::from_slice(&row.expect("device code")).expect("decode");
    stored.amr_values = vec!["pwd".to_string()];
    stored.signed_in_at = Some(Timestamp::from_micros(signed_in_at));
    let row = serde_json::to_vec(&stored).expect("encode");
    w.engine
        .storage
        .put(&w.realm, &key, &row)
        .expect("write the device code");
    let answer = w
        .engine
        .poll_device_token(
            &w.realm,
            &device.device_code,
            client.client_id(),
            None,
            None,
        )
        .expect("tokens");
    (
        decoded(answer.access_token()),
        decoded(answer.id_token()),
        answer.expires_in(),
    )
}

#[test]
fn a_device_gets_an_id_token_of_its_own_next_to_the_access_token() {
    let w = World::new();
    w.role("editor", &["app.read"]);
    w.group("engineers");
    w.configure(|config| {
        config.claim_profile = Some(ClaimProfile {
            mappings: vec![
                mapping("roles", ClaimSource::Omit),
                mapping("groups", ClaimSource::Omit),
                mapping(
                    "https://example.com/tier",
                    ClaimSource::Constant {
                        value: ClaimValue::text("gold"),
                    },
                ),
            ],
            updated_at: None,
        });
    });
    let client = w.client();
    let signed_in_at = START - 30 * SECOND;
    let (access, id, expires_in) = device_tokens(&w, &client, signed_in_at);

    let app = client.client_id().as_uuid().to_string();
    assert_eq!(expires_in, TokenConfig::default().access_token_ttl_secs);
    assert_eq!(access.roles, ["editor"]);
    assert_eq!(access.groups, ["engineers"]);
    assert_eq!(access.permissions, ["app.read"]);
    assert_eq!(access.amr, ["pwd"]);
    assert_eq!(access.custom.text("https://example.com/tier"), None);
    let nothing: [&str; 0] = [];
    assert_eq!(id.roles, nothing);
    assert_eq!(id.groups, nothing);
    assert_eq!(id.permissions, nothing);
    assert_eq!(id.amr, ["pwd"]);
    assert_eq!(id.custom.text("https://example.com/tier"), Some("gold"));
    assert_eq!(
        id.custom.get("auth_time"),
        Some(&ClaimValue::number(signed_in_at / SECOND))
    );
    assert_eq!(id.azp, Some(app));
    assert_eq!(id.fid, None);
    assert_ne!(id.jti, access.jti);
    assert_ne!(id.jti, None);

    let (_, id, _) = device_tokens(&w, &client, 0);
    assert_eq!(id.custom.get("auth_time"), None, "no known sign-in");
}

#[test]
fn a_refresh_ends_when_the_account_was_switched_off_behind_it() {
    let w = World::new();
    let session = w.sign_in();
    let pair = w
        .engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    let mut user = w.user.clone();
    user.set_status(UserStatus::Disabled);
    let row = EmbeddedIdentityEngine::serialize_user(&user).expect("row");
    w.engine
        .storage
        .put(&w.realm, &keys::encode_user_id(user.id()), &row)
        .expect("write the user");
    let refreshed = w
        .engine
        .refresh_tokens(&w.realm, pair.refresh_token(), None, None);
    assert!(
        matches!(refreshed, Err(IdentityError::InvalidGrant { .. })),
        "{refreshed:?}"
    );
}

#[test]
fn an_app_that_proves_itself_may_change_its_dpop_key() {
    let w = World::new();
    let request = RegisterClientRequest {
        client_name: "Server App".to_string(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        client_secret: Some("a server app secret 1!".to_string()),
        grant_types: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        ..Default::default()
    };
    let client = w
        .engine
        .register_client(&w.realm, &request)
        .expect("client");
    grant_openid_consent(&w.engine, &w.realm, &w.user, &client);
    let session = w.sign_in();
    let context = TokenIssuanceContext {
        client_id: Some(client.client_id().clone()),
        granted_scopes: BTreeSet::from(["openid".to_string()]),
        ..TokenIssuanceContext::default()
    };
    let mut refresh_token = w
        .engine
        .issue_tokens_with_context(&w.realm, w.user.id(), session.id(), &context)
        .expect("tokens")
        .refresh_token()
        .to_string();
    let proven = RefreshBindContext {
        authenticated_client_id: Some(client.client_id().clone()),
        dpop_jti: None,
    };
    for key in ["first-key", "second-key"] {
        let pair = w
            .engine
            .refresh_tokens(&w.realm, &refresh_token, Some(key), Some(&proven))
            .expect("refresh");
        refresh_token = pair.refresh_token().to_string();
        assert_eq!(w.family(&refresh_token).bound_jkt, None);
    }
}

#[test]
fn a_token_holds_a_hundred_permissions_and_denies_do_not_count() {
    let mut permissions: Vec<String> = (0..100).map(|n| format!("app.p{n}")).collect();
    permissions.push("tool.mail.deny".to_string());
    let checked =
        |held: &[String]| validate_claim_payload(ClaimTarget::AccessToken, &[], &[], held);
    checked(&permissions).expect("a hundred permissions");

    permissions.push("app.one_more".to_string());
    let refused = checked(&permissions);
    assert!(
        matches!(
            refused,
            Err(IdentityError::TokenTooLarge { actual: 101, .. })
        ),
        "{refused:?}"
    );
}

#[test]
fn only_the_access_token_of_an_outside_app_is_reduced_to_tools() {
    let w = World::new();
    let mut client = w.client();
    client.set_trust_level(ClientTrustLevel::ThirdParty);
    let resolved = ResolvedPermissions {
        permissions: ["app.read", "tool.mail.invoke"]
            .map(|p| Permission::new(p).expect("permission"))
            .to_vec(),
        ..ResolvedPermissions::default()
    };
    let permissions = |target| {
        w.engine
            .apply_claim_profile(
                &w.realm,
                &w.user,
                &client,
                &resolved,
                &BTreeSet::new(),
                None,
                target,
            )
            .expect("profile")
            .2
    };
    assert_eq!(permissions(ClaimTarget::AccessToken), ["tool.mail.invoke"]);
    assert_eq!(permissions(ClaimTarget::IdToken), [""; 0]);
}

#[test]
fn a_narrower_scope_leaves_the_permissions_that_it_names() {
    let w = World::new();
    w.role("editor", &["app.read", "app.write"]);
    let scope = crate::rbac::ScopeSpec {
        name: "reading".to_string(),
        permissions: Some(vec!["app.read".to_string()]),
    };
    w.engine
        .rbac
        .reconcile_scopes(&w.realm, &[scope])
        .expect("scope");
    let session = w.sign_in();
    let pair = w
        .engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    let claims = decoded(pair.access_token());
    let permissions = |narrow| {
        w.engine
            .live_token_authority(&w.realm, &claims, None, narrow)
            .expect("authority")
            .permissions
    };
    assert_eq!(permissions(None), ["app.read", "app.write"]);
    assert_eq!(permissions(Some("reading")), ["app.read"]);
}

#[test]
fn the_userinfo_answer_names_the_mail_address_once_and_says_if_it_is_verified() {
    let w = World::new();
    let answer = |verified: bool, other_address: bool| {
        let mut user = w.user.clone();
        user.set_email_verified(verified);
        user.set_attributes(BTreeMap::from([(
            "contact".to_string(),
            "contact@example.com".to_string(),
        )]));
        let row = EmbeddedIdentityEngine::serialize_user(&user).expect("row");
        w.engine
            .storage
            .put(&w.realm, &keys::encode_user_id(user.id()), &row)
            .expect("write the user");
        w.configure(|config| {
            let source = ClaimSource::UserAttribute {
                attribute: "contact".to_string(),
            };
            config.claim_profile = other_address.then(|| ClaimProfile {
                mappings: vec![ClaimMapping {
                    include_in_userinfo: true,
                    ..mapping("email", source)
                }],
                updated_at: None,
            });
        });
        let session = w.sign_in();
        let context = TokenIssuanceContext {
            granted_scopes: BTreeSet::from(["openid".to_string(), "email".to_string()]),
            ..TokenIssuanceContext::default()
        };
        let pair = w
            .engine
            .issue_tokens_with_context(&w.realm, w.user.id(), session.id(), &context)
            .expect("tokens");
        w.engine
            .userinfo(&w.realm, pair.access_token())
            .expect("userinfo")
    };
    let own = Some(w.user.email().to_string());
    for (verified, other_address, email, email_verified) in [
        (true, false, own.clone(), Some(true)),
        (false, false, own, Some(false)),
        (
            true,
            true,
            Some("contact@example.com".to_string()),
            Some(false),
        ),
    ] {
        let answer = answer(verified, other_address);
        assert_eq!(
            (answer.email, answer.email_verified),
            (email, email_verified)
        );
        assert_eq!(answer.custom.get("email"), None);
    }
}

#[test]
fn an_import_of_users_answers_for_each_and_is_recorded_when_one_was_made() {
    let w = World::new();
    let request = |email: &str| CreateUserRequest {
        email: email.to_string(),
        display_name: "Someone".to_string(),
        ..Default::default()
    };
    let results = w
        .engine
        .bulk_create_users(
            &w.realm,
            &[request(w.user.email()), request("new@example.com")],
        )
        .expect("bulk");
    let made: Vec<(usize, bool)> = results
        .iter()
        .map(|r| (r.index, r.result.is_ok()))
        .collect();
    assert_eq!(made, [(0, false), (1, true)]);
    let events = w.events(AuditAction::BulkUsersCreated);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].resource_id, "2");

    w.engine
        .bulk_create_users(&w.realm, &[request(w.user.email())])
        .expect("bulk");
    assert_eq!(w.events(AuditAction::BulkUsersCreated).len(), 1);
}

#[test]
fn a_token_may_fill_each_of_its_limits() {
    let names = |count: usize, length: usize| vec!["x".repeat(length); count];
    let empty_payload = r#"{"roles":[],"groups":[],"permissions":[]}"#.len();
    let one_role = names(1, 8192 - empty_payload - 2);
    let check = |roles: &[String], groups: &[String]| {
        validate_claim_payload(ClaimTarget::AccessToken, roles, groups, &[])
    };
    check(&names(50, 1), &names(50, 1)).expect("fifty of each");
    check(&one_role, &[]).expect("8 KiB");
    for (roles, groups) in [
        (names(51, 1), Vec::new()),
        (Vec::new(), names(51, 1)),
        (one_role, names(1, 1)),
    ] {
        let refused = check(&roles, &groups);
        assert!(
            matches!(refused, Err(IdentityError::TokenTooLarge { .. })),
            "{refused:?}"
        );
    }
}

#[test]
fn refreshed_tokens_live_as_long_as_the_first_ones() {
    let w = World::new();
    let session = w.sign_in();
    let first = w
        .engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    w.clock.advance(60 * SECOND);
    let again = w
        .engine
        .refresh_tokens(&w.realm, first.refresh_token(), None, None)
        .expect("refresh");
    let config = TokenConfig::default();
    for (token, ttl) in [
        (again.access_token(), config.access_token_ttl_secs),
        (again.refresh_token(), config.refresh_token_ttl_secs),
    ] {
        let claims = decoded(token);
        assert_eq!(claims.iat, w.now_secs(), "{}", claims.token_type);
        assert_eq!(claims.exp - claims.iat, ttl, "{}", claims.token_type);
    }
    w.assert_family_ends_with(again.refresh_token());
}

#[test]
fn a_family_ends_once() {
    let w = World::new();
    let session = w.sign_in();
    let pair = w
        .engine
        .issue_tokens(&w.realm, w.user.id(), session.id())
        .expect("tokens");
    let fid = decoded(pair.refresh_token()).fid.expect("fid");
    for ended in [true, false] {
        let answer = w.engine.revoke_family(&w.realm, &fid).expect("revoke");
        assert_eq!(answer, ended);
    }
}

#[test]
fn the_end_of_an_app_for_a_user_leaves_other_apps_and_users_alone() {
    let w = World::new();
    let other_user = create_test_user(&w.engine, &w.realm);
    let apps = [w.client(), w.client()];
    let grants = [
        (&w.user, &apps[0]),
        (&w.user, &apps[1]),
        (&other_user, &apps[0]),
    ];
    let device = |user: &User, app: &OAuthClient| {
        let request = DeviceAuthorizationRequest {
            client_id: app.client_id().clone(),
            scope: Some("openid".to_string()),
            resource: None,
        };
        let device = w
            .engine
            .device_authorize(&w.realm, &request)
            .expect("device");
        w.engine
            .approve_device(&w.realm, &device.user_code, user.id())
            .expect("approve");
        keys::encode_device_code(&EmbeddedIdentityEngine::sha256_hex(
            device.device_code.as_bytes(),
        ))
    };
    let code_row =
        |code: &str| keys::encode_oauth_code(&EmbeddedIdentityEngine::sha256_hex(code.as_bytes()));
    let held = grants.map(|(user, app)| {
        let spent = mint_test_code(&w.engine, &w.realm, app, user);
        let answer = w
            .engine
            .exchange_authorization_code(&w.realm, &test_code_exchange(app, &spent))
            .expect("exchange");
        let unused = mint_test_code(&w.engine, &w.realm, app, user);
        (
            decoded(answer.refresh_token()),
            code_row(&spent),
            [code_row(&unused), device(user, app)],
        )
    });
    let is_there = |key: &Vec<u8>| w.engine.storage.get(&w.realm, key).expect("read").is_some();

    let ended = w
        .engine
        .end_client_grants(&w.realm, Some(w.user.id()), Some(apps[0].client_id()))
        .expect("end");

    assert_eq!(ended, 1);
    for (place, (refresh, spent, unused)) in held.iter().enumerate() {
        let stays = place != 0;
        let fid = refresh.fid.as_deref().expect("fid");
        let family = super::refresh_races::load_family(&w.engine, &w.realm, fid).expect("family");
        assert_eq!(!family.revoked, stays, "family {place}");
        let session = refresh.sid.parse().expect("session id");
        let alive = w.engine.get_session(&w.realm, &session).expect("session");
        assert_eq!(alive.is_some(), stays, "session {place}");
        assert!(is_there(spent), "the mark of a used code stays: {place}");
        for row in unused {
            assert_eq!(is_there(row), stays, "unused code {place}");
        }
    }
}

#[test]
fn a_device_code_lives_ten_minutes_and_is_asked_for_every_five_seconds() {
    let w = World::new();
    let client = w.client();
    let request = DeviceAuthorizationRequest {
        client_id: client.client_id().clone(),
        scope: Some("openid".to_string()),
        resource: None,
    };
    let device = w
        .engine
        .device_authorize(&w.realm, &request)
        .expect("device authorize");
    assert_eq!((device.expires_in, device.interval), (600, 5));
    let poll = |after: i64| {
        w.clock.advance(after);
        let code = &device.device_code;
        w.engine
            .poll_device_token(&w.realm, code, client.client_id(), None, None)
            .expect_err("nobody approved")
    };
    for (after, answer) in [
        (0, "AuthorizationPending"),
        (5 * SECOND - 1, "SlowDown"),
        (1, "AuthorizationPending"),
        (595 * SECOND - 1, "AuthorizationPending"),
        (1, "DeviceCodeExpired"),
    ] {
        let refused = poll(after);
        assert_eq!(format!("{refused:?}"), answer, "after {after} microseconds");
    }
}

#[test]
fn the_record_of_a_revoked_token_names_it_without_showing_it() {
    let w = World::new();
    for with_id in [true, false] {
        let session = w.sign_in();
        let pair = w
            .engine
            .issue_tokens(&w.realm, w.user.id(), session.id())
            .expect("tokens");
        let mut claims = decoded(pair.access_token());
        claims.jti = with_id.then(|| "the-id".to_string());
        let token = w
            .engine
            .issuing_key(&w.realm)
            .expect("key")
            .issue_token(&claims)
            .expect("token");
        let request = crate::identity::oidc::TokenRevocationRequest {
            token: token.clone(),
            token_type_hint: None,
            revoking_client_id: None,
        };
        w.engine.revoke_token(&w.realm, &request).expect("revoke");
        let hash = EmbeddedIdentityEngine::sha256_hex(token.as_bytes());
        let name = if with_id {
            "jti:the-id".to_string()
        } else {
            format!("sha256:{}", &hash[..16])
        };
        let recorded = w.events(AuditAction::SessionRevoked);
        assert!(
            recorded.iter().any(|event| event.resource_id == name),
            "{name}: {recorded:?}"
        );
    }
}

#[test]
fn userinfo_shows_the_rights_that_the_token_still_has() {
    let w = World::new();
    w.role("editor", &["tool.mail.invoke", "tool.post.invoke"]);
    let scope_gives = |permissions: &[&str]| {
        let scope = crate::rbac::ScopeSpec {
            name: "app".to_string(),
            permissions: Some(permissions.iter().map(ToString::to_string).collect()),
        };
        w.engine
            .rbac
            .reconcile_scopes(&w.realm, &[scope])
            .expect("scope");
    };
    scope_gives(&["tool.mail.invoke"]);
    w.configure(|config| {
        config.claim_profile = Some(ClaimProfile {
            mappings: [
                ("held", ClaimSource::RolesFromAssignments),
                ("rights", ClaimSource::EffectivePermissions),
            ]
            .map(|(claim, source)| ClaimMapping {
                include_in_userinfo: true,
                ..mapping(claim, source)
            })
            .to_vec(),
            updated_at: None,
        });
    });
    let request = RegisterClientRequest {
        client_name: "Exchanger".to_string(),
        trust_level: ClientTrustLevel::FirstParty,
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        client_secret: Some("an exchanger secret 1!".to_string()),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
        access_token_authorization: AccessTokenAuthorization::Embedded,
        ..Default::default()
    };
    let app = w
        .engine
        .register_client(&w.realm, &request)
        .expect("client")
        .client_id()
        .clone();
    let session = w.sign_in();
    let context = TokenIssuanceContext {
        client_id: Some(app.clone()),
        granted_scopes: BTreeSet::from(["openid".to_string(), "app".to_string()]),
        ..TokenIssuanceContext::default()
    };
    let own = w
        .engine
        .issue_tokens_with_context(&w.realm, w.user.id(), session.id(), &context)
        .expect("tokens")
        .access_token()
        .to_string();
    let exchange = crate::identity::Rfc8693Request {
        client_id: app,
        subject_token: own.clone(),
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
        actor_token: None,
        actor_token_type: None,
        requested_token_type: None,
        scope: Some("openid app".to_string()),
        resource: None,
        audience: None,
        dpop_jti: None,
        dpop_jkt: None,
    };
    let delegated = w
        .engine
        .rfc8693_token_exchange(&w.realm, &exchange)
        .expect("exchange")
        .access_token;
    scope_gives(&["tool.mail.invoke", "tool.post.invoke"]);
    let shown = |token: &str| {
        let answer = w.engine.userinfo(&w.realm, token).expect("userinfo");
        ["held", "rights"].map(|claim| {
            let value = serde_json::to_value(answer.custom.get(claim)).expect("value");
            let names = value.as_array().cloned().unwrap_or_default();
            let names = names.iter().filter_map(|name| name.as_str());
            names.map(str::to_string).collect::<Vec<_>>()
        })
    };
    let [roles, rights] = shown(&own);
    assert_eq!(roles, ["editor"]);
    assert_eq!(rights, ["tool.mail.invoke", "tool.post.invoke"]);
    let [roles, rights] = shown(&delegated);
    assert!(roles.is_empty(), "{roles:?}");
    assert_eq!(rights, ["tool.mail.invoke"]);
}

#[test]
fn a_realm_names_its_registration_address_only_when_apps_may_register() {
    use crate::identity::DcrPolicy;

    let w = World::new();
    for (policy, named) in [
        (DcrPolicy::Disabled, false),
        (DcrPolicy::Open, true),
        (DcrPolicy::Authenticated, true),
    ] {
        w.configure(|config| config.dcr_policy = Some(policy));
        let found = w.engine.realm_oidc_discovery(&w.realm).expect("discovery");
        assert_eq!(found.registration_endpoint.is_some(), named);
    }
}

#[test]
fn key_rows_of_an_old_version_are_removed_and_no_others() {
    let w = World::new();
    let system = keys::system_realm_id();
    let mut old = keys::legacy_oidc_rsa_scan_prefix();
    old.extend_from_slice(b"active");
    for key in [old.as_slice(), b"sys:oidc:other"] {
        w.engine.storage.put(&system, key, b"row").expect("write");
    }
    w.engine.purge_legacy_oidc_rsa_keys();
    let row = |key: &[u8]| w.engine.storage.get(&system, key).expect("read");
    assert_eq!(row(&old), None);
    assert!(row(b"sys:oidc:other").is_some());
}

#[test]
fn a_delegation_is_listed_until_the_moment_it_ends() {
    let w = World::new();
    let ends = w.clock.now().as_micros() + 60 * SECOND;
    let grant = crate::identity::types::StoredDelegationGrant {
        delegation_id: "d1".to_string(),
        actor_sub: "client_a".to_string(),
        user_sub: w.user.id().to_string(),
        granted_scope: "openid".to_string(),
        created_at: w.clock.now(),
        expires_at: Timestamp::from_micros(ends),
        revoked: false,
        token_jti: "jti".to_string(),
        parent_token_jti: None,
        parent_token_expires_at: None,
    };
    w.engine
        .store_delegation_grant_inner(&w.realm, &grant)
        .expect("store");
    let listed = || {
        let of_user = w.user.id().to_string();
        let grants = w.engine.list_delegation_grants(&w.realm, &of_user);
        grants.expect("list").len()
    };
    w.clock.advance(60 * SECOND - 1);
    assert_eq!(listed(), 1);
    w.clock.advance(1);
    assert_eq!(listed(), 0);
}
