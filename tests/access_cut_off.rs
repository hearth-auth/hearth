use std::sync::Arc;

use hearth_test_support::common::TestHarness;

use hearth::audit::{Actor, AuditContext};
use hearth::core::{
    ClientId, Clock, FakeClock, OrganizationId, RealmId, SessionId, Timestamp, UserId,
};
use hearth::identity::{
    ApplicationStatus, AuthorizationRequest, CleartextPassword, ClientTrustLevel,
    CodeChallengeMethod, ConsentGrant, ConsentKey, ConsentSurface, CreateOrganizationRequest,
    CreateUserRequest, DecidePermissionRequest, DeviceAuthorizationRequest, IdentityEngine,
    IdentityError, MfaProof, OrganizationRole, RealmConfig, RefreshBindContext,
    RegisterClientRequest, RequiredAction, SessionContext, TokenExchangeRequest,
    TokenIntrospectionRequest, TokenIssuanceContext, TokenPair, UpdateClientRequest,
    UpdateRealmRequest, UpdateUserRequest, UserStatus,
};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, Scope, Subject, UserPermissionGrant,
};

const REDIRECT: &str = "https://app.example.com/cb";
const VERIFIER: &str = "cut-off-verifier-0123456789abcdefghijklmnopqrstuv";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const OLD_PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "another long pass phrase 42";

struct Rig {
    h: TestHarness,
    realm: RealmId,
    user: UserId,
    email: String,
    client: ClientId,
    browser: SessionId,
}

struct Held {
    access: String,
    refresh: String,
    code: String,
    device_code: String,
    magic_link: String,
    access_generation: uuid::Uuid,
    session_context: SessionContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    ValidateToken,
    UserInfo,
    Introspection,
    Refresh,
    UnusedCode,
    ApprovedDevice,
    MagicLink,
    HalfFinishedSignIn,
}

const APP_WAYS: [Way; 6] = [
    Way::ValidateToken,
    Way::UserInfo,
    Way::Introspection,
    Way::Refresh,
    Way::UnusedCode,
    Way::ApprovedDevice,
];

const ALL_WAYS: [Way; 8] = [
    Way::ValidateToken,
    Way::UserInfo,
    Way::Introspection,
    Way::Refresh,
    Way::UnusedCode,
    Way::ApprovedDevice,
    Way::MagicLink,
    Way::HalfFinishedSignIn,
];

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::new(text.as_bytes().to_vec())
}

fn challenge() -> String {
    use base64::Engine as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, VERIFIER.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

fn totp_code(secret_base32: &str, h: &TestHarness) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .expect("base32 secret");
    let step = h.clock_arc().now().as_micros() / 30_000_000;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let hash = tag.as_ref();
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let number = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    format!("{:06}", number % 1_000_000)
}

impl Rig {
    async fn new() -> Self {
        Self::on(TestHarness::in_process().await.expect("harness"))
    }

    fn on(h: TestHarness) -> Self {
        let realm = h.create_realm();
        let id = h.identity();
        let email = format!("u-{}@example.com", uuid::Uuid::new_v4());
        let user = id
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: email.clone(),
                    display_name: "User".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .expect("create user")
            .id()
            .clone();
        id.set_password(&realm, &user, &password(OLD_PASSWORD))
            .expect("set password");
        let client = id
            .register_client(
                &realm,
                &RegisterClientRequest {
                    client_name: "app".to_string(),
                    redirect_uris: vec![REDIRECT.to_string()],
                    grant_types: ["authorization_code", "refresh_token", DEVICE_GRANT]
                        .map(str::to_string)
                        .to_vec(),
                    trust_level: ClientTrustLevel::ThirdParty,
                    require_consent: true,
                    ..RegisterClientRequest::default()
                },
            )
            .expect("register client")
            .client_id()
            .clone();
        id.grant_consent(
            &realm,
            &ConsentGrant {
                key: ConsentKey {
                    user_id: user.clone(),
                    client_id: client.clone(),
                    org_id: None,
                    resource: None,
                },
                scopes: vec!["openid".to_string(), "offline_access".to_string()],
                via: ConsentSurface::Web,
            },
        )
        .expect("grant consent");
        let factor = id.enroll_totp(&realm, &user).expect("enroll");
        id.verify_totp_enrollment(&realm, &user, &totp_code(&factor.secret_base32, &h))
            .expect("confirm the second factor");
        let browser = id
            .create_session(
                &realm,
                &user,
                &SessionContext {
                    mfa_proof: MfaProof::Proved,
                    ..SessionContext::default()
                },
            )
            .expect("browser session")
            .id()
            .clone();
        Self {
            h,
            realm,
            user,
            email,
            client,
            browser,
        }
    }

    fn id(&self) -> &dyn IdentityEngine {
        self.h.identity()
    }

    fn code(&self) -> Result<String, IdentityError> {
        self.id()
            .authorize_from_session(
                &self.realm,
                &AuthorizationRequest {
                    dpop_jkt: None,
                    organization: None,
                    client_id: self.client.clone(),
                    redirect_uri: REDIRECT.to_string(),
                    scope: "openid offline_access".to_string(),
                    state: "st".to_string(),
                    response_type: "code".to_string(),
                    user_id: self.user.clone(),
                    code_challenge: Some(challenge()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    nonce: None,
                    resource: None,
                    amr_values: Vec::new(),
                    response_mode: None,
                    request: None,
                },
                MfaProof::None,
                Some(&self.browser),
                None,
                false,
            )
            .map(|answer| answer.code().to_string())
    }

    fn redeem(&self, code: &str) -> Result<(String, String), IdentityError> {
        self.id()
            .exchange_authorization_code(
                &self.realm,
                &TokenExchangeRequest {
                    client_id: self.client.clone(),
                    code: code.to_string(),
                    redirect_uri: REDIRECT.to_string(),
                    code_verifier: Some(VERIFIER.to_string()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .map(|t| (t.access_token().to_string(), t.refresh_token().to_string()))
    }

    fn approved_device(&self) -> String {
        let started = self
            .id()
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    resource: None,
                    client_id: self.client.clone(),
                    scope: Some("openid".to_string()),
                },
            )
            .expect("device authorize");
        self.id()
            .approve_device_from_session(&self.realm, &started.user_code, &self.browser, None)
            .expect("approve device");
        started.device_code
    }

    fn hold(&self) -> Held {
        let (access, refresh) = self
            .redeem(&self.code().expect("authorize"))
            .expect("redeem");
        Held {
            access,
            refresh,
            code: self.code().expect("authorize"),
            device_code: self.approved_device(),
            magic_link: self
                .id()
                .request_magic_link(&self.realm, &self.email)
                .expect("magic link")
                .token()
                .to_string(),
            access_generation: self
                .id()
                .access_generation(&self.realm, &self.user)
                .expect("access generation"),
            session_context: SessionContext {
                mfa_proof: MfaProof::Proved,
                ..SessionContext::default()
            },
        }
    }

    fn refresh(&self, token: &str) -> Result<TokenPair, IdentityError> {
        self.id().refresh_tokens(
            &self.realm,
            token,
            None,
            Some(&RefreshBindContext {
                authenticated_client_id: Some(self.client.clone()),
                dpop_jti: None,
            }),
        )
    }

    fn accepts(&self, way: Way, held: &Held) -> bool {
        let id = self.id();
        match way {
            Way::ValidateToken => id.validate_token(&self.realm, &held.access).is_ok(),
            Way::UserInfo => id.userinfo(&self.realm, &held.access).is_ok(),
            Way::Introspection => {
                id.introspect_token(
                    &self.realm,
                    &TokenIntrospectionRequest {
                        token: held.access.clone(),
                        token_type_hint: None,
                        introspecting_client_id: None,
                    },
                )
                .expect("introspection answers")
                .active
            }
            Way::Refresh => self.refresh(&held.refresh).is_ok(),
            Way::UnusedCode => self.redeem(&held.code).is_ok(),
            Way::ApprovedDevice => id
                .poll_device_token(&self.realm, &held.device_code, &self.client, None, None)
                .is_ok(),
            Way::MagicLink => id
                .validate_magic_link(&self.realm, &held.magic_link)
                .is_ok(),
            Way::HalfFinishedSignIn => id
                .start_session(
                    &self.realm,
                    &self.user,
                    held.access_generation,
                    &held.session_context,
                )
                .is_ok(),
        }
    }

    fn accepted(&self, ways: &[Way], held: &Held) -> Vec<Way> {
        ways.iter()
            .copied()
            .filter(|way| self.accepts(*way, held))
            .collect()
    }

    fn update_user(&self, request: &UpdateUserRequest) {
        self.id()
            .update_user(&self.realm, &self.user, request)
            .expect("update user");
    }

    fn set_status(&self, status: UserStatus) {
        self.update_user(&UpdateUserRequest {
            status: Some(status),
            ..Default::default()
        });
    }

    fn set_client_status(&self, status: ApplicationStatus) {
        self.id()
            .update_client(
                &self.realm,
                &self.client,
                &UpdateClientRequest {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .expect("update client");
    }

    fn suspend_realm(&self, suspended: bool) {
        self.id()
            .set_realm_suspended(
                &self.realm,
                suspended,
                &AuditContext {
                    actor: Actor::System,
                    metadata: None,
                },
            )
            .expect("suspend realm");
    }
}

#[tokio::test]
async fn nothing_is_refused_before_access_is_cut_off() {
    let rig = Rig::new().await;
    let held = rig.hold();
    assert_eq!(rig.accepted(&ALL_WAYS, &held), ALL_WAYS);
}

#[tokio::test]
async fn every_way_to_cut_off_a_user_is_seen_everywhere() {
    type Cut = fn(&Rig);
    let cuts: [(&str, Cut); 11] = [
        ("disabled", |r| r.set_status(UserStatus::Disabled)),
        ("disabled and enabled again", |r| {
            r.set_status(UserStatus::Disabled);
            r.set_status(UserStatus::Active);
        }),
        ("set back to pending", |r| {
            r.set_status(UserStatus::PendingVerification);
        }),
        ("password changed", |r| {
            r.id()
                .change_password(
                    &r.realm,
                    &r.user,
                    &password(OLD_PASSWORD),
                    &password(NEW_PASSWORD),
                )
                .expect("change password");
        }),
        ("password set by an administrator", |r| {
            r.id()
                .set_password(&r.realm, &r.user, &password(NEW_PASSWORD))
                .expect("set password");
        }),
        ("password reset", |r| {
            let token = r
                .id()
                .request_password_reset(&r.realm, &r.email)
                .expect("request reset")
                .expect("reset token");
            r.id()
                .reset_password_with_token(&r.realm, &token, &password(NEW_PASSWORD))
                .expect("reset password");
        }),
        ("address changed", |r| {
            r.update_user(&UpdateUserRequest {
                email: Some(format!("n-{}@example.com", uuid::Uuid::new_v4())),
                ..Default::default()
            });
        }),
        ("second factor removed", |r| {
            r.id()
                .disable_mfa(&r.realm, &r.user)
                .expect("remove the second factor");
        }),
        ("all sessions revoked", |r| {
            r.id()
                .revoke_all_user_sessions(&r.realm, &r.user, None)
                .expect("revoke all");
        }),
        ("realm suspended and resumed", |r| {
            r.suspend_realm(true);
            r.suspend_realm(false);
        }),
        ("deleted", |r| {
            r.id().delete_user(&r.realm, &r.user).expect("delete user");
        }),
    ];
    let mut leaks = Vec::new();
    for (name, cut) in cuts {
        let rig = Rig::new().await;
        let held = rig.hold();
        cut(&rig);
        let accepted = rig.accepted(&ALL_WAYS, &held);
        if !accepted.is_empty() {
            leaks.push((name, accepted));
        }
    }
    assert!(leaks.is_empty(), "still accepted after: {leaks:?}");
}

#[tokio::test]
async fn every_way_to_cut_off_an_app_is_seen_everywhere() {
    type Cut = fn(&Rig);
    let cuts: [(&str, Cut); 4] = [
        ("archived", |r| {
            r.set_client_status(ApplicationStatus::Archived);
        }),
        ("archived and active again", |r| {
            r.set_client_status(ApplicationStatus::Archived);
            r.set_client_status(ApplicationStatus::Active);
        }),
        ("deleted", |r| {
            r.id()
                .delete_client(&r.realm, &r.client)
                .expect("delete client");
        }),
        ("consent withdrawn", |r| {
            r.id()
                .revoke_consent(&r.realm, &r.user, &r.client, &Actor::User(r.user.clone()))
                .expect("withdraw consent");
        }),
    ];
    let mut leaks = Vec::new();
    for (name, cut) in cuts {
        let rig = Rig::new().await;
        let held = rig.hold();
        cut(&rig);
        let accepted = rig.accepted(&APP_WAYS, &held);
        if !accepted.is_empty() {
            leaks.push((name, accepted));
        }
        assert!(
            rig.id()
                .get_session(&rig.realm, &rig.browser)
                .expect("read the browser session")
                .is_some(),
            "{name}: the browser stays signed in"
        );
    }
    assert!(leaks.is_empty(), "still accepted after: {leaks:?}");
}

#[tokio::test]
async fn a_code_and_a_device_approval_end_with_the_session_that_made_them() {
    let rig = Rig::new().await;
    let held = rig.hold();
    rig.id()
        .revoke_session(&rig.realm, &rig.browser)
        .expect("revoke the browser session");
    assert_eq!(
        rig.accepted(&[Way::UnusedCode, Way::ApprovedDevice], &held),
        []
    );
    assert!(matches!(rig.code(), Err(IdentityError::SessionNotFound)));
}

#[tokio::test]
async fn revoking_the_other_sessions_keeps_the_named_one() {
    let rig = Rig::new().await;
    let held = rig.hold();
    let ended = rig
        .id()
        .revoke_all_user_sessions(&rig.realm, &rig.user, Some(&rig.browser))
        .expect("revoke the others");
    assert_eq!(ended, 1, "the app's session");
    assert_eq!(rig.accepted(&ALL_WAYS, &held), []);
    assert!(rig
        .id()
        .get_session(&rig.realm, &rig.browser)
        .expect("read")
        .is_some());
    let (access, _) = rig
        .redeem(&rig.code().expect("the kept session authorizes"))
        .expect("redeem");
    rig.id()
        .validate_token(&rig.realm, &access)
        .expect("a token made after the cut-off");
}

#[tokio::test]
async fn a_pending_required_action_pauses_the_refresh() {
    let rig = Rig::new().await;
    let held = rig.hold();
    rig.update_user(&UpdateUserRequest {
        add_required_actions: vec![RequiredAction::UpdatePassword],
        ..Default::default()
    });
    assert!(matches!(
        rig.refresh(&held.refresh),
        Err(IdentityError::InvalidGrant { .. })
    ));
    assert_eq!(
        rig.accepted(&[Way::UnusedCode, Way::ApprovedDevice], &held),
        []
    );
    rig.update_user(&UpdateUserRequest {
        remove_required_actions: vec![RequiredAction::UpdatePassword],
        ..Default::default()
    });
    rig.refresh(&held.refresh)
        .expect("the same refresh token works when the action is done");
}

#[tokio::test]
async fn a_verification_link_confirms_only_the_address_it_was_sent_to() {
    let rig = Rig::new().await;
    let link = rig
        .id()
        .issue_email_verification_token(&rig.realm, &rig.user)
        .expect("issue verification");
    rig.update_user(&UpdateUserRequest {
        email: Some("somebody-else@example.com".to_string()),
        ..Default::default()
    });
    assert!(matches!(
        rig.id().verify_email_token(&rig.realm, &link),
        Err(IdentityError::VerificationTokenInvalid)
    ));
}

struct Member {
    rig: Rig,
    org: OrganizationId,
    access: String,
}

impl Member {
    async fn new() -> Self {
        let rig = Rig::new().await;
        let org = rig
            .id()
            .create_organization(
                &rig.realm,
                &CreateOrganizationRequest {
                    name: "Team".to_string(),
                    slug: "team".to_string(),
                    ..Default::default()
                },
            )
            .expect("create organization")
            .id()
            .clone();
        rig.id()
            .add_member(&rig.realm, &org, &rig.user, OrganizationRole::Member)
            .expect("add member");
        let scope = Scope::Org {
            org_id: org.clone(),
        };
        let role = rig
            .h
            .rbac()
            .create_role(
                &rig.realm,
                &CreateRoleRequest {
                    name: "team-manager".to_string(),
                    permissions: vec![Permission::new("team.manage").expect("permission")],
                    scope_kind: hearth::rbac::RoleScopeKind::Any,
                    ..Default::default()
                },
            )
            .expect("create role");
        rig.h
            .rbac()
            .assign_role(
                &rig.realm,
                &AssignRoleRequest {
                    subject: Subject::User(rig.user.clone()),
                    role_id: role.id,
                    scope: scope.clone(),
                    assigned_by: None,
                },
            )
            .expect("assign role");
        rig.h
            .rbac()
            .grant_user_permission(
                &rig.realm,
                &UserPermissionGrant {
                    realm_id: rig.realm.clone(),
                    user_id: rig.user.clone(),
                    permission: Permission::new("team.view").expect("permission"),
                    scope,
                    granted_at: rig.h.clock_arc().now(),
                    granted_by: None,
                },
            )
            .expect("grant permission");
        let access = rig
            .id()
            .issue_tokens_with_context(
                &rig.realm,
                &rig.user,
                &rig.browser,
                &TokenIssuanceContext {
                    oid: Some(org.as_uuid().to_string()),
                    ..Default::default()
                },
            )
            .expect("issue tokens")
            .access_token()
            .to_string();
        Self { rig, org, access }
    }

    fn allowed(&self, permission: &str) -> bool {
        self.rig
            .id()
            .decide_token_permission(
                &self.rig.realm,
                &DecidePermissionRequest {
                    token: self.access.clone(),
                    permission: permission.to_string(),
                    organization_id: Some(self.org.as_uuid().to_string()),
                    resource: None,
                },
            )
            .expect("decide")
            .allowed
    }
}

#[tokio::test]
async fn a_removed_member_loses_what_the_organization_gave() {
    let member = Member::new().await;
    assert!(member.allowed("team.manage") && member.allowed("team.view"));

    let id = member.rig.id();
    id.remove_member(&member.rig.realm, &member.org, &member.rig.user)
        .expect("remove member");
    assert!(!member.allowed("team.manage") && !member.allowed("team.view"));

    id.add_member(
        &member.rig.realm,
        &member.org,
        &member.rig.user,
        OrganizationRole::Member,
    )
    .expect("add the member again");
    assert!(
        !member.allowed("team.manage") && !member.allowed("team.view"),
        "earlier roles and permissions do not come back"
    );
}

#[tokio::test]
async fn an_app_that_is_active_again_gets_working_tokens() {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_800_000_000_000_000,
    )));
    let h = TestHarness::in_process_with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("harness");
    let rig = Rig::on(h);
    rig.id()
        .update_realm(
            &rig.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    access_token_ttl_micros: Some(60_000_000),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .expect("shorten the token lifetime");
    let (before, _) = rig.redeem(&rig.code().expect("authorize")).expect("redeem");

    rig.set_client_status(ApplicationStatus::Archived);
    clock.advance(1_000_000);
    rig.set_client_status(ApplicationStatus::Active);

    let (after, _) = rig.redeem(&rig.code().expect("authorize")).expect("redeem");
    rig.id()
        .validate_token(&rig.realm, &after)
        .expect("a token issued after the app came back works");
    assert!(matches!(
        rig.id().validate_token(&rig.realm, &before),
        Err(IdentityError::InvalidToken)
    ));
}
