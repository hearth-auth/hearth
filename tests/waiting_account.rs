use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hearth::audit::{AuditAction, AuditQuery};
use hearth::core::{RealmId, UserId};
use hearth::identity::{
    CleartextPassword, CreateUserRequest, IdentityError, ImportUserRequest, RegisterUserRequest,
    RegistrationPolicy, SessionContext, UpdateRealmRequest, UpdateUserRequest, UserStatus,
    VerificationOrigin,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{AssignRoleRequest, Scope, Subject};
use hearth_test_support::common::TestHarness;
use hearth_test_support::connector::{register_connector, ISSUER};
use tower::ServiceExt as _;

const EMAIL: &str = "new@corp.example";

struct Rig {
    harness: TestHarness,
    realm: RealmId,
}

impl Rig {
    async fn new() -> Self {
        let harness = TestHarness::in_process().await.expect("harness");
        let realm = harness.create_realm();
        harness.rbac().seed_realm(&realm).expect("seed");
        let mut config = harness
            .identity()
            .get_realm(&realm)
            .expect("look up realm")
            .expect("realm exists")
            .config()
            .clone();
        config.registration_policy = Some(RegistrationPolicy::Open);
        harness
            .identity()
            .update_realm(
                &realm,
                &UpdateRealmRequest {
                    config: Some(config),
                    ..Default::default()
                },
            )
            .expect("open registration");
        Self { harness, realm }
    }

    fn register(&self) -> (UserId, String) {
        let registered = self
            .harness
            .identity()
            .register_user(
                &self.realm,
                &RegisterUserRequest {
                    email: EMAIL.to_string(),
                    display_name: "Registrant".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    password: chosen(),
                    invitation_token: None,
                    client_ip: None,
                },
            )
            .expect("register");
        (
            registered.user_id,
            registered.verification_token.expect("token"),
        )
    }

    fn create(&self, email: &str) -> UserId {
        self.harness
            .identity()
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: email.to_string(),
                    display_name: "Created".to_string(),
                    ..Default::default()
                },
            )
            .expect("create user")
            .id()
            .clone()
    }

    fn set_status(&self, user: &UserId, status: UserStatus) {
        self.harness
            .identity()
            .update_user(
                &self.realm,
                user,
                &UpdateUserRequest {
                    status: Some(status),
                    ..Default::default()
                },
            )
            .expect("set status");
    }

    fn opens(&self, user: &UserId) -> bool {
        match self
            .harness
            .identity()
            .verify_password(&self.realm, user, &chosen())
        {
            Ok(matches) => matches,
            Err(IdentityError::InvalidCredential { .. }) => false,
            Err(e) => panic!("verify password: {e}"),
        }
    }
}

fn chosen() -> CleartextPassword {
    CleartextPassword::from_string("a-long-chosen-password-1".to_string())
}

#[tokio::test]
async fn a_new_status_ends_what_was_set_before_the_address_was_verified() {
    for steps in [
        vec![UserStatus::Active],
        vec![UserStatus::Disabled, UserStatus::Active],
    ] {
        let rig = Rig::new().await;
        let identity = rig.harness.identity();
        let (user, verification) = rig.register();
        let magic = identity
            .request_magic_link(&rig.realm, EMAIL)
            .expect("request magic link");
        let reset = identity
            .request_password_reset(&rig.realm, EMAIL)
            .expect("request reset")
            .expect("reset link");
        assert!(rig.opens(&user), "before the change");

        for status in &steps {
            rig.set_status(&user, *status);
        }

        assert!(!rig.opens(&user), "{steps:?}");
        assert!(
            matches!(
                identity.verify_email_token_from(
                    &rig.realm,
                    &verification,
                    VerificationOrigin::SameBrowser
                ),
                Err(IdentityError::VerificationTokenInvalid)
            ),
            "the verification link ended: {steps:?}"
        );
        assert!(
            matches!(
                identity.validate_magic_link(&rig.realm, magic.token()),
                Err(IdentityError::MagicLinkTokenInvalid)
            ),
            "the magic link ended: {steps:?}"
        );
        assert!(
            matches!(
                identity.reset_password_with_token(&rig.realm, &reset, &chosen()),
                Err(IdentityError::PasswordResetTokenInvalid)
            ),
            "the reset link ended: {steps:?}"
        );

        let reset = identity
            .request_password_reset(&rig.realm, EMAIL)
            .expect("request reset")
            .expect("a new reset link");
        identity
            .reset_password_with_token(&rig.realm, &reset, &chosen())
            .expect("a link requested afterwards works");
        assert!(rig.opens(&user));
    }
}

#[tokio::test]
async fn the_audit_log_names_the_kinds_of_methods_that_were_removed() {
    let rig = Rig::new().await;
    let (user, _) = rig.register();
    let provider = register_connector(rig.harness.identity(), &rig.realm);
    rig.harness
        .identity()
        .link_external_identity(&rig.realm, &user, &provider, ISSUER, "ext-registrant")
        .expect("link");

    rig.set_status(&user, UserStatus::Active);

    let mut query = AuditQuery::for_realm(rig.realm.clone());
    query.action = Some(AuditAction::CredentialChanged);
    let events = rig.harness.audit().query(&query).expect("audit log");
    let removed: Vec<_> = events
        .iter()
        .filter_map(|event| event.metadata.as_ref())
        .map(|metadata| metadata["removed"].clone())
        .collect();
    assert_eq!(removed, [serde_json::json!(["password", "provider_link"])]);
}

#[tokio::test]
async fn an_update_that_leaves_the_account_waiting_removes_nothing() {
    let rig = Rig::new().await;
    let (user, verification) = rig.register();
    rig.harness
        .identity()
        .update_user(
            &rig.realm,
            &user,
            &UpdateUserRequest {
                display_name: Some("Renamed".to_string()),
                status: Some(UserStatus::PendingVerification),
                ..Default::default()
            },
        )
        .expect("rename");

    assert!(rig.opens(&user));
    rig.harness
        .identity()
        .verify_email_token_from(&rig.realm, &verification, VerificationOrigin::SameBrowser)
        .expect("the verification link still works");
}

#[tokio::test]
async fn an_account_set_back_to_waiting_keeps_its_password_and_loses_its_open_links() {
    let rig = Rig::new().await;
    let identity = rig.harness.identity();
    let user = rig.create("created@corp.example");
    identity
        .set_password(&rig.realm, &user, &chosen())
        .expect("an administrator sets the password");
    let magic = identity
        .request_magic_link(&rig.realm, "created@corp.example")
        .expect("request magic link");

    rig.set_status(&user, UserStatus::PendingVerification);
    assert!(matches!(
        identity.validate_magic_link(&rig.realm, magic.token()),
        Err(IdentityError::MagicLinkTokenInvalid)
    ));
    rig.set_status(&user, UserStatus::Active);
    assert!(rig.opens(&user), "an administrator chose this password");

    let (registered, verification) = rig.register();
    identity
        .verify_email_token_from(&rig.realm, &verification, VerificationOrigin::SameBrowser)
        .expect("verify");
    rig.set_status(&registered, UserStatus::PendingVerification);
    rig.set_status(&registered, UserStatus::Active);
    assert!(rig.opens(&registered), "the owner verified the address");
}

#[tokio::test]
async fn an_imported_waiting_account_follows_the_same_rule_and_an_active_one_keeps_its_password() {
    let rig = Rig::new().await;
    let identity = rig.harness.identity();
    let source = rig.create("source@corp.example");
    identity
        .set_password(&rig.realm, &source, &chosen())
        .expect("set password");
    let mut hash = String::new();
    identity
        .export_all_credentials(&rig.realm, &mut |credential| {
            hash = credential.phc_string;
            std::ops::ControlFlow::Continue(())
        })
        .expect("export");

    for (status, keeps) in [
        (UserStatus::PendingVerification, false),
        (UserStatus::Active, true),
    ] {
        let user = identity
            .import_user(
                &rig.realm,
                &ImportUserRequest {
                    id: None,
                    email: format!("{keeps}@corp.example"),
                    display_name: "Imported".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    status,
                    credential: Some(hearth::identity::RawCredential {
                        pepper_version: None,
                        phc_string: hash.clone(),
                        created_at_micros: None,
                    }),
                    attributes: std::collections::BTreeMap::new(),
                    restored: None,
                },
            )
            .expect("import")
            .id()
            .clone();
        assert!(rig.opens(&user), "an import brings the password along");
        rig.set_status(&user, UserStatus::Disabled);
        rig.set_status(&user, UserStatus::Active);
        assert_eq!(rig.opens(&user), keeps, "{status:?}");
    }
}

#[tokio::test]
async fn the_admin_api_says_which_sign_in_methods_a_new_status_removed() {
    let rig = Rig::new().await;
    let identity = rig.harness.identity();
    let admin = rig.create("admin@corp.example");
    let role = rig
        .harness
        .rbac()
        .get_role_by_name(&rig.realm, "realm.admin")
        .expect("look up role")
        .expect("seeded role");
    rig.harness
        .rbac()
        .assign_role(
            &rig.realm,
            &AssignRoleRequest {
                subject: Subject::User(admin.clone()),
                role_id: role.id,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .expect("assign role");
    let session = identity
        .create_session(&rig.realm, &admin, &SessionContext::default())
        .expect("session");
    let token = identity
        .issue_tokens(&rig.realm, &admin, session.id())
        .expect("tokens")
        .access_token()
        .to_string();
    let app = router(Arc::new(AppState::new(
        rig.harness.identity_arc(),
        rig.harness.rbac_arc(),
        rig.harness.audit_arc(),
        rig.harness.clock_arc(),
    )));
    let (user, _) = rig.register();

    for (status, removed) in [
        ("USER_STATUS_DISABLED", Some("password")),
        ("USER_STATUS_ACTIVE", None),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/admin/users/{}", user.as_uuid()))
                    .header("Authorization", format!("Bearer {token}"))
                    .header("X-Realm-ID", rig.realm.as_uuid().to_string())
                    .header("Content-Type", "application/json")
                    .body(Body::from(format!(r#"{{"status":"{status}"}}"#)))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK, "{status}");
        assert_eq!(
            response
                .headers()
                .get("hearth-removed-sign-in-methods")
                .map(|v| v.to_str().expect("text")),
            removed,
            "{status}"
        );
    }
    assert!(!rig.opens(&user));
}
