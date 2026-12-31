use std::collections::BTreeSet;

use hearth::core::{ClientId, RealmId, Uri, UserId};
use hearth::identity::{
    ClientCredentialsRequest, ClientTrustLevel, ConsentGrant, ConsentKey, ConsentSurface,
    CreateRealmRequest, CreateUserRequest, IdentityError, RealmConfig, RegisterClientRequest,
    RegisterProtectedResourceRequest, Rfc8693Request, SessionContext, TokenIssuanceContext,
    UpdateClientRequest, UpdateRealmRequest,
};
use hearth::rbac::{
    AssignRoleRequest, CreateRoleRequest, Permission, ProtectedResource, Scope, ScopeBundle,
    ScopeSpec, Subject,
};
use hearth_test_support::common;

const MAIL: &str = "tool.mail.invoke";
const READ: &str = "tool.read.invoke";
const DOCS: &str = "docs.view";
const SECRET: &str = "exchanger-secret-0123456789";
const TARGET: &str = "https://tools.example.com";

struct Fx {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    app: ClientId,
}

fn permissions(names: &[&str]) -> Vec<Permission> {
    names.iter().map(|n| Permission::new(*n).unwrap()).collect()
}

async fn fx() -> Fx {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("limits-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .unwrap()
        .id()
        .clone();
    let scope = |name: &str, held: &[&str]| ScopeSpec {
        name: name.into(),
        permissions: Some(held.iter().map(ToString::to_string).collect()),
    };
    h.rbac()
        .reconcile_scopes(
            &realm,
            &[
                scope("tools:use", &[MAIL, READ, DOCS]),
                scope("letters:use", &[MAIL]),
            ],
        )
        .unwrap();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "u@example.com".into(),
                display_name: "U".into(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    let role = h
        .rbac()
        .create_role(
            &realm,
            &CreateRoleRequest {
                name: "caller".into(),
                permissions: permissions(&[MAIL, READ, DOCS]),
                ..CreateRoleRequest::default()
            },
        )
        .unwrap()
        .id;
    h.rbac()
        .assign_role(
            &realm,
            &AssignRoleRequest {
                subject: Subject::User(user.clone()),
                role_id: role,
                scope: Scope::Realm,
                assigned_by: None,
            },
        )
        .unwrap();
    let app = client(&h, &realm, ClientTrustLevel::FirstParty);
    Fx {
        h,
        realm,
        user,
        app,
    }
}

fn client(h: &common::TestHarness, realm: &RealmId, trust_level: ClientTrustLevel) -> ClientId {
    h.identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("c-{}", uuid::Uuid::new_v4()),
                client_secret: Some(SECRET.into()),
                grant_types: vec![
                    "urn:ietf:params:oauth:grant-type:token-exchange".into(),
                    "client_credentials".into(),
                ],
                trust_level,
                require_consent: trust_level == ClientTrustLevel::ThirdParty,
                ..RegisterClientRequest::default()
            },
        )
        .unwrap()
        .client_id()
        .clone()
}

impl Fx {
    fn subject(&self, client: Option<&ClientId>, scopes: &[&str]) -> String {
        let session = self
            .h
            .identity()
            .create_session(&self.realm, &self.user, &SessionContext::default())
            .unwrap();
        self.h
            .identity()
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: client.cloned(),
                    granted_scopes: scopes
                        .iter()
                        .map(ToString::to_string)
                        .collect::<BTreeSet<_>>(),
                    ..TokenIssuanceContext::default()
                },
            )
            .unwrap()
            .access_token()
            .to_string()
    }

    fn request(exchanger: &ClientId, subject: &str) -> Rfc8693Request {
        Rfc8693Request {
            client_id: exchanger.clone(),
            subject_token: subject.into(),
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: None,
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        }
    }

    fn exchange(&self, request: &Rfc8693Request) -> Result<(String, String), IdentityError> {
        self.h
            .identity()
            .rfc8693_token_exchange(&self.realm, request)
            .map(|r| (r.access_token, r.scope))
    }

    fn permissions_of(&self, token: &str) -> Vec<String> {
        let claims = self
            .h
            .identity()
            .validate_resource_token(&self.realm, token)
            .unwrap();
        let mut held = claims.permissions.clone();
        held.sort();
        held
    }

    fn define_target(&self) {
        self.h
            .identity()
            .register_protected_resource(
                &self.realm,
                &RegisterProtectedResourceRequest {
                    resource_uri: TARGET.into(),
                    display_name: "Tools".into(),
                    scopes: vec!["tools:use".into()],
                    required_claims: Vec::new(),
                    introspection_client_id: None,
                },
            )
            .unwrap();
        self.h
            .rbac()
            .reconcile_protected_resources(
                &self.realm,
                &[ProtectedResource {
                    resource_uri: TARGET.into(),
                    display_name: "Tools".into(),
                    scopes: vec![ScopeBundle {
                        name: "tools:use".into(),
                        display_name: "Tools".into(),
                        description: None,
                        permissions: permissions(&[READ]),
                    }],
                }],
            )
            .unwrap();
    }
}

fn target() -> Uri {
    Uri::try_from(TARGET.to_string()).unwrap()
}

fn oauth_error(result: Result<(String, String), IdentityError>) -> &'static str {
    match result.unwrap_err() {
        IdentityError::TokenExchangeRejected { oauth_error, .. } => oauth_error,
        IdentityError::EmptyScopeIntersection => "invalid_scope",
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_delegated_token_carries_the_users_tools_and_nothing_else() {
    let f = fx().await;
    let subject = f.subject(Some(&f.app), &["tools:use"]);
    assert!(f.permissions_of(&subject).iter().any(|p| p == DOCS));
    let (token, _) = f.exchange(&Fx::request(&f.app, &subject)).unwrap();
    assert_eq!(f.permissions_of(&token), [MAIL, READ]);

    let mut narrow = Fx::request(
        &f.app,
        &f.subject(Some(&f.app), &["tools:use", "letters:use"]),
    );
    narrow.scope = Some("letters:use".into());
    let (token, scope) = f.exchange(&narrow).unwrap();
    assert_eq!(scope, "letters:use");
    assert_eq!(f.permissions_of(&token), [MAIL]);
}

#[tokio::test]
async fn a_scope_without_permissions_delegates_no_tool() {
    let f = fx().await;
    let subject = f.subject(Some(&f.app), &["openid"]);
    assert!(f.permissions_of(&subject).iter().any(|p| p == MAIL));
    let (token, _) = f.exchange(&Fx::request(&f.app, &subject)).unwrap();
    assert_eq!(f.permissions_of(&token), [""; 0]);
}

#[tokio::test]
async fn only_a_listed_client_exchanges_another_apps_token() {
    let f = fx().await;
    let other = client(&f.h, &f.realm, ClientTrustLevel::FirstParty);
    let subject = f.subject(Some(&f.app), &["tools:use"]);
    let request = Fx::request(&other, &subject);
    assert_eq!(oauth_error(f.exchange(&request)), "unauthorized_client");

    f.h.identity()
        .update_client(
            &f.realm,
            &f.app,
            &UpdateClientRequest {
                token_exchange_clients: Some(vec![other.clone()]),
                ..UpdateClientRequest::default()
            },
        )
        .unwrap();
    let (delegated, _) = f.exchange(&request).unwrap();

    let onward = Fx::request(&f.app, &delegated);
    assert_eq!(
        oauth_error(f.exchange(&onward)),
        "unauthorized_client",
        "a delegated token belongs to the actor it was issued to"
    );
    f.exchange(&Fx::request(&other, &delegated)).unwrap();

    let session_token = f.subject(None, &["tools:use"]);
    assert_eq!(
        oauth_error(f.exchange(&Fx::request(&other, &session_token))),
        "invalid_grant"
    );
}

#[tokio::test]
async fn a_revoked_delegation_is_not_made_again_from_the_same_token() {
    let f = fx().await;
    let other = client(&f.h, &f.realm, ClientTrustLevel::FirstParty);
    f.h.identity()
        .update_client(
            &f.realm,
            &f.app,
            &UpdateClientRequest {
                token_exchange_clients: Some(vec![other.clone()]),
                ..UpdateClientRequest::default()
            },
        )
        .unwrap();
    let subject = f.subject(Some(&f.app), &["tools:use"]);
    f.exchange(&Fx::request(&other, &subject)).unwrap();
    let user = f.user.to_string();
    let listed =
        f.h.identity()
            .list_delegation_grants(&f.realm, &user)
            .unwrap();
    f.h.identity()
        .revoke_delegation_grant(&f.realm, &listed[0].delegation_id, &user)
        .unwrap();

    assert_eq!(
        oauth_error(f.exchange(&Fx::request(&other, &subject))),
        "invalid_grant"
    );
    f.exchange(&Fx::request(&f.app, &subject)).unwrap();
    let new_grant = f.subject(Some(&f.app), &["tools:use"]);
    f.exchange(&Fx::request(&other, &new_grant)).unwrap();
}

#[tokio::test]
async fn an_actor_token_without_a_scope_allows_nothing() {
    let f = fx().await;
    let actor =
        f.h.identity()
            .client_credentials_token(
                &f.realm,
                &ClientCredentialsRequest {
                    client_id: f.app.clone(),
                    client_secret: Some(SECRET.into()),
                    scope: None,
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .unwrap()
            .access_token()
            .to_string();
    let mut request = Fx::request(&f.app, &f.subject(Some(&f.app), &["tools:use"]));
    request.actor_token = Some(actor);
    request.actor_token_type = Some("urn:ietf:params:oauth:token-type:jwt".into());
    assert_eq!(oauth_error(f.exchange(&request)), "invalid_scope");
}

#[tokio::test]
async fn a_new_target_gives_a_scope_its_own_meaning() {
    let f = fx().await;
    f.define_target();
    let mut request = Fx::request(
        &f.app,
        &f.subject(Some(&f.app), &["tools:use", "letters:use"]),
    );
    request.resource = Some(TARGET.into());
    let (token, scope) = f.exchange(&request).unwrap();
    assert_eq!(scope, "tools:use", "the target does not define letters:use");
    assert_eq!(f.permissions_of(&token), [READ]);

    request.scope = Some("letters:use".into());
    assert_eq!(oauth_error(f.exchange(&request)), "invalid_scope");
}

#[tokio::test]
async fn a_third_party_app_needs_the_users_consent_for_the_new_target() {
    let f = fx().await;
    f.define_target();
    let app = client(&f.h, &f.realm, ClientTrustLevel::ThirdParty);
    let mut request = Fx::request(&app, &f.subject(Some(&app), &["tools:use"]));
    request.resource = Some(TARGET.into());
    assert_eq!(oauth_error(f.exchange(&request)), "invalid_grant");

    f.h.identity()
        .grant_consent(
            &f.realm,
            &ConsentGrant {
                key: ConsentKey {
                    user_id: f.user.clone(),
                    client_id: app,
                    org_id: None,
                    resource: Some(target()),
                },
                scopes: vec!["tools:use".into()],
                via: ConsentSurface::Web,
            },
        )
        .unwrap();
    f.exchange(&request).unwrap();
}

#[tokio::test]
async fn a_bound_actor_token_needs_its_proof() {
    let f = fx().await;
    let actor =
        f.h.identity()
            .client_credentials_token(
                &f.realm,
                &ClientCredentialsRequest {
                    client_id: f.app.clone(),
                    client_secret: Some(SECRET.into()),
                    scope: Some("openid".into()),
                    dpop_jkt: Some("key-of-the-actor".into()),
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .unwrap()
            .access_token()
            .to_string();
    let mut request = Fx::request(&f.app, &f.subject(Some(&f.app), &["openid"]));
    request.actor_token = Some(actor);
    request.actor_token_type = Some("urn:ietf:params:oauth:token-type:jwt".into());
    for proof in [None, Some("another-key".to_string())] {
        request.dpop_jkt = proof;
        assert_eq!(oauth_error(f.exchange(&request)), "invalid_grant");
    }
    request.dpop_jkt = Some("key-of-the-actor".into());
    f.exchange(&request).unwrap();
}

#[tokio::test]
async fn an_exchanged_token_lasts_as_long_as_the_realm_says() {
    const REALM_SECS: i64 = 120;
    let f = fx().await;
    let subject = f.subject(Some(&f.app), &["openid"]);
    f.h.identity()
        .update_realm(
            &f.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    access_token_ttl_micros: Some(REALM_SECS * 1_000_000),
                    mfa_required: Some(false).into(),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .unwrap();
    let answer =
        f.h.identity()
            .rfc8693_token_exchange(&f.realm, &Fx::request(&f.app, &subject))
            .unwrap();
    assert_eq!(answer.expires_in, REALM_SECS);
}
