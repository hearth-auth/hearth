use std::collections::BTreeSet;

use hearth::core::{ClientId, RealmId, UserId};
use hearth::identity::{
    ClientCredentialsRequest, ClientTrustLevel, CreateRealmRequest, CreateUserRequest,
    DeviceAuthorizationRequest, IdentityError, MfaProof, RealmConfig, RegisterClientRequest,
    Rfc8693Request, SessionContext, TokenIssuanceContext, UpdateClientRequest, UpdateRealmRequest,
};
use hearth_test_support::common;

const SECRET: &str = "second-factor-secret-0123456789";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

struct Fx {
    h: common::TestHarness,
    realm: RealmId,
    user: UserId,
    app: ClientId,
}

struct Grant {
    refresh_token: String,
    subject_token: String,
    device_code: String,
}

fn without_rule() -> RealmConfig {
    RealmConfig {
        mfa_required: Some(false).into(),
        ..RealmConfig::default()
    }
}

async fn fx() -> Fx {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = h
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("at-once-{}", uuid::Uuid::new_v4()),
            config: Some(without_rule()),
        })
        .expect("realm")
        .id()
        .clone();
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
        .expect("user")
        .id()
        .clone();
    let app = register(&h, &realm);
    Fx {
        h,
        realm,
        user,
        app,
    }
}

fn register(h: &common::TestHarness, realm: &RealmId) -> ClientId {
    h.identity()
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: format!("c-{}", uuid::Uuid::new_v4()),
                client_secret: Some(SECRET.into()),
                grant_types: vec![
                    DEVICE_GRANT.into(),
                    EXCHANGE_GRANT.into(),
                    "refresh_token".into(),
                    "client_credentials".into(),
                ],
                trust_level: ClientTrustLevel::FirstParty,
                require_consent: false,
                ..RegisterClientRequest::default()
            },
        )
        .expect("client")
        .client_id()
        .clone()
}

fn is_invalid_grant(result: &Result<(), IdentityError>) -> bool {
    matches!(result, Err(IdentityError::InvalidGrant { .. }))
}

impl Fx {
    fn set_realm(&self, config: RealmConfig) {
        self.h
            .identity()
            .update_realm(
                &self.realm,
                &UpdateRealmRequest {
                    config: Some(config),
                    ..UpdateRealmRequest::default()
                },
            )
            .expect("update realm");
    }

    fn require_second_factor(&self) {
        self.set_realm(RealmConfig {
            mfa_required: Some(true).into(),
            ..RealmConfig::default()
        });
    }

    fn grant(&self, app: &ClientId, proof: MfaProof) -> Grant {
        let id = self.h.identity();
        let session = id
            .create_session(
                &self.realm,
                &self.user,
                &SessionContext {
                    mfa_proof: proof,
                    ..SessionContext::default()
                },
            )
            .expect("session");
        let tokens = id
            .issue_tokens_with_context(
                &self.realm,
                &self.user,
                session.id(),
                &TokenIssuanceContext {
                    client_id: Some(app.clone()),
                    granted_scopes: BTreeSet::from(["openid".to_string()]),
                    ..TokenIssuanceContext::default()
                },
            )
            .expect("tokens");
        let device = id
            .device_authorize(
                &self.realm,
                &DeviceAuthorizationRequest {
                    client_id: app.clone(),
                    scope: Some("openid".into()),
                    resource: None,
                },
            )
            .expect("device authorization");
        id.approve_device_from_session(&self.realm, &device.user_code, session.id(), None)
            .expect("approval");
        Grant {
            refresh_token: tokens.refresh_token().to_string(),
            subject_token: tokens.access_token().to_string(),
            device_code: device.device_code,
        }
    }

    fn refresh(&self, app: &ClientId, grant: &Grant) -> Result<(), IdentityError> {
        self.h
            .identity()
            .refresh_tokens(
                &self.realm,
                &grant.refresh_token,
                None,
                Some(&hearth::identity::RefreshBindContext {
                    authenticated_client_id: Some(app.clone()),
                    ..Default::default()
                }),
            )
            .map(drop)
    }

    fn redeem(&self, app: &ClientId, grant: &Grant) -> Result<(), IdentityError> {
        self.h
            .identity()
            .poll_device_token(&self.realm, &grant.device_code, app, None, None)
            .map(drop)
    }

    fn exchange(&self, app: &ClientId, subject_token: &str) -> Result<(), IdentityError> {
        self.h
            .identity()
            .rfc8693_token_exchange(
                &self.realm,
                &Rfc8693Request {
                    client_id: app.clone(),
                    subject_token: subject_token.to_string(),
                    subject_token_type: "urn:ietf:params:oauth:token-type:access_token".into(),
                    actor_token: None,
                    actor_token_type: None,
                    requested_token_type: None,
                    scope: None,
                    resource: None,
                    audience: None,
                    dpop_jkt: None,
                    dpop_jti: None,
                },
            )
            .map(drop)
    }

    fn assert_served(&self, app: &ClientId, grant: &Grant) {
        self.exchange(app, &grant.subject_token).expect("exchange");
        self.refresh(app, grant).expect("refresh");
        self.redeem(app, grant).expect("device code");
    }

    fn assert_refused(&self, app: &ClientId, grant: &Grant) {
        assert!(is_invalid_grant(&self.exchange(app, &grant.subject_token)));
        assert!(is_invalid_grant(&self.refresh(app, grant)));
        assert!(is_invalid_grant(&self.redeem(app, grant)));
    }
}

#[tokio::test]
async fn a_new_rule_of_the_realm_spares_who_proved_a_factor() {
    let f = fx().await;
    let proved = f.grant(&f.app, MfaProof::Proved);
    let unproved = f.grant(&f.app, MfaProof::None);
    f.require_second_factor();
    f.assert_refused(&f.app, &unproved);
    f.assert_served(&f.app, &proved);
}

#[tokio::test]
async fn a_refusal_uses_nothing_up() {
    let f = fx().await;
    let grant = f.grant(&f.app, MfaProof::None);
    f.require_second_factor();
    f.assert_refused(&f.app, &grant);
    f.set_realm(without_rule());
    f.assert_served(&f.app, &grant);
}

#[tokio::test]
async fn a_rule_of_one_app_holds_for_that_app_only() {
    let f = fx().await;
    let other = register(&f.h, &f.realm);
    let here = f.grant(&f.app, MfaProof::None);
    let there = f.grant(&other, MfaProof::None);
    f.h.identity()
        .update_client(
            &f.realm,
            &f.app,
            &UpdateClientRequest {
                mfa_required: Some(Some(true)),
                ..UpdateClientRequest::default()
            },
        )
        .expect("update client");
    f.assert_refused(&f.app, &here);
    f.assert_served(&other, &there);
}

#[tokio::test]
async fn an_exchange_follows_the_rule_of_the_app_that_gets_the_token() {
    let f = fx().await;
    let strict = register(&f.h, &f.realm);
    f.h.identity()
        .update_client(
            &f.realm,
            &strict,
            &UpdateClientRequest {
                mfa_required: Some(Some(true)),
                ..UpdateClientRequest::default()
            },
        )
        .expect("strict app");
    f.h.identity()
        .update_client(
            &f.realm,
            &f.app,
            &UpdateClientRequest {
                token_exchange_clients: Some(vec![strict.clone()]),
                ..UpdateClientRequest::default()
            },
        )
        .expect("allow the exchange");
    let unproved = f.grant(&f.app, MfaProof::None);
    let proved = f.grant(&f.app, MfaProof::Proved);
    assert!(is_invalid_grant(
        &f.exchange(&strict, &unproved.subject_token)
    ));
    f.exchange(&strict, &proved.subject_token)
        .expect("a proved factor counts for the other app");
}

#[tokio::test]
async fn a_passkey_rule_asks_for_the_passkey() {
    let f = fx().await;
    let by_code = f.grant(&f.app, MfaProof::Proved);
    let by_passkey = f.grant(&f.app, MfaProof::ProvedWebAuthn);
    f.set_realm(RealmConfig {
        webauthn_required: Some(true),
        ..without_rule()
    });
    f.assert_refused(&f.app, &by_code);
    f.assert_served(&f.app, &by_passkey);
}

#[tokio::test]
async fn a_token_without_a_user_has_no_factor_to_prove() {
    let f = fx().await;
    f.require_second_factor();
    let machine =
        f.h.identity()
            .client_credentials_token(
                &f.realm,
                &ClientCredentialsRequest {
                    client_id: f.app.clone(),
                    client_secret: Some(SECRET.into()),
                    scope: Some("openid".into()),
                    dpop_jkt: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    resource: None,
                },
            )
            .expect("machine token");
    f.exchange(&f.app, machine.access_token())
        .expect("exchange");
}
