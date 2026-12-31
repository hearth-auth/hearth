use hearth_test_support::common;

use std::collections::BTreeMap;

use hearth::core::{IdpId, RealmId, Timestamp, UserId};
use hearth::identity::federation::{
    compute_confirm_ticket_mac, verify_confirm_ticket_mac, verify_id_token_claims,
    ConfirmLinkTicket, ExternalIdentity, FederationSecret, IdTokenClaims, IdpConfig, IdpKind,
    StateBag,
};
use hearth::identity::{CreateRealmRequest, CreateUserRequest, IdentityError};

use common::TestHarness;

const ISSUER: &str = "https://idp.example";

fn oidc_config(realm_id: &RealmId, idp_id: &IdpId, name: &str) -> IdpConfig {
    IdpConfig {
        id: idp_id.clone(),
        realm_id: realm_id.clone(),
        name: name.to_string(),
        kind: IdpKind::Oidc,
        display_name: name.to_string(),
        issuer: ISSUER.to_string(),
        authorization_endpoint: "https://idp.example/auth".to_string(),
        token_endpoint: "https://idp.example/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "c".to_string(),
        client_secret: FederationSecret::new("s".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: IdpConfig::default_leeway_seconds(),
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        disabled: false,
        allow_new_users: false,
        apple: None,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
    }
}

fn realm_named(h: &TestHarness, name: &str) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: name.to_string(),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

#[tokio::test]
async fn state_token_cannot_be_consumed_twice() {
    let h = TestHarness::in_process().await.unwrap();
    let realm = realm_named(&h, "demo");
    let idp = IdpId::generate();
    h.identity()
        .register_idp(&oidc_config(&realm, &idp, "g"))
        .unwrap();
    let bag = StateBag {
        state_token: "replay".to_string(),
        realm_id: realm.clone(),
        idp_id: idp,
        nonce: "n".to_string(),
        pkce_verifier: "v".to_string(),
        return_to: "/".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        apple_user_json: None,
        fresh: None,
        replaces: None,
    };
    h.identity().put_federation_state(&bag).unwrap();
    h.identity()
        .take_federation_state(&realm, "replay")
        .expect("first take");
    let err = h
        .identity()
        .take_federation_state(&realm, "replay")
        .unwrap_err();
    assert!(matches!(err, IdentityError::FederationInvalidState));
}

#[tokio::test]
async fn state_token_put_in_one_realm_is_invisible_to_another() {
    let h = TestHarness::in_process().await.unwrap();
    let realm_a = realm_named(&h, "a");
    let realm_b = realm_named(&h, "b");
    let idp_a = IdpId::generate();
    h.identity()
        .register_idp(&oidc_config(&realm_a, &idp_a, "g"))
        .unwrap();

    let bag = StateBag {
        state_token: "cross".to_string(),
        realm_id: realm_a.clone(),
        idp_id: idp_a,
        nonce: "n".to_string(),
        pkce_verifier: "v".to_string(),
        return_to: "/".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        apple_user_json: None,
        fresh: None,
        replaces: None,
    };
    h.identity().put_federation_state(&bag).unwrap();

    let err = h
        .identity()
        .take_federation_state(&realm_b, "cross")
        .unwrap_err();
    assert!(matches!(err, IdentityError::FederationInvalidState));

    h.identity()
        .take_federation_state(&realm_a, "cross")
        .expect("right realm take");
}

#[tokio::test]
async fn confirm_link_ticket_cannot_be_stolen_by_another_user() {
    let secret = [7u8; 32];
    let alice = UserId::generate();
    let bob = UserId::generate();
    let ticket = "ticket-42";
    let tag = compute_confirm_ticket_mac(&secret, &alice, ticket);
    assert!(
        verify_confirm_ticket_mac(&secret, &alice, ticket, &tag),
        "alice's own MAC must verify"
    );
    assert!(
        !verify_confirm_ticket_mac(&secret, &bob, ticket, &tag),
        "alice's MAC must not verify for bob's user id"
    );
}

#[tokio::test]
async fn confirm_link_ticket_cannot_be_replayed() {
    let h = TestHarness::in_process().await.unwrap();
    let realm = realm_named(&h, "demo");
    let idp = IdpId::generate();
    h.identity()
        .register_idp(&oidc_config(&realm, &idp, "g"))
        .unwrap();
    let user = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "a@x.c".to_string(),
                display_name: "A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let ticket = ConfirmLinkTicket {
        ticket: "t".to_string(),
        realm_id: realm.clone(),
        user_id: user.id().clone(),
        identity: ExternalIdentity {
            idp_id: idp.clone(),
            issuer: ISSUER.to_string(),
            session_until: None,
            authenticated_at: None,
            external_sub: "s".to_string(),
            email: "a@x.c".to_string(),
            email_verified: true,
            display_name: "A".to_string(),
            picture_url: None,
            first_name: String::new(),
            last_name: String::new(),
        },
        return_to: "/ui/account".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        offered_under: uuid::Uuid::nil(),
    };
    h.identity().put_confirm_link_ticket(&ticket).unwrap();
    h.identity().take_confirm_link_ticket(&realm, "t").unwrap();
    let err = h
        .identity()
        .take_confirm_link_ticket(&realm, "t")
        .unwrap_err();
    assert!(matches!(err, IdentityError::FederationInvalidState));
}

fn claims_with(iss: &str, aud: serde_json::Value, exp: i64, nonce: &str) -> IdTokenClaims {
    IdTokenClaims {
        iss: iss.to_string(),
        sub: "ext-sub".to_string(),
        aud: Some(serde_json::from_value(aud).expect("audience")),
        azp: None,
        nbf: None,
        exp,
        iat: Some(exp - 60),
        auth_time: None,
        nonce: Some(nonce.to_string()),
        email: Some("alice@example.com".to_string()),
        email_verified: Some(true),
        name: Some("Alice".to_string()),
        given_name: None,
        family_name: None,
        picture: None,
    }
}

fn state_bag_for(nonce: &str) -> StateBag {
    StateBag {
        state_token: "s".to_string(),
        realm_id: RealmId::generate(),
        idp_id: IdpId::generate(),
        nonce: nonce.to_string(),
        pkce_verifier: "v".to_string(),
        return_to: "/".to_string(),
        expires_at: Timestamp::from_micros(i64::MAX),
        apple_user_json: None,
        fresh: None,
        replaces: None,
    }
}

#[tokio::test]
async fn tampered_issuer_is_rejected() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("nnn");
    let claims = claims_with(
        "https://evil.example",
        serde_json::Value::String(cfg.client_id.clone()),
        1_700_000_000,
        "nnn",
    );
    let err = verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).unwrap_err();
    assert!(matches!(
        err,
        IdentityError::FederationTokenVerificationFailed { .. }
    ));
}

#[tokio::test]
async fn tampered_audience_is_rejected() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("nnn");
    let claims = claims_with(
        &cfg.issuer,
        serde_json::Value::String("someone-elses-client".to_string()),
        1_700_000_000,
        "nnn",
    );
    let err = verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).unwrap_err();
    assert!(matches!(
        err,
        IdentityError::FederationTokenVerificationFailed { .. }
    ));
}

#[tokio::test]
async fn tampered_nonce_is_rejected() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("expected-nonce");
    let claims = claims_with(
        &cfg.issuer,
        serde_json::Value::String(cfg.client_id.clone()),
        1_700_000_000,
        "attacker-chosen-nonce",
    );
    let err = verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).unwrap_err();
    assert!(matches!(
        err,
        IdentityError::FederationTokenVerificationFailed { .. }
    ));
}

#[tokio::test]
async fn absent_nonce_in_id_token_is_rejected() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("expected-nonce");
    let mut claims = claims_with(
        &cfg.issuer,
        serde_json::Value::String(cfg.client_id.clone()),
        1_700_000_000,
        "expected-nonce",
    );
    claims.nonce = None;
    let err = verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000).unwrap_err();
    assert!(matches!(
        err,
        IdentityError::FederationTokenVerificationFailed { .. }
    ));
}

#[tokio::test]
async fn correct_nonce_in_id_token_is_accepted() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("expected-nonce");
    let claims = claims_with(
        &cfg.issuer,
        serde_json::Value::String(cfg.client_id.clone()),
        1_700_000_000,
        "expected-nonce",
    );
    verify_id_token_claims(&claims, &cfg, &state, 1_700_000_000)
        .expect("correct nonce must be accepted");
}

#[tokio::test]
async fn expired_id_token_beyond_skew_is_rejected() {
    let cfg = oidc_config(&RealmId::generate(), &IdpId::generate(), "g");
    let state = state_bag_for("nnn");
    let claims = claims_with(
        &cfg.issuer,
        serde_json::Value::String(cfg.client_id.clone()),
        1_700_000_000,
        "nnn",
    );
    let err = verify_id_token_claims(&claims, &cfg, &state, 1_700_000_120).unwrap_err();
    assert!(matches!(
        err,
        IdentityError::FederationTokenVerificationFailed { .. }
    ));
}

#[tokio::test]
async fn userinfo_display_name_with_html_is_preserved_verbatim() {
    let id = ExternalIdentity {
        idp_id: IdpId::generate(),
        issuer: ISSUER.to_string(),
        session_until: None,
        authenticated_at: None,
        external_sub: "42".to_string(),
        email: String::new(),
        email_verified: false,
        display_name: "<script>alert(1)</script>".to_string(),
        picture_url: None,
        first_name: String::new(),
        last_name: String::new(),
    };
    let json = serde_json::to_string(&id).unwrap();
    let back: ExternalIdentity = serde_json::from_str(&json).unwrap();
    assert_eq!(back.display_name, "<script>alert(1)</script>");
}

#[tokio::test]
async fn link_external_identity_refuses_to_rehome_across_users() {
    let h = TestHarness::in_process().await.unwrap();
    let realm = realm_named(&h, "demo");
    let idp = IdpId::generate();
    h.identity()
        .register_idp(&oidc_config(&realm, &idp, "g"))
        .unwrap();
    let alice = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "a@x.c".to_string(),
                display_name: "A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let bob = h
        .identity()
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "b@x.c".to_string(),
                display_name: "B".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    h.identity()
        .link_external_identity(&realm, alice.id(), &idp, ISSUER, "shared")
        .unwrap();
    let err = h
        .identity()
        .link_external_identity(&realm, bob.id(), &idp, ISSUER, "shared")
        .unwrap_err();
    assert!(matches!(err, IdentityError::FederationAlreadyLinked));
}
