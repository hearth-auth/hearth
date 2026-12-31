use hearth_test_support::common;

use std::collections::BTreeMap;

use hearth::core::{IdpId, RealmId, Timestamp, UserId};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind, LinkMode, StateBag};
use hearth::identity::{CreateRealmRequest, CreateUserRequest, IdentityError};

use common::TestHarness;
use proptest::prelude::*;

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

fn external_sub_strategy() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9_\\-]{1,64}"
}

proptest! {
    #[test]
    fn state_bag_round_trip_preserves_fields(
        token in "[a-zA-Z0-9_\\-]{1,64}",
        nonce in "[a-zA-Z0-9_\\-]{1,64}",
        verifier in "[a-zA-Z0-9_\\-]{43,128}",
        return_to in "/[a-zA-Z0-9_\\-/]{0,128}",
        exp in 1i64..i64::MAX,
    ) {
        let bag = StateBag {
            state_token: token,
            realm_id: RealmId::generate(),
            idp_id: IdpId::generate(),
            nonce,
            pkce_verifier: verifier,
            return_to,
            expires_at: Timestamp::from_micros(exp),
            apple_user_json: None,
            fresh: None,
            replaces: None,
        };
        let json = serde_json::to_string(&bag).unwrap();
        let back: StateBag = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(bag, back);
    }

    #[test]
    fn link_produces_symmetric_indexes(
        sub in external_sub_strategy(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().unwrap();
        rt.block_on(async {
            let h = TestHarness::in_process().await.unwrap();
            let realm = h.identity().create_realm(&CreateRealmRequest {
                name: "p".to_string(), config: None,
            }).unwrap().id().clone();
            let idp = IdpId::generate();
            h.identity().register_idp(&oidc_config(&realm, &idp, "x")).unwrap();
            let user = h.identity().create_user(&realm, &CreateUserRequest {
                email: format!("{sub}@x.c"),
                display_name: "A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                        attributes: BTreeMap::new(),
            }).unwrap();

            h.identity().link_external_identity(&realm, user.id(), &idp, ISSUER, &sub).unwrap();

            let found = h.identity().find_user_by_external_identity(&realm, &idp, &sub).unwrap();
            prop_assert_eq!(found.as_ref(), Some(user.id()));

            let pairs = h.identity().list_external_identities_for_user(&realm, user.id()).unwrap();
            prop_assert_eq!(pairs.len(), 1);
            prop_assert_eq!(&pairs[0].0, &idp);
            prop_assert_eq!(&pairs[0].1, &sub);
            Ok(())
        }).unwrap();
    }

    #[test]
    fn unlink_is_complete_across_both_indexes(
        sub in external_sub_strategy(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().unwrap();
        rt.block_on(async {
            let h = TestHarness::in_process().await.unwrap();
            let realm = h.identity().create_realm(&CreateRealmRequest {
                name: "p".to_string(), config: None,
            }).unwrap().id().clone();
            let idp = IdpId::generate();
            h.identity().register_idp(&oidc_config(&realm, &idp, "x")).unwrap();
            let user = h.identity().create_user(&realm, &CreateUserRequest {
                email: format!("{sub}@x.c"),
                display_name: "A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                        attributes: BTreeMap::new(),
            }).unwrap();

            h.identity().set_password(&realm, user.id(), &hearth::identity::CleartextPassword::from_string(
                "another-way-to-sign-in".to_string(),
            )).unwrap();

            h.identity().link_external_identity(&realm, user.id(), &idp, ISSUER, &sub).unwrap();
            h.identity().unlink_external_identity(&realm, user.id(), &idp).unwrap();

            prop_assert!(h.identity()
                .find_user_by_external_identity(&realm, &idp, &sub).unwrap().is_none());
            prop_assert!(h.identity()
                .list_external_identities_for_user(&realm, user.id()).unwrap().is_empty());

            let user2 = h.identity().create_user(&realm, &CreateUserRequest {
                email: format!("new-{sub}@x.c"),
                display_name: "B".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                        attributes: BTreeMap::new(),
            }).unwrap();
            h.identity().link_external_identity(&realm, user2.id(), &idp, ISSUER, &sub).unwrap();
            let found = h.identity().find_user_by_external_identity(&realm, &idp, &sub).unwrap();
            prop_assert_eq!(found.as_ref(), Some(user2.id()));
            Ok(())
        }).unwrap();
    }

    #[test]
    fn link_refuses_rehome_property(
        sub in external_sub_strategy(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all().build().unwrap();
        rt.block_on(async {
            let h = TestHarness::in_process().await.unwrap();
            let realm = h.identity().create_realm(&CreateRealmRequest {
                name: "p".to_string(), config: None,
            }).unwrap().id().clone();
            let idp = IdpId::generate();
            h.identity().register_idp(&oidc_config(&realm, &idp, "x")).unwrap();
            let alice = h.identity().create_user(&realm, &CreateUserRequest {
                email: format!("a-{sub}@x.c"),
                display_name: "A".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                        attributes: BTreeMap::new(),
            }).unwrap();
            let bob = h.identity().create_user(&realm, &CreateUserRequest {
                email: format!("b-{sub}@x.c"),
                display_name: "B".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                        attributes: BTreeMap::new(),
            }).unwrap();

            h.identity().link_external_identity(&realm, alice.id(), &idp, ISSUER, &sub).unwrap();
            let err = h.identity()
                .link_external_identity(&realm, bob.id(), &idp, ISSUER, &sub).unwrap_err();
            prop_assert!(matches!(err, IdentityError::FederationAlreadyLinked));
            h.identity().link_external_identity(&realm, alice.id(), &idp, ISSUER, &sub).unwrap();
            Ok(())
        }).unwrap();
    }
}

#[test]
fn link_mode_default_is_confirm() {
    assert_eq!(LinkMode::default(), LinkMode::Confirm);
}

#[test]
fn user_id_generate_is_unique_and_non_nil() {
    let a = UserId::generate();
    let b = UserId::generate();
    assert_ne!(a, b, "UserId::generate must not repeat");
    assert!(!a.as_uuid().is_nil(), "generated UserId must be non-nil");
    assert!(!b.as_uuid().is_nil(), "generated UserId must be non-nil");
}
