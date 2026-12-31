use super::*;
use crate::core::IdpId;
use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use crate::identity::{ProviderSignIn, SignInMethod};

pub(super) const ISSUER: &str = "https://idp.example";
const SECOND: i64 = 1_000_000;

pub(super) fn linked_connector(
    engine: &EmbeddedIdentityEngine,
    realm: &RealmId,
    user: &UserId,
) -> IdpId {
    let id = IdpId::generate();
    engine
        .register_idp(&IdpConfig {
            id: id.clone(),
            realm_id: realm.clone(),
            name: id.as_uuid().to_string(),
            kind: IdpKind::Saml,
            display_name: "Corp".to_string(),
            issuer: ISSUER.to_string(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: Vec::new(),
            client_id: String::new(),
            client_secret: FederationSecret::new(String::new()),
            claim_mappings: std::collections::BTreeMap::new(),
            leeway_seconds: 60,
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            allow_new_users: false,
            apple: None,
            disabled: false,
            created_at: Timestamp::from_micros(0),
            updated_at: Timestamp::from_micros(0),
        })
        .expect("connector");
    engine
        .link_external_identity(realm, user, &id, ISSUER, "sub")
        .expect("link");
    id
}

fn through(connector: &IdpId, until: Option<Timestamp>) -> SessionContext {
    SessionContext {
        sign_in: SignInMethod::FederatedBy(ProviderSignIn::new(connector, until)),
        ..SessionContext::default()
    }
}

fn set_status(engine: &EmbeddedIdentityEngine, realm: &RealmId, status: RealmStatus) {
    let request = UpdateRealmRequest {
        status: Some(status),
        ..UpdateRealmRequest::default()
    };
    engine.update_realm(realm, &request).expect("status");
}

#[test]
fn a_session_ends_when_the_providers_session_ends() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let connector = linked_connector(&engine, &realm, user.id());
    let start = clock.now();
    let until = start.add_micros(60 * SECOND);
    let start_session = |until| {
        let context = through(&connector, until);
        engine.create_session(&realm, user.id(), &context)
    };
    let limited = start_session(Some(until)).expect("limited");
    let unlimited = start_session(None).expect("unlimited");
    let lives = |session: &Session| {
        engine
            .get_session(&realm, session.id())
            .expect("get")
            .is_some()
    };

    clock.set(start.add_micros(59 * SECOND));
    assert!(lives(&limited) && lives(&unlimited));
    engine
        .refresh_session(&realm, limited.id())
        .expect("a refresh is allowed");

    clock.set(until);
    assert!(!lives(&limited), "a refresh does not outlive the provider");
    assert!(lives(&unlimited));
    assert!(
        start_session(Some(until)).is_err(),
        "the provider's session is over"
    );
}

#[test]
fn a_session_ends_with_the_connector_it_began_through() {
    type End = fn(&EmbeddedIdentityEngine, &RealmId, &IdpId);
    let ends: [(&str, End); 3] = [
        ("connector switched off", |engine, realm, idp| {
            engine.disable_idp(realm, idp).expect("switch off");
        }),
        ("other issuer", |engine, realm, idp| {
            let mut config = engine.get_idp(realm, idp).expect("read").expect("idp");
            config.issuer = "https://other-issuer.example".to_string();
            engine.register_idp(&config).expect("register");
        }),
        ("other issuer, realm suspended", |engine, realm, idp| {
            let mut config = engine.get_idp(realm, idp).expect("read").expect("idp");
            config.issuer = "https://other-issuer.example".to_string();
            set_status(engine, realm, RealmStatus::Suspended);
            engine.register_idp(&config).expect("register");
            set_status(engine, realm, RealmStatus::Active);
        }),
    ];
    for (name, end) in ends {
        let (_dir, engine, _clock) = setup_engine();
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let connector = linked_connector(&engine, &realm, user.id());
        let other = linked_connector(&engine, &realm, user.id());
        let begin = |context: &SessionContext| {
            engine
                .create_session(&realm, user.id(), context)
                .expect("session")
        };
        let ended = begin(&through(&connector, None));
        let kept = [
            begin(&through(&other, None)),
            begin(&SessionContext::default()),
        ];
        let app_of = |sign_in: &Session| {
            engine
                .create_derived_session(
                    &realm,
                    user.id(),
                    crate::identity::MfaProof::None,
                    (sign_in.signed_in_at(), sign_in.auth_time()),
                    engine.access_generation(&realm, user.id()).expect("access"),
                    Some(sign_in.id()),
                    None,
                )
                .expect("app")
        };
        let ended_app = app_of(&ended);
        let kept_app = app_of(&kept[0]);

        end(&engine, &realm, &connector);

        let lives = |session: &Session| {
            engine
                .get_session(&realm, session.id())
                .expect("get")
                .is_some()
        };
        assert!(!lives(&ended), "{name}: began through the connector");
        assert!(!lives(&ended_app), "{name}: an app opened from it");
        let again = engine.create_session(&realm, user.id(), &through(&connector, None));
        assert!(again.is_err(), "{name}: {again:?}");
        let suspended = name.ends_with("suspended");
        assert_eq!(lives(&kept_app), !suspended, "{name}: another app");
        assert_eq!(kept.iter().all(lives), !suspended, "{name}: other sessions");
    }
}

#[test]
fn an_app_ends_with_the_connector_after_its_sign_in_has_run_out() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let connector = linked_connector(&engine, &realm, user.id());
    let other = linked_connector(&engine, &realm, user.id());
    let [ended, kept] = [&connector, &other].map(|idp| {
        let sign_in = engine
            .create_session(&realm, user.id(), &through(idp, None))
            .expect("sign-in");
        let app = engine
            .create_derived_session(
                &realm,
                user.id(),
                crate::identity::MfaProof::None,
                (sign_in.signed_in_at(), sign_in.auth_time()),
                engine.access_generation(&realm, user.id()).expect("access"),
                Some(sign_in.id()),
                None,
            )
            .expect("app");
        (sign_in, app)
    });
    let lives = |session: &Session| {
        let read = engine.get_session(&realm, session.id());
        read.expect("get").is_some()
    };
    let runs_out = kept.0.expires_at();
    clock.set(runs_out.add_micros(-SECOND));
    for (_, app) in [&ended, &kept] {
        engine.refresh_session(&realm, app.id()).expect("refresh");
    }
    clock.set(runs_out.add_micros(SECOND));
    assert!(!lives(&ended.0) && lives(&ended.1) && lives(&kept.1));

    engine.disable_idp(&realm, &connector).expect("switch off");

    assert!(!lives(&ended.1), "the app goes with the connector");
    assert!(lives(&kept.1), "an app of another connector stays");
}

#[test]
fn a_user_who_unlinks_a_provider_is_signed_out_everywhere() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let connector = linked_connector(&engine, &realm, user.id());
    let other = linked_connector(&engine, &realm, user.id());
    let devices = [
        through(&connector, None),
        through(&other, None),
        SessionContext::default(),
    ];
    let signed_in: Vec<_> = devices
        .iter()
        .map(|context| {
            let session = engine.create_session(&realm, user.id(), context);
            let session = session.expect("session");
            let tokens = engine.issue_tokens(&realm, user.id(), session.id());
            (session, tokens.expect("tokens"))
        })
        .collect();

    engine
        .unlink_external_identity(&realm, user.id(), &connector)
        .expect("unlink");

    for (session, tokens) in signed_in {
        let began = session.sign_in();
        let session = engine.get_session(&realm, session.id()).expect("get");
        assert!(session.is_none(), "{began:?}: the session");
        let access = engine.validate_token(&realm, tokens.access_token());
        assert!(access.is_err(), "{began:?}: the access token");
        let refresh = engine.refresh_tokens(&realm, tokens.refresh_token(), None, None);
        assert!(refresh.is_err(), "{began:?}: the refresh token");
    }
}

#[test]
fn a_refused_unlink_ends_no_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let connector = linked_connector(&engine, &realm, user.id());
    let session = engine
        .create_session(&realm, user.id(), &through(&connector, None))
        .expect("session");

    let refused = engine.unlink_external_identity(&realm, user.id(), &connector);

    assert!(
        matches!(refused, Err(IdentityError::LastSignInMethod)),
        "{refused:?}"
    );
    let kept = engine.get_session(&realm, session.id()).expect("get");
    assert!(kept.is_some(), "the person stays signed in");
}

#[test]
fn a_realm_without_provider_sign_ins_starts_no_session_for_one() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let connector = linked_connector(&engine, &realm, user.id());
    let request = UpdateRealmRequest {
        config: Some(RealmConfig {
            allowed_auth_methods: Some(vec!["password".to_string()]),
            ..RealmConfig::default()
        }),
        ..UpdateRealmRequest::default()
    };
    engine.update_realm(&realm, &request).expect("methods");

    let refused = engine.create_session(&realm, user.id(), &through(&connector, None));

    assert!(
        matches!(
            refused,
            Err(IdentityError::AuthMethodNotAllowed {
                method: "federation"
            })
        ),
        "{refused:?}"
    );
    engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("another way in still works");
}
