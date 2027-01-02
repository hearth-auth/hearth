use super::*;

use crate::identity::oidc::UpdateClientRequest;

fn app(name: &str) -> RegisterClientRequest {
    RegisterClientRequest {
        client_name: name.to_string(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        ..Default::default()
    }
}

#[test]
fn the_system_realm_has_no_apps_of_its_own() {
    let (_dir, engine, _clock) = setup_engine();
    let refused = engine.register_client(&keys::system_realm_id(), &app("App"));
    assert!(
        matches!(refused, Err(IdentityError::SystemRealmProtected { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_new_app_keeps_its_browser_origins() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let register = |origin: &str| {
        let request = RegisterClientRequest {
            cors_origins: vec![origin.to_string()],
            ..app("App")
        };
        engine.register_client(&realm, &request)
    };
    let client = register("https://app.example.com").expect("client");
    assert_eq!(client.cors_origins(), ["https://app.example.com"]);
    let refused = register("https://app.example.com/path");
    assert!(
        matches!(refused, Err(IdentityError::InvalidInput { .. })),
        "{refused:?}"
    );
}

#[test]
fn an_app_cannot_ask_for_a_second_factor_that_the_realm_does_not_offer() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: "no-second-factor".to_string(),
            config: Some(RealmConfig {
                mfa_methods: Some(Vec::new()),
                ..RealmConfig::default()
            }),
        })
        .expect("realm")
        .id()
        .clone();
    let request = RegisterClientRequest {
        mfa_required: Some(true),
        ..app("App")
    };
    let refused = engine.register_client(&realm, &request);
    assert!(
        matches!(refused, Err(IdentityError::MfaCannotBeMet)),
        "{refused:?}"
    );
}

#[test]
fn an_update_checks_new_addresses_and_origins() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let client = engine.register_client(&realm, &app("App")).expect("client");
    let update =
        |request: UpdateClientRequest| engine.update_client(&realm, client.client_id(), &request);
    let refused = update(UpdateClientRequest {
        redirect_uris: Some(vec!["http://app.example.com/callback".to_string()]),
        ..UpdateClientRequest::default()
    });
    assert!(
        matches!(refused, Err(IdentityError::InvalidInput { .. })),
        "{refused:?}"
    );
    let refused = update(UpdateClientRequest {
        cors_origins: Some(vec!["https://app.example.com/path".to_string()]),
        ..UpdateClientRequest::default()
    });
    assert!(
        matches!(refused, Err(IdentityError::InvalidInput { .. })),
        "{refused:?}"
    );
}

#[test]
fn the_settings_of_a_declared_app_are_checked() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let mut client = engine.register_client(&realm, &app("App")).expect("client");
    let mut check = |name: &str| {
        let settings = UpdateClientRequest {
            client_name: Some(name.to_string()),
            ..UpdateClientRequest::default()
        };
        EmbeddedIdentityEngine::check_declared_settings(&mut client, &settings)
    };
    check("Renamed").expect("a valid name");
    let refused = check("");
    assert!(
        matches!(refused, Err(IdentityError::InvalidInput { .. })),
        "{refused:?}"
    );
}

#[test]
fn an_app_of_the_config_file_changes_only_there() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let mut client = engine.register_client(&realm, &app("App")).expect("client");
    client.set_yaml_managed(true);
    let row = serde_json::to_vec(&client).expect("row");
    engine
        .storage
        .put(&realm, &keys::encode_oauth_client(client.client_id()), &row)
        .expect("write the row");
    let rename = |name: &str| {
        let request = UpdateClientRequest {
            client_name: Some(name.to_string()),
            ..UpdateClientRequest::default()
        };
        engine.update_client(&realm, client.client_id(), &request)
    };
    rename("App").expect("no change");
    let refused = rename("Other");
    assert!(
        matches!(refused, Err(IdentityError::YamlManagedResource { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_change_of_an_app_is_recorded_and_archiving_ends_its_tokens() {
    let (_dir, engine, _clock, audit) = setup_engine_with_audit();
    let realm = create_test_realm(&engine);
    let client = engine.register_client(&realm, &app("App")).expect("client");
    let id = client.client_id();
    let update = |request: &UpdateClientRequest| {
        engine.update_client(&realm, id, request).expect("update");
        let query = crate::audit::AuditQuery {
            realm_id: realm.clone(),
            start_time: None,
            end_time: None,
            actor: None,
            action: Some(AuditAction::ClientUpdated),
            limit: None,
            agent_id: None,
            tool: None,
        };
        let recorded = audit.query(&query).expect("audit query").len();
        let cut_off = engine.is_client_uuid_cut_off(&realm, *id.as_uuid(), 0);
        (recorded, cut_off)
    };
    let name = |name: &str| UpdateClientRequest {
        client_name: Some(name.to_string()),
        ..UpdateClientRequest::default()
    };
    assert_eq!(update(&name("App")), (0, false), "no change");
    assert_eq!(update(&name("Other")), (1, false));
    let archive = UpdateClientRequest {
        status: Some(crate::identity::oidc::ApplicationStatus::Archived),
        ..UpdateClientRequest::default()
    };
    assert_eq!(update(&archive), (2, true));
}

#[test]
fn a_new_app_keeps_its_logout_addresses_and_who_must_agree() {
    use crate::identity::ClientTrustLevel;

    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    for (trust_level, asks) in [
        (ClientTrustLevel::ThirdParty, true),
        (ClientTrustLevel::FirstParty, false),
    ] {
        let request = RegisterClientRequest {
            trust_level,
            post_logout_redirect_uris: vec!["https://app.example.com/bye".to_string()],
            backchannel_logout_uri: Some("https://app.example.com/back".to_string()),
            frontchannel_logout_uri: Some("https://app.example.com/front".to_string()),
            ..app("App")
        };
        let client = engine.register_client(&realm, &request).expect("app");
        assert_eq!(client.require_consent(), asks);
        assert_eq!(
            client.post_logout_redirect_uris(),
            ["https://app.example.com/bye"]
        );
        assert_eq!(
            client.backchannel_logout_uri(),
            Some("https://app.example.com/back")
        );
        assert_eq!(
            client.frontchannel_logout_uri(),
            Some("https://app.example.com/front")
        );

        let without = UpdateClientRequest {
            require_consent: Some(false),
            ..UpdateClientRequest::default()
        };
        let changed = engine.update_client(&realm, client.client_id(), &without);
        assert_eq!(changed.is_err(), asks, "{changed:?}");
    }
}
