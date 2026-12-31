use hearth_test_support::common;

use hearth::core::RealmId;
use hearth::identity::{
    CreateRealmRequest, ImportClientRequest, OAuthClient, RegisterClientRequest,
    UpdateClientRequest,
};

const REFUSED: &[&str] = &[
    "javascript:alert(document.domain)",
    "JavaScript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "com.example.app://logout",
    "https://app.example.com/logout#frag",
    "https://*.example.com/logout",
    "http://app.example.com/logout",
    "/logout",
    "http://localhost:80@evil.example/x",
    "http://localhost@evil.example/x",
    "http://localhost.evil.example/x",
    "http://localhost\\evil.example/x",
    "https://app.example.com@evil.example/x",
    "https://app.example.com\\evil.example/x",
    "https://",
    "https:///logout",
    "https://:443/logout",
    "https://?x",
];

const FRONTCHANNEL_ACCEPTED: &[&str] = &[
    "https://app.example.com/logout",
    "http://localhost:3000/logout",
    "http://127.0.0.1:3000/logout",
    "http://[::1]:3000/logout",
    "https://app.example.com:8443/logout?user=a@b.example",
];

const BACKCHANNEL_ACCEPTED: &[&str] = &["https://app.example.com/logout"];

const BACKCHANNEL_ALSO_REFUSED: &[&str] = &[
    "http://localhost:3000/logout",
    "http://127.0.0.1:3000/logout",
];

const POST_LOGOUT_REFUSED: &[&str] = &[
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "https://app.example.com/logout#frag",
    "https://*.example.com/logout",
    "http://app.example.com/logout",
    "/logout",
];

const POST_LOGOUT_ACCEPTED: &[&str] = &[
    "https://app.example.com/logout",
    "http://localhost:3000/logout",
    "http://127.0.0.1:3000/logout",
    "com.example.app://logout",
];

async fn setup() -> (common::TestHarness, RealmId, OAuthClient) {
    let harness = common::TestHarness::in_process()
        .await
        .expect("in-process harness");
    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("logout-uri-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let client = harness
        .identity()
        .register_client(
            realm.id(),
            &RegisterClientRequest {
                client_name: "Logout URI App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                client_secret: None,
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                client_logo_url: None,
                ..Default::default()
            },
        )
        .expect("register client");
    let realm_id = realm.id().clone();
    (harness, realm_id, client)
}

#[tokio::test]
async fn frontchannel_logout_uri_refuses_disallowed_schemes() {
    let (harness, realm_id, client) = setup().await;
    for uri in REFUSED {
        let result = harness.identity().update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                frontchannel_logout_uri: Some(Some((*uri).to_string())),
                ..Default::default()
            },
        );
        assert!(
            result.is_err(),
            "frontchannel_logout_uri accepted the disallowed URI {uri:?}"
        );
    }
}

#[tokio::test]
async fn backchannel_logout_uri_refuses_disallowed_schemes() {
    let (harness, realm_id, client) = setup().await;
    for uri in REFUSED.iter().chain(BACKCHANNEL_ALSO_REFUSED) {
        let result = harness.identity().update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                backchannel_logout_uri: Some(Some((*uri).to_string())),
                ..Default::default()
            },
        );
        assert!(
            result.is_err(),
            "backchannel_logout_uri accepted the disallowed URI {uri:?}"
        );
    }
}

#[tokio::test]
async fn frontchannel_logout_uri_accepts_https_and_loopback_http() {
    let (harness, realm_id, client) = setup().await;
    for uri in FRONTCHANNEL_ACCEPTED {
        let updated = harness
            .identity()
            .update_client(
                &realm_id,
                client.client_id(),
                &UpdateClientRequest {
                    frontchannel_logout_uri: Some(Some((*uri).to_string())),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("update_client refused the allowed URI {uri:?}: {e}"));
        assert_eq!(updated.frontchannel_logout_uri(), Some(*uri));
    }
}

#[tokio::test]
async fn backchannel_logout_uri_accepts_https() {
    let (harness, realm_id, client) = setup().await;
    for uri in BACKCHANNEL_ACCEPTED {
        let updated = harness
            .identity()
            .update_client(
                &realm_id,
                client.client_id(),
                &UpdateClientRequest {
                    backchannel_logout_uri: Some(Some((*uri).to_string())),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("update_client refused the allowed URI {uri:?}: {e}"));
        assert_eq!(updated.backchannel_logout_uri(), Some(*uri));
    }
}

#[tokio::test]
async fn post_logout_redirect_uris_refuse_disallowed_values() {
    let (harness, realm_id, client) = setup().await;
    for uri in POST_LOGOUT_REFUSED {
        let result = harness.identity().update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                post_logout_redirect_uris: Some(vec![(*uri).to_string()]),
                ..Default::default()
            },
        );
        assert!(
            result.is_err(),
            "post_logout_redirect_uris accepted the disallowed value {uri:?}"
        );
    }
}

#[tokio::test]
async fn post_logout_redirect_uris_accept_redirect_shaped_values() {
    let (harness, realm_id, client) = setup().await;
    let updated = harness
        .identity()
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                post_logout_redirect_uris: Some(
                    POST_LOGOUT_ACCEPTED
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                ),
                ..Default::default()
            },
        )
        .expect("update_client refused redirect-shaped post-logout values");
    assert_eq!(updated.post_logout_redirect_uris(), POST_LOGOUT_ACCEPTED);
}

#[tokio::test]
async fn a_stored_bad_post_logout_value_loads_and_survives_an_untouched_edit() {
    let (harness, realm_id, _client) = setup().await;
    let imported = harness
        .identity()
        .import_client(
            &realm_id,
            &ImportClientRequest {
                client_name: "Imported App".to_string(),
                redirect_uris: vec!["https://app.example.com/callback".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                post_logout_redirect_uris: vec!["javascript:alert(1)".to_string()],
                ..Default::default()
            },
        )
        .expect("restore/import must accept a value stored before this check existed");
    assert_eq!(
        imported.post_logout_redirect_uris(),
        ["javascript:alert(1)"]
    );
    let edited = harness
        .identity()
        .update_client(
            &realm_id,
            imported.client_id(),
            &UpdateClientRequest {
                require_consent: Some(true),
                ..Default::default()
            },
        )
        .expect("an edit that does not touch post_logout must not re-validate it");
    assert_eq!(edited.post_logout_redirect_uris(), ["javascript:alert(1)"]);
}

#[tokio::test]
async fn logout_uris_can_be_cleared() {
    let (harness, realm_id, client) = setup().await;
    harness
        .identity()
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                frontchannel_logout_uri: Some(Some("https://app.example.com/lo".to_string())),
                ..Default::default()
            },
        )
        .expect("set");
    let cleared = harness
        .identity()
        .update_client(
            &realm_id,
            client.client_id(),
            &UpdateClientRequest {
                frontchannel_logout_uri: Some(None),
                ..Default::default()
            },
        )
        .expect("clear");
    assert_eq!(cleared.frontchannel_logout_uri(), None);
}
