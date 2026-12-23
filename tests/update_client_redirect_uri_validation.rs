use hearth_test_support::common;

use hearth::core::RealmId;
use hearth::identity::{CreateRealmRequest, RegisterClientRequest, UpdateClientRequest};

const GOOD_URI: &str = "https://app.example.com/cb";

fn realm(h: &common::TestHarness) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("upd-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .unwrap()
        .id()
        .clone()
}

fn register(h: &common::TestHarness, realm_id: &RealmId) -> hearth::identity::OAuthClient {
    h.identity()
        .register_client(
            realm_id,
            &RegisterClientRequest {
                client_name: format!("upd-{}", uuid::Uuid::new_v4()),
                redirect_uris: vec![GOOD_URI.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .unwrap()
}

fn patch_redirects(
    h: &common::TestHarness,
    realm_id: &RealmId,
    client: &hearth::identity::OAuthClient,
    uris: &[&str],
) -> Result<hearth::identity::OAuthClient, hearth::identity::IdentityError> {
    h.identity().update_client(
        realm_id,
        client.client_id(),
        &UpdateClientRequest {
            redirect_uris: Some(uris.iter().map(|s| (*s).to_string()).collect()),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn update_client_rejects_http_non_loopback_uri_with_fragment() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm_id = realm(&h);
    let client = register(&h, &realm_id);

    let err = patch_redirects(&h, &realm_id, &client, &["http://evil.example/#frag"])
        .expect_err("PATCH to http://evil.example/#frag must be refused");
    assert!(
        matches!(err, hearth::identity::IdentityError::InvalidInput { .. }),
        "expected InvalidInput, got {err:?}"
    );

    let stored = h
        .identity()
        .get_client(&realm_id, client.client_id())
        .unwrap()
        .expect("client still exists");
    assert_eq!(stored.redirect_uris(), &[GOOD_URI.to_string()]);
}

#[tokio::test]
async fn update_client_enforces_every_register_time_redirect_rule() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm_id = realm(&h);
    let client = register(&h, &realm_id);

    for bad in [
        "https://app.example.com/cb#frag",
        "https://*.example.com/cb",
        "http://evil.example/cb",
        "javascript://app.example.com/cb",
        "data://app.example.com/cb",
        "app.example.com/cb",
        " javascript://app.example.com/cb",
        "java\tscript://app.example.com/cb",
        "1app://cb",
    ] {
        let result = patch_redirects(&h, &realm_id, &client, &[bad]);
        assert!(
            result.is_err(),
            "update_client accepted redirect URI {bad:?}"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err, hearth::identity::IdentityError::InvalidInput { .. }),
            "expected InvalidInput for {bad:?}, got {err:?}"
        );
    }

    let err = patch_redirects(
        &h,
        &realm_id,
        &client,
        &[GOOD_URI, "https://app.example.com/cb#frag"],
    )
    .expect_err("a bad URI in a mixed list must be refused");
    assert!(matches!(
        err,
        hearth::identity::IdentityError::InvalidInput { .. }
    ));
}

#[tokio::test]
async fn update_client_still_accepts_valid_redirect_uris() {
    let h = common::TestHarness::in_process().await.unwrap();
    let realm_id = realm(&h);
    let client = register(&h, &realm_id);

    let updated = patch_redirects(
        &h,
        &realm_id,
        &client,
        &[
            "https://app.example.com/cb2",
            "http://127.0.0.1:9000/cb",
            "http://localhost:9000/cb",
            "com.example.myapp://oauth/cb",
        ],
    )
    .expect("valid redirect URIs must still be accepted");
    assert_eq!(updated.redirect_uris().len(), 4);
}
