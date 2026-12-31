use super::*;

use crate::identity::oidc::{RpLogoutRequest, UpdateClientRequest};
use crate::identity::tokens::{issued_client_id, Audience};

fn client_with_notice(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> OAuthClient {
    let client = register_test_client(engine, realm);
    let request = UpdateClientRequest {
        backchannel_logout_uri: Some(Some("https://app.example.com/logout".to_string())),
        ..UpdateClientRequest::default()
    };
    engine
        .update_client(realm, client.client_id(), &request)
        .expect("logout address")
}

#[test]
fn an_app_named_in_the_id_token_may_ask_for_the_logout() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("sign in");
    let pair = engine
        .issue_tokens(&realm, user.id(), session.id())
        .expect("tokens");
    let [issued_to, named, other] = [(); 3].map(|()| ClientId::generate());
    let now = clock.now().as_micros() / 1_000_000;
    let claims = TokenClaims {
        aud: Audience::Multi(vec![issued_client_id(&issued_to), issued_client_id(&named)]),
        azp: Some(issued_client_id(&issued_to)),
        token_type: "id_token".to_string(),
        iat: now,
        exp: now + 60,
        fid: None,
        ..tokens::decode_claims_unverified(pair.access_token()).expect("decode")
    };
    let hint = engine
        .issuing_key(&realm)
        .expect("key")
        .issue_token(&claims)
        .expect("id token");
    let subject = |client: &ClientId| {
        let request = RpLogoutRequest {
            id_token_hint: Some(hint.clone()),
            session_id: None,
            post_logout_redirect_uri: None,
            client_id: Some(client.clone()),
            state: None,
        };
        engine.logout_subject(&realm, &request)
    };
    for client in [&issued_to, &named] {
        let (session_id, user_id, _) = subject(client).expect("an app of the token");
        assert_eq!((&session_id, &user_id), (session.id(), user.id()));
    }
    let refused = subject(&other);
    assert!(
        matches!(refused, Err(IdentityError::ClientMismatch)),
        "{refused:?}"
    );
}

#[test]
fn the_notice_of_a_logout_says_when_it_was() {
    let (_dir, engine, clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = create_test_user(&engine, &realm);
    let client = client_with_notice(&engine, &realm);
    grant_openid_consent(&engine, &realm, &user, &client);
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("sign in");
    let context = TokenIssuanceContext {
        client_id: Some(client.client_id().clone()),
        granted_scopes: BTreeSet::from(["openid".to_string()]),
        ..TokenIssuanceContext::default()
    };
    engine
        .issue_tokens_with_context(&realm, user.id(), session.id(), &context)
        .expect("tokens");

    let targets = engine
        .logout_targets(&realm, session.id(), user.id())
        .expect("targets");
    assert_eq!(targets.backchannel.len(), 1);
    let payload = targets.backchannel[0]
        .logout_token
        .split('.')
        .nth(1)
        .expect("payload");
    let payload = URL_SAFE_NO_PAD.decode(payload).expect("base64");
    let claims: serde_json::Value = serde_json::from_slice(&payload).expect("json");
    assert_eq!(claims["iat"], clock.now().as_micros() / 1_000_000);
}

#[test]
fn an_app_session_of_an_older_version_knows_its_browser_session() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let [app, browser] = [(); 2].map(|()| SessionId::generate());
    let row = browser.as_uuid().to_string();
    engine
        .storage
        .put(&realm, &keys::encode_session_parent(&app), row.as_bytes())
        .expect("write the row");
    let parent = |id| engine.session_parent(&realm, id).expect("parent");
    assert_eq!(parent(&app).as_ref(), Some(&browser));
    assert_eq!(parent(&browser), None);
}
