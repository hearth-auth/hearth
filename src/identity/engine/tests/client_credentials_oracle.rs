use super::*;

use crate::identity::oidc::ClientCredentialsRequest;

fn cc_request(client_id: &ClientId, secret: &str) -> ClientCredentialsRequest {
    ClientCredentialsRequest {
        client_id: client_id.clone(),
        client_secret: Some(secret.to_string()),
        scope: None,
        dpop_jkt: None,
        client_assertion_type: None,
        client_assertion: None,
        resource: None,
    }
}

#[test]
fn client_credentials_reveals_nothing_before_the_secret_is_proved() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let (no_grant, secret) = register_generated_client(&engine, &realm);
    let unknown = ClientId::generate();

    let mut outcomes = Vec::new();
    let work = secret_work(|| {
        outcomes.push(engine.client_credentials_token(&realm, &cc_request(&unknown, "guess")));
        outcomes.push(
            engine.client_credentials_token(&realm, &cc_request(no_grant.client_id(), "guess")),
        );
    });
    for outcome in &outcomes {
        assert!(
            matches!(outcome, Err(IdentityError::InvalidClientSecret)),
            "an unauthenticated caller must get the wrong-secret answer on every arm, got \
             {outcome:?}"
        );
    }
    assert_eq!(
        work,
        (0, 2),
        "each arm must verify the presented secret exactly once"
    );

    let proved =
        engine.client_credentials_token(&realm, &cc_request(no_grant.client_id(), secret.expose()));
    assert!(
        matches!(proved, Err(IdentityError::UnsupportedGrantType)),
        "an authenticated client without the grant gets unsupported_grant_type, got {proved:?}"
    );
}
