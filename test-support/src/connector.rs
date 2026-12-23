use hearth::core::{Clock, IdpId, RealmId, SystemClock};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use hearth::identity::FederationEngine;

pub const ISSUER: &str = "https://idp.example";

pub fn register_connector<E: FederationEngine + ?Sized>(engine: &E, realm_id: &RealmId) -> IdpId {
    let id = IdpId::generate();
    let config = IdpConfig {
        disabled: false,
        id: id.clone(),
        realm_id: realm_id.clone(),
        name: "corp".to_string(),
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
        created_at: SystemClock.now(),
        updated_at: SystemClock.now(),
    };
    engine.register_idp(&config).expect("connector");
    id
}
