use super::*;

use crate::core::{IdpId, SessionId};
use crate::identity::federation::{ExternalIdentity, FederationSecret, IdpConfig, IdpKind};
use crate::identity::webauthn::StoredWebAuthnCredential;
use crate::identity::VerificationOrigin;

pub(super) const STRANGERS: &str = "a password that a stranger chose 1";

pub(super) struct Waiting {
    pub(super) f: Fixture,
    pub(super) user: User,
    pub(super) idp: IdpId,
    pub(super) session: SessionId,
}

impl Waiting {
    pub(super) fn new() -> Self {
        let f = Fixture::new();
        let user = f.create(OLD).expect("user");
        f.engine
            .set_password(&f.realm, user.id(), &password(STRANGERS))
            .expect("password");
        let session = f
            .engine
            .create_session(&f.realm, user.id(), &SessionContext::default())
            .expect("session")
            .id()
            .clone();
        let waits = UpdateUserRequest {
            status: Some(UserStatus::PendingVerification),
            ..UpdateUserRequest::default()
        };
        let user = f.update(user.id(), &waits).expect("waits");
        let idp = IdpId::generate();
        let config = IdpConfig {
            id: idp.clone(),
            realm_id: f.realm.clone(),
            name: "upstream".to_string(),
            kind: IdpKind::Oidc,
            display_name: "Upstream".to_string(),
            issuer: "https://idp.example".to_string(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: Vec::new(),
            client_id: "client".to_string(),
            client_secret: FederationSecret::new("secret".to_string()),
            claim_mappings: std::collections::BTreeMap::new(),
            leeway_seconds: 60,
            sign_authn_requests: false,
            portal_sign_in: false,
            want_assertions_signed: false,
            trust_asserted_email: false,
            allow_new_users: false,
            apple: None,
            created_at: f.clock.now(),
            updated_at: f.clock.now(),
        };
        f.engine.register_idp(&config).expect("connector");
        Self {
            f,
            user,
            idp,
            session,
        }
    }

    pub(super) fn mail(&self, verified: bool) -> String {
        self.f.clock.advance(1);
        let identity = ExternalIdentity {
            idp_id: self.idp.clone(),
            external_sub: "owner".to_string(),
            email: OLD.to_string(),
            email_verified: verified,
            display_name: String::new(),
            first_name: String::new(),
            last_name: String::new(),
            picture_url: None,
        };
        self.f
            .engine
            .issue_provider_verification_token(&self.f.realm, &self.user, &identity)
            .expect("mail")
    }

    pub(super) fn open(&self, token: &str) -> Result<UserId, IdentityError> {
        let origin = VerificationOrigin::SameBrowser;
        self.f
            .engine
            .verify_email_token_from(&self.f.realm, token, origin)
    }

    pub(super) fn password_works(&self, value: &str) -> bool {
        matches!(
            self.f
                .engine
                .verify_password(&self.f.realm, self.user.id(), &password(value)),
            Ok(true)
        )
    }

    pub(super) fn put(&self, key: &[u8], value: &[u8]) {
        self.f
            .storage
            .put(&self.f.realm, key, value)
            .expect("store a row");
    }

    pub(super) fn has(&self, key: &[u8]) -> bool {
        self.f
            .storage
            .get(&self.f.realm, key)
            .expect("read a row")
            .is_some()
    }

    pub(super) fn removals_in_the_audit_log(&self, reason: &str) -> usize {
        let query = crate::audit::AuditQuery {
            realm_id: self.f.realm.clone(),
            actor: None,
            action: Some(crate::audit::AuditAction::CredentialChanged),
            start_time: None,
            end_time: None,
            limit: Some(100),
            agent_id: None,
            tool: None,
        };
        let events = self.f.engine.audit.query(&query).expect("audit query");
        events
            .iter()
            .filter(|event| format!("{event:?}").contains(reason))
            .count()
    }
}

pub(super) fn password(value: &str) -> CleartextPassword {
    CleartextPassword::from_string(value.to_string())
}

pub(super) fn passkey(credential_id: &str) -> Vec<u8> {
    serde_json::to_vec(&StoredWebAuthnCredential {
        credential_id_b64: credential_id.to_string(),
        cose_public_key_b64: String::new(),
        algorithm: -8,
        sign_count: 0,
        discoverable: true,
        rp_id: "example.com".to_string(),
        created_at: 0,
        name: None,
    })
    .expect("passkey")
}

#[test]
fn every_way_in_that_was_set_before_goes_and_the_audit_log_says_so() {
    let w = Waiting::new();
    let id = w.user.id();
    let totp = keys::encode_mfa_totp_key(id);
    w.put(&totp, b"{}");
    let own = keys::encode_webauthn_discoverable("own");
    let shared = keys::encode_webauthn_discoverable("shared");
    let somebody_else = UserId::generate().as_uuid().to_string();
    w.put(
        &keys::encode_webauthn_credential(id, "own"),
        &passkey("own"),
    );
    w.put(&own, id.as_uuid().to_string().as_bytes());
    w.put(
        &keys::encode_webauthn_credential(id, "shared"),
        &passkey("shared"),
    );
    w.put(&shared, somebody_else.as_bytes());
    let without_forward_row = keys::encode_federation_ext_key(&w.idp, "stranger");
    w.put(&without_forward_row, id.as_uuid().as_bytes());
    let of_somebody_else = keys::encode_federation_ext_key(&w.idp, "another");
    w.put(&of_somebody_else, UserId::generate().as_uuid().as_bytes());

    let alive = || {
        let session = w.f.engine.get_session(&w.f.realm, &w.session);
        session.expect("get session").is_some()
    };
    assert!(alive());

    w.open(&w.mail(true)).expect("the owner opens the mail");

    assert_eq!(w.f.stored(id).expect("user").status(), UserStatus::Active);
    assert!(!w.password_works(STRANGERS));
    assert!(!alive());
    assert!(!w.has(&totp));
    assert!(!w.has(&own));
    let passkeys = w.f.engine.list_webauthn_credentials(&w.f.realm, id);
    assert!(passkeys.expect("passkeys").is_empty());
    assert!(!w.has(&without_forward_row));
    assert!(w.has(&shared));
    assert!(w.has(&of_somebody_else));
    assert_eq!(
        w.removals_in_the_audit_log("address_verified_through_provider"),
        1
    );
}

#[test]
fn a_password_set_while_the_mail_is_opened_goes_too() {
    let w = Waiting::new();
    let credential = keys::encode_credential_key(w.user.id());
    w.f.storage
        .delete(&w.f.realm, &credential)
        .expect("an account without a password");
    let token = w.mail(true);
    let user = w.user.id().clone();
    w.f.after_reading(
        keys::encode_credential_key(w.user.id()),
        move |engine, realm| {
            engine
                .set_password(realm, &user, &password("another password of a stranger 2"))
                .expect("password");
        },
    );

    w.open(&token).expect("the owner opens the mail");

    w.f.assert_hook_ran();
    assert!(!w.password_works("another password of a stranger 2"));
}

#[test]
fn a_provider_linked_while_the_mail_is_opened_goes_too() {
    let w = Waiting::new();
    let token = w.mail(true);
    let (user, idp) = (w.user.id().clone(), w.idp.clone());
    w.f.after_reading(
        keys::encode_federation_ext_fwd_key(w.user.id(), &w.idp),
        move |engine, realm| {
            engine
                .link_external_identity(realm, &user, &idp, "stranger")
                .expect("link");
        },
    );

    w.open(&token).expect("the owner opens the mail");

    w.f.assert_hook_ran();
    assert!(!w.has(&keys::encode_federation_ext_key(&w.idp, "stranger")));
    assert!(!w.has(&keys::encode_federation_ext_fwd_key(w.user.id(), &w.idp)));
}

#[test]
fn a_user_disabled_while_the_mail_is_opened_stays_disabled() {
    let w = Waiting::new();
    let token = w.mail(true);
    let user = w.user.id().clone();
    w.f.after_reading(keys::encode_user_id(w.user.id()), move |engine, realm| {
        let target = user.clone();
        disable(engine, realm, &target);
    });

    w.open(&token).expect("the owner opens the mail");

    w.f.assert_hook_ran();
    let stored = w.f.stored(w.user.id()).expect("user");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert!(!w.password_works(STRANGERS));
}

#[test]
fn a_verified_sign_in_ends_every_link_mailed_before() {
    for verified in [true, false] {
        let w = Waiting::new();
        let (engine, realm) = (&w.f.engine, &w.f.realm);
        let registration = engine
            .issue_email_verification_token(realm, w.user.id())
            .expect("registration mail");
        let magic = engine.request_magic_link(realm, OLD).expect("magic link");
        let reset = engine
            .request_password_reset(realm, OLD)
            .expect("reset")
            .expect("a link");

        let mail = w.mail(verified);

        let new = password("a new password of the owner 3");
        assert_eq!(
            engine
                .reset_password_with_token(realm, &reset, &new)
                .is_err(),
            verified
        );
        assert_eq!(
            engine.validate_magic_link(realm, magic.token()).is_err(),
            verified
        );
        assert_eq!(w.open(&registration).is_err(), verified);
        w.open(&mail).expect("the newest mail works");
    }
}

#[test]
fn a_removal_whose_answer_was_lost_is_still_in_the_audit_log() {
    let w = Waiting::new();
    let first = w.mail(true);
    let second = w.mail(false);
    let storage = Arc::clone(&w.f.storage);
    w.f.after_reading(
        keys::encode_federation_ext_fwd_key(w.user.id(), &w.idp),
        move |_, _| storage.lose_answer.store(true, Ordering::SeqCst),
    );

    assert!(matches!(w.open(&first), Err(IdentityError::Storage(_))));
    assert!(!w.password_works(STRANGERS));
    w.open(&second).expect("the other mail");

    assert_eq!(
        w.removals_in_the_audit_log("address_verified_through_provider"),
        1
    );
}
