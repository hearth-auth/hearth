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
        let mut user = f.stored(user.id()).expect("stored user");
        user.set_status(UserStatus::PendingVerification);
        let row = EmbeddedIdentityEngine::serialize_user(&user).expect("user row");
        f.storage
            .put(&f.realm, &keys::encode_user_id(user.id()), &row)
            .expect("a waiting account that still has a session");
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
            disabled: false,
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
        let identity = sign_in_of_the_owner(&self.idp, verified);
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

    fn without_password(&self) {
        let credential = keys::encode_credential_key(self.user.id());
        self.f
            .storage
            .delete(&self.f.realm, &credential)
            .expect("remove the password");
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

    fn removals_in_the_audit_log(&self) -> usize {
        self.removals("address_verified_through_provider")
    }

    pub(super) fn removals(&self, reason: &str) -> usize {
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

fn sign_in_of_the_owner(idp: &IdpId, verified: bool) -> ExternalIdentity {
    ExternalIdentity {
        idp_id: idp.clone(),
        issuer: "https://idp.example".to_string(),
        external_sub: "owner".to_string(),
        email: OLD.to_string(),
        email_verified: verified,
        display_name: String::new(),
        first_name: String::new(),
        last_name: String::new(),
        picture_url: None,
        session_until: None,
        authenticated_at: None,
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
    let unknown_provider = IdpId::generate();
    w.put(
        &keys::encode_federation_ext_fwd_key(id, &unknown_provider),
        b"stranger",
    );
    w.put(
        &keys::encode_federation_ext_key(&unknown_provider, "stranger"),
        id.as_uuid().as_bytes(),
    );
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
    let links = w.f.engine.list_external_identities_for_user(&w.f.realm, id);
    assert_eq!(links.expect("links"), Vec::new());
    assert!(w.has(&shared));
    assert!(w.has(&of_somebody_else));
    assert_eq!(w.removals_in_the_audit_log(), 1);
}

#[test]
fn a_password_set_while_the_mail_is_opened_goes_too() {
    let w = Waiting::new();
    w.without_password();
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
                .link_external_identity(realm, &user, &idp, "https://idp.example", "stranger")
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

    assert!(matches!(
        w.open(&token),
        Err(IdentityError::VerificationTokenInvalid)
    ));

    w.f.assert_hook_ran();
    let stored = w.f.stored(w.user.id()).expect("user");
    assert_eq!(stored.status(), UserStatus::Disabled);
    assert!(!w.password_works(STRANGERS));
}

#[test]
fn a_verified_sign_in_ends_every_link_mailed_before() {
    for verified in [true, false] {
        let w = Waiting::new();
        let magic = w.f.engine.request_magic_link(&w.f.realm, OLD);
        let magic = magic.expect("magic link");
        let mail = w.mail(verified);
        let opened = w.f.engine.validate_magic_link(&w.f.realm, magic.token());
        assert_eq!(opened.is_err(), verified, "magic link");
        assert_eq!(w.open(&mail).is_ok(), verified, "the newest mail");

        let w = Waiting::new();
        let reset = w.f.engine.request_password_reset(&w.f.realm, OLD);
        let reset = reset.expect("reset").expect("a link");
        let mail = w.mail(verified);
        let new = password("a new password of the owner 3");
        let used =
            w.f.engine
                .reset_password_with_token(&w.f.realm, &reset, &new);
        assert_eq!(used.is_err(), verified, "reset link");
        assert_eq!(w.open(&mail).is_ok(), verified, "the newest mail");

        let w = Waiting::new();
        let registration =
            w.f.engine
                .issue_email_verification_token(&w.f.realm, w.user.id());
        let registration = registration.expect("registration mail");
        let mail = w.mail(verified);
        assert_eq!(w.open(&registration).is_err(), verified, "registration");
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

    assert_eq!(w.removals_in_the_audit_log(), 1);
}

fn activate() -> UpdateUserRequest {
    UpdateUserRequest {
        status: Some(UserStatus::Active),
        ..UpdateUserRequest::default()
    }
}

#[test]
fn a_password_set_while_an_administrator_activates_the_account_goes_too() {
    let w = Waiting::new();
    w.without_password();
    let user = w.user.id().clone();
    w.f.after_reading(
        keys::encode_credential_key(w.user.id()),
        move |engine, realm| {
            engine
                .set_password(realm, &user, &password("another password of a stranger 2"))
                .expect("password");
        },
    );

    w.f.update(w.user.id(), &activate()).expect("activate");

    w.f.assert_hook_ran();
    assert!(!w.password_works("another password of a stranger 2"));
}

#[test]
fn an_activation_whose_answer_was_lost_is_still_in_the_audit_log() {
    let w = Waiting::new();
    let storage = Arc::clone(&w.f.storage);
    w.f.after_reading(keys::encode_credential_key(w.user.id()), move |_, _| {
        storage.lose_answer.store(true, Ordering::SeqCst);
    });

    assert!(w.f.update(w.user.id(), &activate()).is_err());
    assert!(!w.password_works(STRANGERS));
    w.f.update(w.user.id(), &activate()).expect("again");

    assert_eq!(w.removals("status_set_before_email_verified"), 1);
}

#[test]
fn the_mail_of_a_provider_sign_in_proves_only_the_address_it_was_sent_to() {
    let w = Waiting::new();
    let mail = w.mail(true);
    w.f.update(w.user.id(), &new_email("moved@example.com"))
        .expect("change the address");

    assert!(matches!(
        w.open(&mail),
        Err(IdentityError::VerificationTokenInvalid)
    ));
    let stored = w.f.stored(w.user.id()).expect("user");
    assert_eq!(stored.status(), UserStatus::PendingVerification);
}

#[test]
fn links_end_whatever_the_clocks_of_the_nodes_say() {
    let w = Waiting::new();
    let (engine, realm) = (&w.f.engine, &w.f.realm);
    w.f.clock.advance(5_000_000);
    let mailed_by_a_node_that_is_ahead = engine
        .issue_email_verification_token(realm, w.user.id())
        .expect("registration mail");
    w.f.clock.set(Timestamp::from_micros(1_000_000));

    let mail = w.mail(true);

    assert!(w.open(&mailed_by_a_node_that_is_ahead).is_err());
    w.open(&mail).expect("the newest mail works");
}

#[test]
fn a_link_that_ends_while_it_is_opened_activates_nothing() {
    let w = Waiting::new();
    let (engine, realm) = (&w.f.engine, &w.f.realm);
    let registration = engine
        .issue_email_verification_token(realm, w.user.id())
        .expect("registration mail");
    let (user, idp) = (w.user.clone(), w.idp.clone());
    w.f.after_reading(keys::encode_user_id(w.user.id()), move |engine, realm| {
        engine
            .issue_provider_verification_token(realm, &user, &sign_in_of_the_owner(&idp, true))
            .expect("the owner signs in");
    });

    assert!(w.open(&registration).is_err());

    w.f.assert_hook_ran();
    let stored = w.f.stored(w.user.id()).expect("user");
    assert_eq!(stored.status(), UserStatus::PendingVerification);
}

#[test]
fn an_administrator_who_activates_a_waiting_account_ends_what_was_opened_before() {
    let w = Waiting::new();
    let (engine, realm, id) = (&w.f.engine, &w.f.realm, w.user.id());
    let before = engine.access_generation(realm, id).expect("before");

    w.f.update(id, &activate()).expect("activate");

    assert!(!w.password_works(STRANGERS));
    assert!(engine
        .get_session(realm, &w.session)
        .expect("session")
        .is_none());
    assert_ne!(engine.access_generation(realm, id).expect("after"), before);
}
