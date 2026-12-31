use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine};
use hearth::core::{ClientId, Clock, FakeClock, IdpId, PageRequest, RealmId, Timestamp, UserId};
use hearth::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use hearth::identity::oidc::GeneratedClientSecret;
use hearth::identity::prelude::*;
use hearth::identity::{
    ApplicationStatus, AuthenticationOptions, CleartextPassword, ClientExtensionResults,
    CompleteAuthenticationParams, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmailBranding, EmailError, EmailMessage, EmailSender, EmailService, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, ImportUserRequest, MfaProof, OAuthClient, PasswordPolicy,
    ProviderSignIn, RawCredential, RealmConfig, RegisterClientRequest, RegistrationOptions,
    SessionContext, SignInMethod, UpdateClientRequest, UpdateRealmRequest, UserStatus,
    WebAuthnAuthResult,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::webauthn_helper::TestAuthenticator;

const OLD: &str = "correct-horse-battery-staple";
const NEW: &str = "another-long-passphrase-here";
const MEANWHILE: &str = "a-third-passphrase-in-between";
const ORIGIN: &str = "https://example.com";
const RP_ID: &str = "example.com";
const NOW_SECS: u64 = 1_800_000_000;

struct Fixture {
    storage: Arc<HookedStorage>,
    engine: Arc<EmbeddedIdentityEngine>,
    realm: RealmId,
    user: UserId,
    clock: Arc<FakeClock>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(HookedStorage::new(Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        )));
        let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let fake_clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            i64::try_from(NOW_SECS).unwrap() * 1_000_000,
        )));
        let clock = Arc::clone(&fake_clock) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let engine = Arc::new(
            EmbeddedIdentityEngine::new(
                shared,
                clock,
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                audit as Arc<dyn AuditEngine>,
            )
            .unwrap(),
        );
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: "credentials".to_string(),
                config: None,
            })
            .unwrap()
            .id()
            .clone();
        let user = engine
            .import_user(
                &realm,
                &ImportUserRequest {
                    id: None,
                    email: "owner@example.com".to_string(),
                    display_name: "Owner".to_string(),
                    first_name: String::new(),
                    last_name: String::new(),
                    status: UserStatus::Active,
                    credential: Some(RawCredential {
                        phc_string: bcrypt::hash(OLD, 4).unwrap(),
                        created_at_micros: None,
                        pepper_version: None,
                    }),
                    attributes: BTreeMap::new(),
                    restored: None,
                },
            )
            .unwrap()
            .id()
            .clone();
        Self {
            storage,
            engine,
            realm,
            user,
            clock: fake_clock,
            _dir: dir,
        }
    }

    fn during_next_read(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedIdentityEngine, &RealmId, &UserId) + Send + 'static,
    ) {
        let (engine, realm, user) = (
            Arc::clone(&self.engine),
            self.realm.clone(),
            self.user.clone(),
        );
        self.storage
            .after_next_read(prefix, move || act(&engine, &realm, &user));
    }

    fn before_next_write(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedIdentityEngine, &RealmId, &UserId) + Send + 'static,
    ) {
        let (engine, realm, user) = (
            Arc::clone(&self.engine),
            self.realm.clone(),
            self.user.clone(),
        );
        self.storage
            .before_next_write(prefix, move || act(&engine, &realm, &user));
    }

    fn accepts(&self, password: &str) -> bool {
        self.engine
            .verify_password(
                &self.realm,
                &self.user,
                &CleartextPassword::from_string(password.to_string()),
            )
            .unwrap()
    }

    fn another_user(&self) -> UserId {
        self.engine
            .create_user(
                &self.realm,
                &CreateUserRequest {
                    email: format!("{}@example.com", uuid::Uuid::new_v4()),
                    display_name: "Another".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .unwrap()
            .id()
            .clone()
    }

    fn enroll_passkey(&self, user: &UserId, key: &TestAuthenticator) -> Result<(), IdentityError> {
        let challenge = self.engine.start_webauthn_registration(
            &self.realm,
            user,
            &RegistrationOptions {
                rp_id: RP_ID.to_string(),
                discoverable: true,
            },
        )?;
        let (client_data, attestation) = key.build_registration_response(&challenge, ORIGIN);
        self.engine
            .complete_webauthn_registration(
                &self.realm,
                user,
                &client_data,
                &attestation,
                ORIGIN,
                true,
                &ClientExtensionResults::default(),
            )
            .map(|_| ())
    }

    fn passkey_sign_in(
        &self,
        named: Option<&UserId>,
        owner: &UserId,
        key: &TestAuthenticator,
        count: u32,
    ) -> Result<UserId, IdentityError> {
        self.passkey_proof(named, owner, key, count)
            .map(|proof| proof.user_id().clone())
    }

    fn passkey_proof(
        &self,
        named: Option<&UserId>,
        owner: &UserId,
        key: &TestAuthenticator,
        count: u32,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        let challenge = self.engine.start_webauthn_authentication(
            &self.realm,
            named,
            &AuthenticationOptions {
                rp_id: RP_ID.to_string(),
            },
        )?;
        let handle = owner.as_uuid().to_string();
        let (client_data, auth_data, signature, _) =
            key.build_authentication_response(&challenge, ORIGIN, count, Some(&handle));
        self.engine.complete_webauthn_authentication(
            &self.realm,
            CompleteAuthenticationParams {
                credential_id: &key.credential_id,
                client_data_json: &client_data,
                authenticator_data: &auth_data,
                signature: &signature,
                user_handle: Some(handle.as_bytes()),
                origin: ORIGIN,
            },
        )
    }

    fn waiting_totp(&self) -> String {
        self.engine
            .pending_totp_replacement(&self.realm, &self.user)
            .unwrap()
            .expect("a replacement waits")
            .secret_base32
    }

    fn generation(&self) -> uuid::Uuid {
        self.engine
            .access_generation(&self.realm, &self.user)
            .unwrap()
    }

    fn confirm_replacement(
        &self,
        proved_under: uuid::Uuid,
        secret: &str,
    ) -> Result<uuid::Uuid, IdentityError> {
        let code = totp_code(secret, NOW_SECS + 30);
        self.engine
            .confirm_totp_replacement(&self.realm, &self.user, proved_under, &code)
    }

    fn enable_totp(&self) -> (String, Vec<String>) {
        let enrollment = self.engine.enroll_totp(&self.realm, &self.user).unwrap();
        self.engine
            .verify_totp_enrollment(
                &self.realm,
                &self.user,
                &totp_code(&enrollment.secret_base32, NOW_SECS),
            )
            .unwrap();
        let codes = enrollment.recovery_codes.as_slice().to_vec();
        (enrollment.secret_base32.clone(), codes)
    }

    fn disable_totp_during_next_read(&self) {
        self.during_next_read("mfa:totp:", |engine, realm, user| {
            engine.disable_mfa(realm, user).unwrap();
        });
    }

    fn assert_totp_stays_disabled(&self, answer: &Result<(), IdentityError>) {
        self.storage.assert_hook_ran();
        assert!(matches!(answer, Err(IdentityError::MfaNotEnabled)));
        assert!(!self.engine.mfa_enabled(&self.realm, &self.user).unwrap());
    }
}

fn totp_code(secret_base32: &str, unix_secs: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .unwrap();
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &(unix_secs / 30).to_be_bytes());
    let h = tag.as_ref();
    let o = usize::from(h[h.len() - 1] & 0x0f);
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    format!("{:06}", n % 1_000_000)
}

#[test]
fn a_password_change_during_a_hash_upgrade_is_kept() {
    let f = Fixture::new();
    f.during_next_read("cred:user:", |engine, realm, user| {
        engine
            .set_password(
                realm,
                user,
                &CleartextPassword::from_string(NEW.to_string()),
            )
            .unwrap();
    });

    let signed_in = f.accepts(OLD);

    f.storage.assert_hook_ran();
    assert!(!signed_in, "the old password was replaced meanwhile");
    assert!(f.accepts(NEW));
    assert!(!f.accepts(OLD));
}

#[test]
fn two_sign_ins_that_upgrade_the_same_hash_both_succeed() {
    let f = Fixture::new();
    f.during_next_read("cred:user:", |engine, realm, user| {
        assert!(engine
            .verify_password(
                realm,
                user,
                &CleartextPassword::from_string(OLD.to_string()),
            )
            .unwrap());
    });

    assert!(f.accepts(OLD));
    f.storage.assert_hook_ran();
    assert!(f.accepts(OLD));
}

#[test]
fn two_password_changes_at_once_both_enter_the_history() {
    let f = Fixture::new();
    f.engine
        .update_realm(
            &f.realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    password_policy: Some(PasswordPolicy {
                        history_depth: Some(5),
                        ..PasswordPolicy::default()
                    }),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .unwrap();
    f.storage.before_next_write("cred:history:", {
        let (engine, realm, user) = (Arc::clone(&f.engine), f.realm.clone(), f.user.clone());
        move || {
            engine
                .set_password(
                    &realm,
                    &user,
                    &CleartextPassword::from_string(MEANWHILE.to_string()),
                )
                .unwrap();
        }
    });
    let set = |password: &str| {
        f.engine.set_password(
            &f.realm,
            &f.user,
            &CleartextPassword::from_string(password.to_string()),
        )
    };

    set(NEW).unwrap();

    f.storage.assert_hook_ran();
    for used in [OLD, MEANWHILE, NEW] {
        assert!(matches!(set(used), Err(IdentityError::PasswordReused)));
    }
}

#[test]
fn a_passkey_belongs_to_one_user() {
    let f = Fixture::new();
    let key = TestAuthenticator::new(RP_ID);
    f.enroll_passkey(&f.user, &key).unwrap();
    let other = f.another_user();
    let mut copy = TestAuthenticator::new(RP_ID);
    copy.credential_id.clone_from(&key.credential_id);

    let refused = f.enroll_passkey(&other, &copy);

    assert!(matches!(
        refused,
        Err(IdentityError::WebAuthnRegistrationFailed { .. })
    ));
    assert_eq!(f.passkey_sign_in(None, &f.user, &key, 1).unwrap(), f.user);
    assert!(f
        .engine
        .list_webauthn_credentials(&f.realm, &other)
        .unwrap()
        .is_empty());
}

#[test]
fn a_passkey_registered_twice_at_once_belongs_to_the_first() {
    let f = Fixture::new();
    let key = TestAuthenticator::new(RP_ID);
    let other = f.another_user();
    let mut copy = TestAuthenticator::new(RP_ID);
    copy.credential_id.clone_from(&key.credential_id);
    let disc_key = format!(
        "webauthn:disc:{}",
        URL_SAFE_NO_PAD.encode(&key.credential_id)
    );
    let (engine, realm, owner) = (Arc::clone(&f.engine), f.realm.clone(), f.user.clone());
    let challenge = engine
        .start_webauthn_registration(
            &realm,
            &owner,
            &RegistrationOptions {
                rp_id: RP_ID.to_string(),
                discoverable: true,
            },
        )
        .unwrap();
    let (client_data, attestation) = key.build_registration_response(&challenge, ORIGIN);
    f.storage.before_next_write(&disc_key, move || {
        engine
            .complete_webauthn_registration(
                &realm,
                &owner,
                &client_data,
                &attestation,
                ORIGIN,
                true,
                &ClientExtensionResults::default(),
            )
            .unwrap();
    });

    let refused = f.enroll_passkey(&other, &copy);

    f.storage.assert_hook_ran();
    assert!(matches!(
        refused,
        Err(IdentityError::WebAuthnRegistrationFailed { .. })
    ));
    assert_eq!(f.passkey_sign_in(None, &f.user, &key, 1).unwrap(), f.user);
}

#[test]
fn removing_a_passkey_or_its_user_keeps_the_index_row_of_another_owner() {
    let f = Fixture::new();
    for delete_user in [false, true] {
        let other = f.another_user();
        let key = TestAuthenticator::new(RP_ID);
        f.enroll_passkey(&other, &key).unwrap();
        let disc_key = format!(
            "webauthn:disc:{}",
            URL_SAFE_NO_PAD.encode(&key.credential_id)
        )
        .into_bytes();
        let owner = f.user.as_uuid().to_string().into_bytes();
        f.storage.put(&f.realm, &disc_key, &owner).unwrap();

        if delete_user {
            f.engine.delete_user(&f.realm, &other).unwrap();
        } else {
            f.engine
                .revoke_webauthn_credential(&f.realm, &other, &key.credential_id)
                .unwrap();
        }

        assert_eq!(f.storage.get(&f.realm, &disc_key).unwrap(), Some(owner));
    }
}

#[test]
fn removing_a_passkey_ends_the_sessions_of_its_user() {
    for by_the_user in [false, true] {
        let f = Fixture::new();
        let key = TestAuthenticator::new(RP_ID);
        f.enroll_passkey(&f.user, &key).unwrap();
        let session = f
            .engine
            .create_session(
                &f.realm,
                &f.user,
                &SessionContext {
                    mfa_proof: MfaProof::Proved,
                    ..SessionContext::default()
                },
            )
            .unwrap();

        if by_the_user {
            f.engine
                .remove_own_passkey(&f.realm, &f.user, &key.credential_id)
                .unwrap();
        } else {
            f.engine
                .revoke_webauthn_credential(&f.realm, &f.user, &key.credential_id)
                .unwrap();
        }

        assert!(f
            .engine
            .get_session(&f.realm, session.id())
            .unwrap()
            .is_none());
    }
}

#[test]
fn a_passkey_check_opens_a_session_only_while_the_access_is_unchanged() {
    let f = Fixture::new();
    let key = TestAuthenticator::new(RP_ID);
    f.enroll_passkey(&f.user, &key).unwrap();
    f.engine
        .set_password(&f.realm, &f.user, &password(NEW))
        .unwrap();
    let sign_in = |proof: &WebAuthnAuthResult| {
        f.engine.start_session(
            &f.realm,
            &f.user,
            proof.access_generation(),
            &SessionContext {
                mfa_proof: MfaProof::ProvedWebAuthn,
                ..SessionContext::default()
            },
        )
    };
    let proof = f.passkey_proof(None, &f.user, &key, 1).unwrap();
    sign_in(&proof).expect("the access has not changed since the check");

    f.engine
        .revoke_all_user_sessions(&f.realm, &f.user, None)
        .unwrap();
    assert!(matches!(sign_in(&proof), Err(IdentityError::Unauthorized)));
}

#[test]
fn a_passkey_check_that_meets_the_end_of_the_access_opens_no_session() {
    let f = Fixture::new();
    let key = TestAuthenticator::new(RP_ID);
    f.enroll_passkey(&f.user, &key).unwrap();
    f.during_next_read("webauthn:cred:", |engine, realm, user| {
        engine.revoke_all_user_sessions(realm, user, None).unwrap();
    });

    let proof = f.passkey_proof(None, &f.user, &key, 1).unwrap();

    f.storage.assert_hook_ran();
    assert!(matches!(
        f.engine.start_session(
            &f.realm,
            &f.user,
            proof.access_generation(),
            &SessionContext {
                mfa_proof: MfaProof::ProvedWebAuthn,
                ..SessionContext::default()
            },
        ),
        Err(IdentityError::Unauthorized)
    ));
}

#[test]
fn a_passkey_removed_during_a_sign_in_or_a_rename_stays_removed() {
    for rename in [false, true] {
        let f = Fixture::new();
        let key = TestAuthenticator::new(RP_ID);
        f.enroll_passkey(&f.user, &key).unwrap();
        let id = key.credential_id.clone();
        f.during_next_read("webauthn:cred:", move |engine, realm, user| {
            engine.revoke_webauthn_credential(realm, user, &id).unwrap();
        });

        let answer = if rename {
            f.engine
                .rename_webauthn_credential(&f.realm, &f.user, &key.credential_id, "Laptop")
        } else {
            f.passkey_sign_in(Some(&f.user), &f.user, &key, 1)
                .map(|_| ())
        };

        f.storage.assert_hook_ran();
        assert!(matches!(
            answer,
            Err(IdentityError::WebAuthnCredentialNotFound)
        ));
        assert!(f
            .engine
            .list_webauthn_credentials(&f.realm, &f.user)
            .unwrap()
            .is_empty());
        assert!(matches!(
            f.passkey_sign_in(Some(&f.user), &f.user, &key, 2),
            Err(IdentityError::WebAuthnCredentialNotFound)
        ));
    }
}

#[test]
fn a_passkey_rename_and_a_sign_in_at_once_keep_both_changes() {
    let f = Fixture::new();
    let key = TestAuthenticator::new(RP_ID);
    f.enroll_passkey(&f.user, &key).unwrap();
    let id = key.credential_id.clone();
    f.during_next_read("webauthn:cred:", move |engine, realm, user| {
        engine
            .rename_webauthn_credential(realm, user, &id, "Laptop")
            .unwrap();
    });

    f.passkey_sign_in(Some(&f.user), &f.user, &key, 5).unwrap();

    f.storage.assert_hook_ran();
    let listed = f
        .engine
        .list_webauthn_credentials(&f.realm, &f.user)
        .unwrap();
    assert_eq!(listed[0].name(), Some("Laptop"));
    assert!(
        f.passkey_sign_in(Some(&f.user), &f.user, &key, 5).is_err(),
        "the signature counter of the first sign-in was kept"
    );
}

#[test]
fn a_replacement_started_during_a_confirmation_is_kept() {
    let f = Fixture::new();
    f.enable_totp();
    f.engine.start_totp_replacement(&f.realm, &f.user).unwrap();
    let first = f.waiting_totp();
    f.before_next_write("mfa:totp:", |engine, realm, user| {
        engine.start_totp_replacement(realm, user).unwrap();
    });

    let answer = f.confirm_replacement(f.generation(), &first);
    f.storage.assert_hook_ran();
    assert!(
        matches!(answer, Err(IdentityError::MfaNotEnabled)),
        "{answer:?}"
    );
    assert_ne!(f.waiting_totp(), first, "the newer replacement goes on");
}

#[test]
fn a_replaced_authenticator_ends_every_session_but_not_the_sign_in_that_replaced_it() {
    let f = Fixture::new();
    f.enable_totp();
    f.engine.start_totp_replacement(&f.realm, &f.user).unwrap();
    let new = f.waiting_totp();
    let proved = SessionContext {
        mfa_proof: MfaProof::Proved,
        ..SessionContext::default()
    };
    let session = f.engine.create_session(&f.realm, &f.user, &proved).unwrap();
    let before = f.generation();

    let after = f.confirm_replacement(before, &new).unwrap();

    assert_ne!(after, before);
    assert_eq!(after, f.generation(), "the running sign-in goes on");
    let open = f.engine.get_session(&f.realm, session.id()).unwrap();
    assert!(open.is_none(), "the older session is over");
}

#[test]
fn a_cut_off_during_the_confirmation_refuses_the_new_authenticator() {
    let f = Fixture::new();
    f.enable_totp();
    f.engine.start_totp_replacement(&f.realm, &f.user).unwrap();
    let new = f.waiting_totp();
    f.before_next_write("mfa:totp:", |engine, realm, user| {
        engine.revoke_all_user_sessions(realm, user, None).unwrap();
    });

    let answer = f.confirm_replacement(f.generation(), &new);

    f.storage.assert_hook_ran();
    assert!(
        matches!(answer, Err(IdentityError::InvalidToken)),
        "{answer:?}"
    );
    assert_eq!(f.waiting_totp(), new, "the old app stays");
}

#[test]
fn turning_totp_off_during_a_code_check_is_kept() {
    let f = Fixture::new();
    let (secret, _) = f.enable_totp();
    f.disable_totp_during_next_read();
    let answer = f
        .engine
        .verify_totp(&f.realm, &f.user, &totp_code(&secret, NOW_SECS + 30));
    f.assert_totp_stays_disabled(&answer);
}

#[test]
fn turning_totp_off_during_a_recovery_code_check_is_kept() {
    let f = Fixture::new();
    let (_, codes) = f.enable_totp();
    f.disable_totp_during_next_read();
    let answer = f.engine.verify_recovery_code(&f.realm, &f.user, &codes[0]);
    f.assert_totp_stays_disabled(&answer);
}

#[test]
fn turning_totp_off_while_new_recovery_codes_are_made_is_kept() {
    let f = Fixture::new();
    f.enable_totp();
    f.disable_totp_during_next_read();
    let answer = f
        .engine
        .regenerate_recovery_codes(&f.realm, &f.user)
        .map(|_| ());
    f.assert_totp_stays_disabled(&answer);
}

#[test]
fn a_second_enrolment_does_not_turn_a_confirmed_one_off() {
    let f = Fixture::new();
    let first = f.engine.enroll_totp(&f.realm, &f.user).unwrap();
    let code = totp_code(&first.secret_base32, NOW_SECS);
    f.during_next_read("mfa:totp:", move |engine, realm, user| {
        engine.verify_totp_enrollment(realm, user, &code).unwrap();
    });

    let second = f.engine.enroll_totp(&f.realm, &f.user).map(|_| ());

    f.storage.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::MfaAlreadyEnabled)));
    assert!(f.engine.mfa_enabled(&f.realm, &f.user).unwrap());
}

struct NoMail;

impl EmailSender for NoMail {
    fn send(&self, _message: &EmailMessage) -> Result<(), EmailError> {
        Ok(())
    }
}

fn send_code(engine: &EmbeddedIdentityEngine, realm: &RealmId) -> Result<String, IdentityError> {
    let service = EmailService::new(
        Arc::new(NoMail),
        "Hearth".to_string(),
        None,
        EmailBranding::default(),
        String::new(),
        None,
    )
    .unwrap();
    engine.issue_email_otp(
        realm,
        "owner@example.com",
        b"a-key-for-this-test-only",
        &service,
        hearth::identity::MailedCodeUse::SecondFactor,
        NOW_SECS,
    )
}

#[test]
fn two_requests_at_once_cannot_share_the_last_email_code() {
    let f = Fixture::new();
    for _ in 0..4 {
        send_code(&f.engine, &f.realm).unwrap();
    }
    f.during_next_read("email:resend_count:", |engine, realm, _| {
        send_code(engine, realm).unwrap();
    });

    let sixth = send_code(&f.engine, &f.realm);

    f.storage.assert_hook_ran();
    assert!(matches!(sixth, Err(IdentityError::RateLimited)));
}

fn password(text: &str) -> CleartextPassword {
    CleartextPassword::from_string(text.to_string())
}

#[test]
fn a_password_change_is_refused_when_the_checked_password_was_replaced() {
    let f = Fixture::new();
    assert!(f.accepts(OLD));
    f.before_next_write("cred:user:", |engine, realm, user| {
        engine
            .change_password(realm, user, &password(OLD), &password(MEANWHILE))
            .unwrap();
    });

    let changed = f
        .engine
        .change_password(&f.realm, &f.user, &password(OLD), &password(NEW));

    f.storage.assert_hook_ran();
    assert!(matches!(
        changed,
        Err(IdentityError::InvalidCredential { .. })
    ));
    assert!(f.accepts(MEANWHILE));
}

#[test]
fn a_reset_link_is_refused_when_the_password_was_changed_meanwhile() {
    let f = Fixture::new();
    let link = f
        .engine
        .request_password_reset(&f.realm, "owner@example.com")
        .unwrap()
        .unwrap();
    f.clock.advance(1_000_000);
    f.before_next_write("cred:user:", |engine, realm, user| {
        engine
            .set_password(realm, user, &password(MEANWHILE))
            .unwrap();
    });

    let reset = f
        .engine
        .reset_password_with_token(&f.realm, &link, &password(NEW));

    f.storage.assert_hook_ran();
    assert!(matches!(
        reset,
        Err(IdentityError::PasswordResetTokenInvalid)
    ));
    assert!(f.accepts(MEANWHILE));
}

type Request = fn(&Fixture) -> Result<(), IdentityError>;

const SECRET_WRITERS: [(&str, Request); 4] = [
    ("cred:user:", |f| {
        f.engine
            .change_password(&f.realm, &f.user, &password(OLD), &password(NEW))
    }),
    ("cred:user:", |f| {
        f.engine.set_password(&f.realm, &f.user, &password(NEW))
    }),
    ("mfa:totp:", |f| {
        f.engine.enroll_totp(&f.realm, &f.user).map(|_| ())
    }),
    ("webauthn:", |f| {
        f.enroll_passkey(&f.user, &TestAuthenticator::new(RP_ID))
    }),
];

impl Fixture {
    fn assert_no_secret_is_stored(&self, case: &str) {
        for prefix in ["cred:", "mfa:totp:", "webauthn:"] {
            let end = [prefix.as_bytes(), &[0xff]].concat();
            let left = self
                .storage
                .scan(&self.realm, prefix.as_bytes(), &end)
                .unwrap();
            assert_eq!(left.len(), 0, "{prefix} after {case}");
        }
    }
}

#[test]
fn a_user_deleted_meanwhile_leaves_no_secret_behind() {
    for (secret, request) in SECRET_WRITERS {
        let f = Fixture::new();
        assert!(f.accepts(OLD));
        f.before_next_write(secret, |engine, realm, user| {
            engine.delete_user(realm, user).unwrap();
        });

        let answer = request(&f);

        f.storage.assert_hook_ran();
        assert!(
            matches!(
                answer,
                Err(IdentityError::UserNotFound | IdentityError::InvalidCredential { .. })
            ),
            "{secret}"
        );
        f.assert_no_secret_is_stored(secret);
    }
}

#[test]
fn a_secret_stored_during_a_deletion_is_deleted_too() {
    for (secret, request) in SECRET_WRITERS.into_iter().skip(1) {
        let f = Arc::new(Fixture::new());
        assert!(f.accepts(OLD));
        let during = Arc::clone(&f);
        f.storage
            .after_next_read("usr:email:", move || request(&during).unwrap());

        f.engine.delete_user(&f.realm, &f.user).unwrap();

        f.storage.assert_hook_ran();
        f.assert_no_secret_is_stored(secret);
    }
}

#[test]
fn a_refused_password_change_is_not_recorded_as_a_change() {
    let f = Fixture::new();
    let clock = Arc::clone(&f.clock) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(&f.storage) as _, clock);
    let changes = || {
        let events = audit
            .query(&AuditQuery::for_realm(f.realm.clone()))
            .unwrap();
        events
            .iter()
            .filter(|event| event.action == AuditAction::CredentialChanged)
            .count()
    };
    let before = changes();

    let refused = f
        .engine
        .change_password(&f.realm, &f.user, &password(OLD), &password("short"));

    assert!(matches!(refused, Err(IdentityError::InvalidInput { .. })));
    assert_eq!(changes(), before);
    f.engine
        .change_password(&f.realm, &f.user, &password(OLD), &password(NEW))
        .unwrap();
    assert_eq!(changes(), before + 1, "the test sees a recorded change");
}

const ISSUER: &str = "https://idp.example";

fn connector(f: &Fixture) -> IdpConfig {
    let config = IdpConfig {
        disabled: false,
        id: IdpId::generate(),
        realm_id: f.realm.clone(),
        name: "corp".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Corp".to_string(),
        issuer: ISSUER.to_string(),
        authorization_endpoint: String::new(),
        token_endpoint: String::new(),
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: Vec::new(),
        client_id: String::new(),
        client_secret: FederationSecret::new(String::new()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: 60,
        sign_authn_requests: false,
        portal_sign_in: false,
        want_assertions_signed: false,
        trust_asserted_email: false,
        allow_new_users: true,
        apple: None,
        created_at: Timestamp::from_micros(0),
        updated_at: Timestamp::from_micros(0),
    };
    f.engine.register_idp(&config).unwrap();
    config
}

fn link(f: &Fixture, idp: &IdpId, sub: &str) -> Result<(), IdentityError> {
    f.engine
        .link_external_identity(&f.realm, &f.user, idp, ISSUER, sub)
}

fn before_the_next_write(
    f: &Fixture,
    prefix: &str,
    act: impl FnOnce(&EmbeddedIdentityEngine, &RealmId, &UserId) + Send + 'static,
) {
    let (engine, realm, user) = (Arc::clone(&f.engine), f.realm.clone(), f.user.clone());
    f.storage
        .before_next_write(prefix, move || act(&engine, &realm, &user));
}

fn owner(f: &Fixture, idp: &IdpId, sub: &str) -> Option<UserId> {
    f.engine
        .find_user_by_external_identity(&f.realm, idp, sub)
        .unwrap()
}

#[test]
fn two_links_of_one_provider_at_the_same_time_leave_one() {
    for prefix in ["fed:ext:", "fed:ext_fwd:"] {
        let f = Fixture::new();
        let idp = connector(&f).id;
        let same = idp.clone();
        before_the_next_write(&f, prefix, move |engine, realm, user| {
            engine
                .link_external_identity(realm, user, &same, ISSUER, "sub-b")
                .unwrap();
        });

        let second = link(&f, &idp, "sub-a");

        f.storage.assert_hook_ran();
        assert!(
            matches!(second, Err(IdentityError::FederationAlreadyLinked)),
            "{second:?}"
        );
        assert_eq!(owner(&f, &idp, "sub-a"), None, "a link that no list shows");
        assert_eq!(owner(&f, &idp, "sub-b"), Some(f.user.clone()));
    }
}

#[test]
fn a_link_is_refused_when_the_connector_changes_under_it() {
    for remove in [false, true] {
        let f = Fixture::new();
        let mut config = connector(&f);
        let idp = config.id.clone();
        config.issuer = "https://other-issuer.example".to_string();
        before_the_next_write(&f, "fed:ext:", move |engine, realm, _| {
            if remove {
                engine.disable_idp(realm, &config.id).unwrap();
            } else {
                engine.register_idp(&config).unwrap();
            }
        });

        let refused = link(&f, &idp, "sub-a");

        f.storage.assert_hook_ran();
        assert!(
            matches!(refused, Err(IdentityError::FederationInvalidState)),
            "removed: {remove}: {refused:?}"
        );
        assert_eq!(owner(&f, &idp, "sub-a"), None);
    }
}

#[test]
fn a_connector_change_also_removes_the_link_that_came_in_between() {
    let f = Fixture::new();
    let mut config = connector(&f);
    let idp = config.id.clone();
    let same = idp.clone();
    before_the_next_write(&f, "fed:idp:", move |engine, realm, user| {
        engine
            .link_external_identity(realm, user, &same, ISSUER, "sub-a")
            .unwrap();
    });

    config.issuer = "https://other-issuer.example".to_string();
    f.engine.register_idp(&config).unwrap();

    f.storage.assert_hook_ran();
    assert_eq!(owner(&f, &idp, "sub-a"), None);
}

#[test]
fn a_connector_that_was_switched_off_keeps_its_links_only_for_the_same_issuer() {
    for (issuer, kept) in [(ISSUER, true), ("https://other-issuer.example", false)] {
        let f = Fixture::new();
        let mut config = connector(&f);
        let idp = config.id.clone();
        link(&f, &idp, "sub-a").unwrap();
        f.engine.disable_idp(&f.realm, &idp).unwrap();

        config.issuer = issuer.to_string();
        f.engine.register_idp(&config).unwrap();

        assert_eq!(owner(&f, &idp, "sub-a").is_some(), kept, "{issuer}");
    }
}

#[test]
fn an_unlink_also_removes_the_link_that_came_in_between() {
    let f = Fixture::new();
    let idp = connector(&f).id;
    link(&f, &idp, "sub-a").unwrap();
    let same = idp.clone();
    before_the_next_write(&f, "fed:ext:", move |engine, realm, user| {
        engine.unlink_external_identity(realm, user, &same).unwrap();
        engine
            .link_external_identity(realm, user, &same, ISSUER, "sub-b")
            .unwrap();
    });

    f.engine
        .unlink_external_identity(&f.realm, &f.user, &idp)
        .unwrap();

    f.storage.assert_hook_ran();
    assert_eq!(owner(&f, &idp, "sub-a"), None);
    assert_eq!(owner(&f, &idp, "sub-b"), None, "a link that no list shows");
}

#[test]
fn a_user_who_is_deleted_during_a_link_leaves_no_link() {
    let f = Fixture::new();
    let idp = connector(&f).id;
    before_the_next_write(&f, "fed:ext:", |engine, realm, user| {
        engine.delete_user(realm, user).unwrap();
    });

    let refused = link(&f, &idp, "sub-a");

    f.storage.assert_hook_ran();
    assert!(
        matches!(refused, Err(IdentityError::UserNotFound)),
        "{refused:?}"
    );
    assert_eq!(owner(&f, &idp, "sub-a"), None, "a link to nobody");
}

#[test]
fn sessions_end_in_the_write_that_removes_their_link() {
    type End = fn(&EmbeddedIdentityEngine, &RealmId, &UserId, &IdpId);
    let ends: [(&str, End); 2] = [
        ("unlink", |engine, realm, user, idp| {
            engine.unlink_external_identity(realm, user, idp).unwrap();
        }),
        ("connector moved", |engine, realm, _, idp| {
            let mut config = engine.get_idp(realm, idp).unwrap().unwrap();
            config.issuer = "https://other-issuer.example".to_string();
            engine.register_idp(&config).unwrap();
        }),
    ];
    for (name, end) in ends {
        let f = Fixture::new();
        let idp = connector(&f).id;
        link(&f, &idp, "sub-a").unwrap();
        let context = SessionContext {
            sign_in: SignInMethod::FederatedBy(ProviderSignIn::new(&idp, None)),
            ..SessionContext::default()
        };
        let first = f.engine.create_session(&f.realm, &f.user, &context);
        let first = first.unwrap().id().clone();
        let (late, began) = std::sync::mpsc::channel();
        f.before_next_write("fed:ext_fwd:", move |engine, realm, user| {
            assert!(engine.get_session(realm, &first).unwrap().is_some());
            let meanwhile = if name == "unlink" {
                SessionContext::default()
            } else {
                context
            };
            let session = engine.create_session(realm, user, &meanwhile).unwrap();
            late.send((first, session.id().clone())).unwrap();
        });

        end(&f.engine, &f.realm, &f.user, &idp);

        f.storage.assert_hook_ran();
        let (first, meanwhile) = began.recv().unwrap();
        assert_eq!(owner(&f, &idp, "sub-a"), None, "{name}");
        for (which, id) in [("before", first), ("meanwhile", meanwhile)] {
            let session = f.engine.get_session(&f.realm, &id).unwrap();
            assert!(session.is_none(), "{name}: a session made {which}");
        }
    }
}

#[test]
fn of_two_unlinks_at_once_the_last_way_in_stays() {
    let mut f = Fixture::new();
    f.user = f.another_user();
    let [one, two] = ["one", "two"].map(|sub| {
        let idp = connector(&f).id;
        link(&f, &idp, sub).unwrap();
        idp
    });
    let first = one.clone();
    before_the_next_write(&f, "fed:ext:", move |engine, realm, user| {
        engine
            .unlink_external_identity(realm, user, &first)
            .unwrap();
    });

    let second = f.engine.unlink_external_identity(&f.realm, &f.user, &two);

    f.storage.assert_hook_ran();
    assert!(
        matches!(second, Err(IdentityError::LastSignInMethod)),
        "{second:?}"
    );
    assert_eq!(owner(&f, &one, "one"), None);
    assert_eq!(owner(&f, &two, "two"), Some(f.user.clone()));
}

#[test]
fn a_sign_in_that_loses_its_link_gets_no_session() {
    let f = Fixture::new();
    let idp = connector(&f).id;
    link(&f, &idp, "sub-a").unwrap();
    let same = idp.clone();
    f.during_next_read("usr:id:", move |engine, realm, user| {
        engine.unlink_external_identity(realm, user, &same).unwrap();
    });
    let context = SessionContext {
        sign_in: SignInMethod::FederatedBy(ProviderSignIn::new(&idp, None)),
        ..SessionContext::default()
    };

    let refused = f.engine.create_session(&f.realm, &f.user, &context);

    f.storage.assert_hook_ran();
    assert!(
        matches!(refused, Err(IdentityError::FederationNotLinked)),
        "{refused:?}"
    );
    let page = PageRequest::new(0, 10);
    let sessions = f.engine.list_sessions_by_user(&f.realm, &f.user, &page);
    let live = sessions.unwrap().items.into_iter().filter(|session| {
        let found = f.engine.get_session(&f.realm, session.id()).unwrap();
        found.is_some()
    });
    assert_eq!(live.count(), 0, "the session that was written is ended");
}

#[test]
fn a_connector_changed_while_it_is_disabled_keeps_the_change() {
    let f = Fixture::new();
    let config = connector(&f);
    let mut moved = config.clone();
    moved.display_name = "Corp two".to_string();
    f.before_next_write("fed:idp:", move |engine, _, _| {
        engine.register_idp(&moved).unwrap();
    });

    f.engine.disable_idp(&f.realm, &config.id).unwrap();

    f.storage.assert_hook_ran();
    let row = format!("fed:idp:{}", config.id.as_uuid());
    let stored = f.storage.get(&f.realm, row.as_bytes()).unwrap().unwrap();
    let stored: IdpConfig = serde_json::from_slice(&stored).unwrap();
    assert!(stored.disabled);
    assert_eq!(stored.display_name, "Corp two");
}

fn application(f: &Fixture) -> OAuthClient {
    let secret = GeneratedClientSecret::generate();
    let request = RegisterClientRequest {
        client_name: "app".to_string(),
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        generated_client_secret: Some(secret),
        ..RegisterClientRequest::default()
    };
    f.engine.register_client(&f.realm, &request).unwrap()
}

fn archive_before_the_write(f: &Fixture, client: &ClientId) {
    let client = client.clone();
    f.before_next_write("oauth:client:", move |engine, realm, _| {
        let archive = UpdateClientRequest {
            status: Some(ApplicationStatus::Archived),
            ..UpdateClientRequest::default()
        };
        engine.update_client(realm, &client, &archive).unwrap();
    });
}

fn renamed() -> UpdateClientRequest {
    UpdateClientRequest {
        client_name: Some("renamed".to_string()),
        ..UpdateClientRequest::default()
    }
}

#[test]
fn an_application_archived_during_another_change_stays_archived() {
    let f = Fixture::new();
    let id = application(&f).client_id().clone();
    archive_before_the_write(&f, &id);

    let changed = f.engine.update_client(&f.realm, &id, &renamed()).unwrap();

    f.storage.assert_hook_ran();
    assert_eq!(changed.client_name(), "renamed");
    assert_eq!(changed.status(), ApplicationStatus::Archived);
    let stored = f.engine.get_client(&f.realm, &id).unwrap();
    assert_eq!(stored, Some(changed));
}

#[test]
fn an_application_archived_while_its_secret_is_renewed_stays_archived() {
    let f = Fixture::new();
    let before = application(&f);
    let id = before.client_id().clone();
    archive_before_the_write(&f, &id);

    f.engine.regenerate_client_secret(&f.realm, &id).unwrap();

    f.storage.assert_hook_ran();
    let after = f.engine.get_client(&f.realm, &id).unwrap().unwrap();
    assert_eq!(after.status(), ApplicationStatus::Archived);
    assert_ne!(after, before);
}

#[test]
fn an_application_deleted_during_another_change_stays_deleted() {
    let f = Fixture::new();
    let id = application(&f).client_id().clone();
    let target = id.clone();
    f.before_next_write("oauth:client:", move |engine, realm, _| {
        engine.delete_client(realm, &target).unwrap();
    });

    let changed = f.engine.update_client(&f.realm, &id, &renamed());

    f.storage.assert_hook_ran();
    assert!(matches!(changed, Err(IdentityError::ClientNotFound)));
    assert_eq!(f.engine.get_client(&f.realm, &id).unwrap(), None);
}
