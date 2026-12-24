use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    AuthenticationOptions, ClientExtensionResults, CompleteAuthenticationParams,
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, IdentityError, RegistrationOptions, WebAuthnAuthResult, WebAuthnCredentialInfo,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::webauthn_helper::TestAuthenticator;

const RP: &str = "example.com";
const ORIGIN: &str = "https://example.com";
const FIVE_MINUTES: i64 = 5 * 60 * 1_000_000;

struct Cluster {
    storage: Arc<HookedStorage>,
    clock: Arc<FakeClock>,
    here: Arc<EmbeddedIdentityEngine>,
    there: Arc<EmbeddedIdentityEngine>,
    realm: RealmId,
    user: UserId,
    passkey: TestAuthenticator,
    _dir: tempfile::TempDir,
}

fn node(storage: &Arc<HookedStorage>, clock: &Arc<FakeClock>) -> Arc<EmbeddedIdentityEngine> {
    let audit = EmbeddedAuditEngine::new(
        Arc::clone(storage) as Arc<dyn StorageEngine>,
        Arc::clone(clock) as Arc<dyn Clock>,
    );
    Arc::new(
        EmbeddedIdentityEngine::new(
            Arc::clone(storage) as Arc<dyn StorageEngine>,
            Arc::clone(clock) as Arc<dyn Clock>,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::new(audit) as Arc<dyn AuditEngine>,
        )
        .unwrap(),
    )
}

fn new_realm(node: &EmbeddedIdentityEngine, name: &str) -> RealmId {
    node.create_realm(&CreateRealmRequest {
        name: name.into(),
        config: None,
    })
    .unwrap()
    .id()
    .clone()
}

impl Cluster {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(HookedStorage::new(Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        )));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
            1_700_000_000_000_000,
        )));
        let (here, there) = (node(&storage, &clock), node(&storage, &clock));
        let realm = new_realm(&here, "passkeys");
        let user = here
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "ada@example.com".into(),
                    display_name: "Ada".into(),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: std::collections::BTreeMap::new(),
                },
            )
            .unwrap()
            .id()
            .clone();
        Self {
            storage,
            clock,
            here,
            there,
            realm,
            user,
            passkey: TestAuthenticator::new(RP),
            _dir: dir,
        }
    }

    fn registration_challenge(&self, node: &EmbeddedIdentityEngine) -> Vec<u8> {
        node.start_webauthn_registration(
            &self.realm,
            &self.user,
            &RegistrationOptions {
                rp_id: RP.into(),
                discoverable: true,
            },
        )
        .unwrap()
    }

    fn register(
        &self,
        node: &EmbeddedIdentityEngine,
        challenge: &[u8],
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        let (client_data, attestation) =
            self.passkey.build_registration_response(challenge, ORIGIN);
        node.complete_webauthn_registration(
            &self.realm,
            &self.user,
            &client_data,
            &attestation,
            ORIGIN,
            true,
            &ClientExtensionResults::default(),
        )
    }

    fn sign_in_challenge(&self, node: &EmbeddedIdentityEngine) -> Vec<u8> {
        node.start_webauthn_authentication(
            &self.realm,
            None,
            &AuthenticationOptions { rp_id: RP.into() },
        )
        .unwrap()
    }

    fn answer(&self, challenge: &[u8]) -> Answer {
        let (client_data, authenticator_data, signature, _) = self
            .passkey
            .build_authentication_response(challenge, ORIGIN, 0, None);
        Answer {
            credential_id: self.passkey.credential_id.clone(),
            client_data,
            authenticator_data,
            signature,
            user_handle: self.user.as_uuid().to_string(),
        }
    }
}

struct Answer {
    credential_id: Vec<u8>,
    client_data: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: String,
}

impl Answer {
    fn send(
        &self,
        node: &EmbeddedIdentityEngine,
        realm: &RealmId,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        node.complete_webauthn_authentication(
            realm,
            CompleteAuthenticationParams {
                credential_id: &self.credential_id,
                client_data_json: &self.client_data,
                authenticator_data: &self.authenticator_data,
                signature: &self.signature,
                user_handle: Some(self.user_handle.as_bytes()),
                origin: ORIGIN,
            },
        )
    }
}

fn assert_challenge_refused(outcome: Result<WebAuthnAuthResult, IdentityError>, expected: &str) {
    match outcome {
        Err(IdentityError::WebAuthnAuthenticationFailed { reason }) => {
            assert!(reason.contains(expected), "{reason}");
        }
        other => panic!("expected a refused challenge, got {other:?}"),
    }
}

#[test]
fn a_passkey_is_added_and_used_across_nodes() {
    let c = Cluster::new();
    let challenge = c.registration_challenge(&c.here);
    c.register(&c.there, &challenge)
        .expect("the node that did not make the challenge accepts it");

    let answer = c.answer(&c.sign_in_challenge(&c.there));
    let signed_in = answer.send(&c.here, &c.realm).expect("sign-in");
    assert_eq!(signed_in.user_id(), &c.user);

    for node in [&c.here, &c.there] {
        assert_challenge_refused(answer.send(node, &c.realm), "not found or expired");
    }
}

#[test]
fn one_answer_sent_to_two_nodes_at_once_signs_in_once() {
    let c = Cluster::new();
    let challenge = c.registration_challenge(&c.here);
    c.register(&c.here, &challenge).unwrap();

    let answer = Arc::new(c.answer(&c.sign_in_challenge(&c.here)));
    let (other, there, realm) = (Arc::clone(&answer), Arc::clone(&c.there), c.realm.clone());
    c.storage.before_next_write("consumed:passkey:", move || {
        other
            .send(&there, &realm)
            .expect("the first of the two signs in");
    });
    assert_challenge_refused(answer.send(&c.here, &c.realm), "not found or expired");
    c.storage.assert_hook_ran();
}

#[test]
fn a_challenge_serves_only_its_realm_its_purpose_and_its_five_minutes() {
    let c = Cluster::new();
    let challenge = c.registration_challenge(&c.here);
    assert_challenge_refused(
        c.answer(&challenge).send(&c.there, &c.realm),
        "different ceremony",
    );
    c.register(&c.there, &challenge).unwrap();

    let answer = c.answer(&c.sign_in_challenge(&c.here));
    let elsewhere = new_realm(&c.here, "elsewhere");
    assert_challenge_refused(answer.send(&c.there, &elsewhere), "different realm");

    let mut forged = c.sign_in_challenge(&c.here);
    *forged.last_mut().unwrap() ^= 1;
    assert_challenge_refused(
        c.answer(&forged).send(&c.here, &c.realm),
        "not found or expired",
    );

    c.clock.advance(FIVE_MINUTES + 1);
    assert_challenge_refused(answer.send(&c.there, &c.realm), "expired");
}

#[test]
fn handing_out_a_sign_in_challenge_writes_nothing() {
    let c = Cluster::new();
    c.storage.before_next_write("", || {
        panic!("anyone can ask for a challenge, so it must not cost a write")
    });
    c.sign_in_challenge(&c.here);
}

#[test]
fn an_answer_from_an_unknown_passkey_leaves_no_mark() {
    let c = Cluster::new();
    let answer = c.answer(&c.sign_in_challenge(&c.here));
    c.storage.before_next_write("consumed:passkey:", || {
        panic!("anyone can send such an answer, so it must not cost a stored mark")
    });
    let outcome = answer.send(&c.here, &c.realm);
    assert!(
        matches!(outcome, Err(IdentityError::WebAuthnCredentialNotFound)),
        "{outcome:?}"
    );
}
