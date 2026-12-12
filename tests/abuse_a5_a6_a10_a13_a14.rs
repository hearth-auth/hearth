mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::tempdir;
use tower::ServiceExt as _;

use hearth::audit::EmbeddedAuditEngine;
use hearth::config::{AuthConfig, RealmAuthYaml, RealmTokenYaml, RealmYamlConfig};
use hearth::core::{Clock, FakeClock, Timestamp};
use hearth::identity::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, EmbeddedIdentityEngine,
    IdentityConfig, IdentityEngine, IdentityError, RealmConfig, RegistrationOptions,
    UpdateRealmRequest, WebAuthnAttestationPolicy,
};
use hearth::protocol::http::{router, AppState};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

struct EngineFixture {
    engine: Arc<EmbeddedIdentityEngine>,
    #[allow(dead_code)]
    clock: Arc<FakeClock>,
    _tmp: tempfile::TempDir,
}

impl EngineFixture {
    fn new(config: IdentityConfig) -> Self {
        let tmp = tempdir().expect("tempdir");
        let storage: Arc<dyn StorageEngine> = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(tmp.path().to_path_buf()))
                .expect("storage"),
        );
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as _;
        let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock_dyn),
        ));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock_dyn),
        ));
        let engine = Arc::new(
            EmbeddedIdentityEngine::with_rbac(storage, clock_dyn, config, rbac, audit as _)
                .expect("engine"),
        );
        Self {
            engine,
            clock,
            _tmp: tmp,
        }
    }

    fn identity(&self) -> &dyn IdentityEngine {
        self.engine.as_ref()
    }

    #[allow(dead_code)]
    fn advance_secs(&self, secs: u64) {
        self.clock.advance(secs as i64 * 1_000_000);
    }
}

mod webauthn_helper {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ring::rand::{SecureRandom, SystemRandom};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    const COSE_ALG_ES256: i64 = -7;

    pub struct MockAuthenticator {
        key_pair_pkcs8: Vec<u8>,
        pub credential_id: Vec<u8>,
        rp_id: String,
    }

    impl MockAuthenticator {
        pub fn new(rp_id: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .expect("generate P-256 key");
            let mut cred_id = vec![0u8; 32];
            rng.fill(&mut cred_id).expect("random credential id");
            Self {
                key_pair_pkcs8: pkcs8.as_ref().to_vec(),
                credential_id: cred_id,
                rp_id: rp_id.to_string(),
            }
        }

        fn cose_public_key(&self) -> Vec<u8> {
            let rng = SystemRandom::new();
            let key_pair = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &self.key_pair_pkcs8,
                &rng,
            )
            .expect("load key pair");
            let pub_bytes = key_pair.public_key().as_ref();
            let x = &pub_bytes[1..33];
            let y = &pub_bytes[33..65];

            let cose_map = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Integer(1.into()),
                    ciborium::Value::Integer(2.into()),
                ),
                (
                    ciborium::Value::Integer(3.into()),
                    ciborium::Value::Integer(COSE_ALG_ES256.into()),
                ),
                (
                    ciborium::Value::Integer((-1).into()),
                    ciborium::Value::Integer(1.into()),
                ),
                (
                    ciborium::Value::Integer((-2).into()),
                    ciborium::Value::Bytes(x.to_vec()),
                ),
                (
                    ciborium::Value::Integer((-3).into()),
                    ciborium::Value::Bytes(y.to_vec()),
                ),
            ]);
            let mut buf = Vec::new();
            ciborium::into_writer(&cose_map, &mut buf).expect("encode COSE key");
            buf
        }

        #[allow(clippy::cast_possible_truncation)]
        fn build_auth_data(&self, extensions: &[(&str, bool)]) -> Vec<u8> {
            let rp_id_hash = ring::digest::digest(&ring::digest::SHA256, self.rp_id.as_bytes());
            let mut data = Vec::new();
            data.extend_from_slice(rp_id_hash.as_ref());
            data.push(if extensions.is_empty() {
                0x41u8
            } else {
                0xC1u8
            });
            data.extend_from_slice(&0u32.to_be_bytes());
            data.extend_from_slice(&[0u8; 16]);
            let cred_id_len = self.credential_id.len() as u16;
            data.extend_from_slice(&cred_id_len.to_be_bytes());
            data.extend_from_slice(&self.credential_id);
            data.extend_from_slice(&self.cose_public_key());
            if !extensions.is_empty() {
                let map = ciborium::Value::Map(
                    extensions
                        .iter()
                        .map(|(k, v)| {
                            (
                                ciborium::Value::Text((*k).to_string()),
                                ciborium::Value::Bool(*v),
                            )
                        })
                        .collect(),
                );
                ciborium::into_writer(&map, &mut data).expect("encode extensions");
            }
            data
        }

        pub fn build_registration_response(
            &self,
            challenge: &[u8],
            origin: &str,
        ) -> (Vec<u8>, Vec<u8>) {
            self.build_registration_response_with_extensions(challenge, origin, &[])
        }

        pub fn build_registration_response_with_extensions(
            &self,
            challenge: &[u8],
            origin: &str,
            extensions: &[(&str, bool)],
        ) -> (Vec<u8>, Vec<u8>) {
            let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
            let client_data_json = serde_json::to_vec(&serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge_b64,
                "origin": origin,
            }))
            .expect("serialize clientDataJSON");

            let auth_data = self.build_auth_data(extensions);
            let att_obj = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("fmt".to_string()),
                    ciborium::Value::Text("none".to_string()),
                ),
                (
                    ciborium::Value::Text("attStmt".to_string()),
                    ciborium::Value::Map(vec![]),
                ),
                (
                    ciborium::Value::Text("authData".to_string()),
                    ciborium::Value::Bytes(auth_data),
                ),
            ]);
            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att_obj, &mut att_bytes).expect("encode attestation object");

            (client_data_json, att_bytes)
        }
    }
}

#[test]
fn a5_reserved_slug_admin_rejected_for_org() {
    let fx = EngineFixture::new(IdentityConfig {
        reserved_slugs: vec!["admin".to_string()],
        ..Default::default()
    });

    let realm = fx
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "a5-test-realm-admin".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = fx
        .identity()
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "Admin".to_string(),
                slug: "admin".to_string(),
                ..Default::default()
            },
        )
        .expect_err("creating org with reserved slug must fail");

    assert!(
        matches!(err, IdentityError::ReservedSlug { .. }),
        "expected ReservedSlug, got {err:?}"
    );
}

#[test]
fn a5_deleted_org_slug_enters_cooldown() {
    let cooldown_secs = 30 * 86_400u64;
    let fx = EngineFixture::new(IdentityConfig {
        slug_cooldown_secs: cooldown_secs,
        ..Default::default()
    });

    let realm = fx
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "a5-cooldown-org-realm".to_string(),
            config: None,
        })
        .expect("create realm");

    let org = fx
        .identity()
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "Acme".to_string(),
                slug: "acme".to_string(),
                ..Default::default()
            },
        )
        .expect("create org");

    fx.identity()
        .delete_organization(realm.id(), org.id())
        .expect("delete org");

    let err = fx
        .identity()
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "Acme Again".to_string(),
                slug: "acme".to_string(),
                ..Default::default()
            },
        )
        .expect_err("re-create of deleted org slug must fail during cooldown");

    assert!(
        matches!(err, IdentityError::SlugInCooldown { .. }),
        "expected SlugInCooldown immediately after org delete, got {err:?}"
    );
}

#[test]
fn a5_custom_reserved_slug_rejected() {
    let fx = EngineFixture::new(IdentityConfig {
        reserved_slugs: vec!["mycompany".to_string()],
        ..Default::default()
    });

    let realm = fx
        .identity()
        .create_realm(&CreateRealmRequest {
            name: "a5-custom-reserved-realm".to_string(),
            config: None,
        })
        .expect("create realm");

    let err = fx
        .identity()
        .create_organization(
            realm.id(),
            &CreateOrganizationRequest {
                name: "My Company".to_string(),
                slug: "mycompany".to_string(),
                ..Default::default()
            },
        )
        .expect_err("custom reserved slug must be rejected");

    assert!(
        matches!(err, IdentityError::ReservedSlug { .. }),
        "expected ReservedSlug for custom reserved slug, got {err:?}"
    );
}

#[tokio::test]
async fn a6_bootstrap_returns_404_in_production_mode() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness creation");

    let state = Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    let app = router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/bootstrap")
                .body(Body::empty())
                .expect("build request"),
        )
        .await
        .expect("request");

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "bootstrap endpoint must return 404 in production mode"
    );

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    assert!(
        body.is_empty(),
        "router-level 404 must have an empty body (route not registered), got: {body:?}"
    );
}

#[cfg(feature = "dev-endpoints")]
#[tokio::test]
async fn a6_bootstrap_returns_200_in_dev_mode() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness creation");

    let state = Arc::new(AppState::new_dev(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    ));
    let app = router(state);

    let response = app
        .oneshot(loopback_bootstrap_request())
        .await
        .expect("request");

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "bootstrap endpoint must return 200 in dev mode"
    );

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    let json: serde_json::Value =
        serde_json::from_slice(&body).expect("bootstrap response must be valid JSON");

    assert!(
        json.get("realm_id").is_some(),
        "bootstrap response must include realm_id"
    );
    assert!(
        json.get("access_token").is_some(),
        "bootstrap response must include access_token"
    );
}

fn realm_yaml_with_token_ttls(
    password_reset_token_ttl: Option<&str>,
    magic_link_ttl: Option<&str>,
    allow_unsafe_ttl: bool,
) -> RealmYamlConfig {
    RealmYamlConfig {
        auth: Some(RealmAuthYaml {
            token: Some(RealmTokenYaml {
                password_reset_token_ttl: password_reset_token_ttl.map(str::to_string),
                magic_link_ttl: magic_link_ttl.map(str::to_string),
                allow_unsafe_ttl,
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn a14_password_reset_ttl_exceeding_1h_cap_is_rejected() {
    let yaml = realm_yaml_with_token_ttls(Some("2h"), None, false);
    let result = yaml.to_realm_config("test", &AuthConfig::default(), None);

    let errors = result.expect_err(
        "password_reset_token_ttl = 2h without allow_unsafe_ttl must be a config error",
    );

    assert!(
        errors
            .iter()
            .any(|e| format!("{e:?}").contains("password_reset_token_ttl")),
        "validation error must identify the offending field; got: {errors:?}"
    );
}

#[test]
fn a14_magic_link_ttl_exceeding_30m_cap_is_rejected() {
    let yaml = realm_yaml_with_token_ttls(None, Some("1h"), false);
    let result = yaml.to_realm_config("test", &AuthConfig::default(), None);

    let errors =
        result.expect_err("magic_link_ttl = 1h without allow_unsafe_ttl must be a config error");

    assert!(
        errors
            .iter()
            .any(|e| format!("{e:?}").contains("magic_link_ttl")),
        "validation error must identify the offending field; got: {errors:?}"
    );
}

#[test]
fn a14_allow_unsafe_ttl_bypasses_both_caps() {
    let yaml = realm_yaml_with_token_ttls(Some("12h"), Some("2h"), true);
    yaml.to_realm_config("test", &AuthConfig::default(), None)
        .expect("allow_unsafe_ttl = true must accept any TTL value");
}

#[tokio::test]
async fn a13_aaguid_not_in_allowlist_is_rejected() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("a13-aaguid-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    let non_matching_aaguid = "d8522d9f-575b-4866-88a9-ba99fa02f35b";
    harness
        .identity()
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    webauthn_attestation: Some(WebAuthnAttestationPolicy {
                        allow_none: true,
                        aaguid_allowlist: vec![non_matching_aaguid.to_string()],
                        require_prf: false,
                        require_large_blob: false,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm attestation policy");

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("a13-aaguid-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "A13 Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user");

    let origin = "https://example.com";
    let rp_id = "example.com";
    let authenticator = webauthn_helper::MockAuthenticator::new(rp_id);

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm_id,
            user.id(),
            &RegistrationOptions {
                rp_id: rp_id.to_string(),
                discoverable: false,
            },
        )
        .expect("start webauthn registration");

    let (client_data_json, attestation_object) =
        authenticator.build_registration_response(&challenge, origin);

    let err = harness
        .identity()
        .complete_webauthn_registration(
            &realm_id,
            user.id(),
            &client_data_json,
            &attestation_object,
            origin,
            false,
            &Default::default(),
        )
        .expect_err("registration with AAGUID not in allowlist must fail");

    assert!(
        matches!(err, IdentityError::AttestationPolicyViolation { .. }),
        "expected AttestationPolicyViolation for unlisted AAGUID, got {err:?}"
    );
}

#[tokio::test]
async fn a13_none_attestation_rejected_when_not_allowed() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");

    let realm = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("a13-none-attest-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm");
    let realm_id = realm.id().clone();

    harness
        .identity()
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    webauthn_attestation: Some(WebAuthnAttestationPolicy {
                        allow_none: false,
                        aaguid_allowlist: vec![],
                        require_prf: false,
                        require_large_blob: false,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm attestation policy");

    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("a13-none-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "A13 None Test User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user");

    let origin = "https://example.com";
    let rp_id = "example.com";
    let authenticator = webauthn_helper::MockAuthenticator::new(rp_id);

    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm_id,
            user.id(),
            &RegistrationOptions {
                rp_id: rp_id.to_string(),
                discoverable: false,
            },
        )
        .expect("start webauthn registration");

    let (client_data_json, attestation_object) =
        authenticator.build_registration_response(&challenge, origin);

    let err = harness
        .identity()
        .complete_webauthn_registration(
            &realm_id,
            user.id(),
            &client_data_json,
            &attestation_object,
            origin,
            false,
            &Default::default(),
        )
        .expect_err("'none' attestation must be rejected when allow_none = false");

    assert!(
        matches!(err, IdentityError::AttestationPolicyViolation { .. }),
        "expected AttestationPolicyViolation for 'none' attestation, got {err:?}"
    );
}

async fn a13_register_under_extension_policy(
    require_prf: bool,
    require_large_blob: bool,
    authenticator_extensions: &[(&str, bool)],
    client_extensions: &hearth::identity::ClientExtensionResults,
) -> (Result<(), IdentityError>, usize) {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_id = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("a13-ext-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    harness
        .identity()
        .update_realm(
            &realm_id,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    webauthn_attestation: Some(WebAuthnAttestationPolicy {
                        allow_none: true,
                        aaguid_allowlist: vec![],
                        require_prf,
                        require_large_blob,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("update realm attestation policy");
    let user = harness
        .identity()
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: format!("a13-ext-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "A13 Extension User".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                attributes: Default::default(),
            },
        )
        .expect("create user");

    let origin = "https://example.com";
    let rp_id = "example.com";
    let authenticator = webauthn_helper::MockAuthenticator::new(rp_id);
    let challenge = harness
        .identity()
        .start_webauthn_registration(
            &realm_id,
            user.id(),
            &RegistrationOptions {
                rp_id: rp_id.to_string(),
                discoverable: false,
            },
        )
        .expect("start webauthn registration");
    let (client_data_json, attestation_object) = authenticator
        .build_registration_response_with_extensions(&challenge, origin, authenticator_extensions);

    let result = harness
        .identity()
        .complete_webauthn_registration(
            &realm_id,
            user.id(),
            &client_data_json,
            &attestation_object,
            origin,
            false,
            client_extensions,
        )
        .map(|_| ());
    let stored = harness
        .identity()
        .list_webauthn_credentials(&realm_id, user.id())
        .expect("list credentials")
        .len();
    (result, stored)
}

fn large_blob_supported(supported: bool) -> hearth::identity::ClientExtensionResults {
    hearth::identity::ClientExtensionResults {
        large_blob: Some(hearth::identity::LargeBlobOutputs {
            supported: Some(supported),
        }),
    }
}

fn assert_policy_refused(result: (Result<(), IdentityError>, usize), case: &str) {
    let (result, stored) = result;
    assert!(
        matches!(
            result,
            Err(IdentityError::AttestationPolicyViolation { .. })
        ),
        "{case}: expected AttestationPolicyViolation, got {result:?}"
    );
    assert_eq!(stored, 0, "{case}: no credential may be stored");
}

fn assert_policy_accepted(result: (Result<(), IdentityError>, usize), case: &str) {
    let (result, stored) = result;
    assert!(
        matches!(result, Ok(())),
        "{case}: expected the credential to register, got {result:?}"
    );
    assert_eq!(stored, 1, "{case}: the credential is stored");
}

#[tokio::test]
async fn a13_require_prf_refuses_an_authenticator_reporting_only_large_blob() {
    assert_policy_refused(
        a13_register_under_extension_policy(
            true,
            false,
            &[("largeBlob", true)],
            &large_blob_supported(true),
        )
        .await,
        "largeBlob only",
    );
    assert_policy_refused(
        a13_register_under_extension_policy(true, false, &[], &Default::default()).await,
        "no extension at all",
    );
}

#[tokio::test]
async fn a13_require_prf_accepts_hmac_secret() {
    assert_policy_accepted(
        a13_register_under_extension_policy(
            true,
            false,
            &[("hmac-secret", true)],
            &Default::default(),
        )
        .await,
        "hmac-secret",
    );
}

#[tokio::test]
async fn a13_require_large_blob_reads_client_extension_results() {
    assert_policy_refused(
        a13_register_under_extension_policy(
            false,
            true,
            &[("hmac-secret", true)],
            &Default::default(),
        )
        .await,
        "PRF only",
    );
    assert_policy_refused(
        a13_register_under_extension_policy(false, true, &[], &large_blob_supported(false)).await,
        "largeBlob.supported = false",
    );
    assert_policy_accepted(
        a13_register_under_extension_policy(false, true, &[], &large_blob_supported(true)).await,
        "largeBlob.supported = true",
    );
}

#[tokio::test]
async fn webauthn_bodies_refuse_unknown_fields() {
    let harness = common::TestHarness::in_process()
        .await
        .expect("harness setup");
    let realm_id = harness
        .identity()
        .create_realm(&CreateRealmRequest {
            name: format!("wb-body-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let app = router(Arc::new(AppState::new(
        harness.identity_arc(),
        harness.rbac_arc(),
        harness.audit_arc(),
        harness.clock_arc(),
    )));

    let post = |path: &str, body: serde_json::Value| {
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("x-realm-id", realm_id.as_uuid().to_string())
            .body(Body::from(body.to_string()))
            .expect("build request");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                51234,
            ))));
        req
    };

    let cases = [
        (
            "/webauthn/register/begin",
            serde_json::json!({ "discoverable": true, "password": "pw" }),
        ),
        (
            "/webauthn/register/complete",
            serde_json::json!({
                "client_data_json": "e30",
                "attestation_object": "oA",
                "origin": "https://example.com",
                "client_extension_results": { "largeBlob": { "supported": true } },
            }),
        ),
        ("/webauthn/auth/begin", serde_json::json!({})),
        (
            "/webauthn/auth/complete",
            serde_json::json!({
                "credential_id": "AA",
                "client_data_json": "e30",
                "authenticator_data": "AA",
                "signature": "AA",
                "origin": "https://example.com",
            }),
        ),
    ];
    for (path, declared) in cases {
        let control = app
            .clone()
            .oneshot(post(path, declared.clone()))
            .await
            .expect("request");
        assert_ne!(
            control.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{path}: a body with only declared fields must parse"
        );

        let mut undeclared = declared;
        undeclared
            .as_object_mut()
            .expect("object body")
            .insert("undeclared_field".to_string(), serde_json::json!("x"));
        let refused = app
            .clone()
            .oneshot(post(path, undeclared))
            .await
            .expect("request");
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{path}: an undeclared field must be refused"
        );
    }
}

#[tokio::test]
async fn a13_require_prf_and_large_blob_are_independent() {
    assert_policy_refused(
        a13_register_under_extension_policy(
            true,
            true,
            &[("hmac-secret", true)],
            &Default::default(),
        )
        .await,
        "PRF without largeBlob",
    );
    assert_policy_refused(
        a13_register_under_extension_policy(true, true, &[], &large_blob_supported(true)).await,
        "largeBlob without PRF",
    );
    assert_policy_accepted(
        a13_register_under_extension_policy(
            true,
            true,
            &[("hmac-secret", true)],
            &large_blob_supported(true),
        )
        .await,
        "both",
    );
}

#[cfg(feature = "dev-endpoints")]
fn loopback_bootstrap_request() -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/bootstrap")
        .body(Body::empty())
        .expect("build request");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            51234,
        ))));
    req
}
