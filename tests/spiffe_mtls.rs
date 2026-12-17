use hearth_test_support::common;

use common::TestHarness;
use hearth::core::RealmId;
use hearth::identity::{
    AgentOwner, CreateAgentRequest, CreateRealmRequest, CreateUserRequest, IdentityError,
    RegisterSpiffeIdRequest,
};

fn make_realm(h: &TestHarness) -> RealmId {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("spiffe-test-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone()
}

fn make_agent(h: &TestHarness, realm_id: &RealmId) -> hearth::core::AgentId {
    let owner = h
        .identity()
        .create_user(
            realm_id,
            &CreateUserRequest {
                email: format!("spiffe-owner-{}@example.com", uuid::Uuid::new_v4()),
                display_name: "SPIFFE Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create owner");
    h.identity()
        .create_agent(
            realm_id,
            &CreateAgentRequest {
                display_name: "spiffe-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec!["urn:hearth:workload".to_string()],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent")
        .id()
        .clone()
}

fn spiffe_id(agent_id: &hearth::core::AgentId) -> String {
    format!("spiffe://example.com/agent/{}", agent_id.as_uuid())
}

#[tokio::test]
async fn register_spiffe_mapping_returns_record() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    let mapping = h
        .identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register SPIFFE mapping");

    assert_eq!(mapping.spiffe_id, sid);
    assert_eq!(mapping.agent_id, agent_id);
    assert_eq!(mapping.trust_domain, "example.com");
}

#[tokio::test]
async fn lookup_agent_by_spiffe_id_returns_mapped_agent() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register");

    let found = h
        .identity()
        .lookup_agent_by_spiffe_id(&realm_id, &sid)
        .expect("lookup")
        .expect("must find agent");

    assert_eq!(found, agent_id, "lookup must return the registered agent");
}

#[tokio::test]
async fn lookup_unknown_spiffe_id_returns_none() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);

    let result = h
        .identity()
        .lookup_agent_by_spiffe_id(&realm_id, "spiffe://example.com/agent/not-registered")
        .expect("lookup must not fail");

    assert!(result.is_none(), "unknown SPIFFE ID must return None");
}

#[tokio::test]
async fn delete_spiffe_mapping_removes_the_mapping() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register");

    h.identity()
        .delete_spiffe_mapping(&realm_id, &agent_id)
        .expect("delete");

    let result = h
        .identity()
        .lookup_agent_by_spiffe_id(&realm_id, &sid)
        .expect("lookup after delete");

    assert!(result.is_none(), "mapping must not exist after deletion");
}

#[tokio::test]
async fn duplicate_spiffe_mapping_is_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("first registration succeeds");

    let err = h
        .identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid,
                trust_bundle_pem: None,
            },
        )
        .expect_err("duplicate registration must be rejected");

    assert!(
        matches!(err, IdentityError::SpiffeMappingConflict),
        "expected SpiffeMappingConflict, got {err:?}"
    );
}

#[tokio::test]
async fn invalid_spiffe_id_format_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let invalid_ids = [
        "https://example.com/agent/123",
        "spiffe://",
        "spiffe:///agent/123",
        "spiffe://example.com/user/123",
    ];

    for invalid_id in invalid_ids {
        let err = h
            .identity()
            .register_spiffe_mapping(
                &realm_id,
                &RegisterSpiffeIdRequest {
                    agent_id: agent_id.clone(),
                    spiffe_id: invalid_id.to_string(),
                    trust_bundle_pem: None,
                },
            )
            .expect_err(&format!(
                "invalid SPIFFE ID '{invalid_id}' must be rejected"
            ));

        assert!(
            matches!(err, IdentityError::SpiffeIdInvalid { .. }),
            "expected SpiffeIdInvalid for '{invalid_id}', got {err:?}"
        );
    }
}

#[tokio::test]
async fn cross_agent_spiffe_id_squatting_blocked() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);

    let owner_id = make_agent(&h, &realm_id);
    let squatter_id = make_agent(&h, &realm_id);

    let shared_sid = spiffe_id(&owner_id);
    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: owner_id.clone(),
                spiffe_id: shared_sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("owner registration must succeed");

    let err = h
        .identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: squatter_id.clone(),
                spiffe_id: shared_sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect_err("cross-agent squatting must be rejected");

    assert!(
        matches!(err, IdentityError::SpiffeMappingConflict),
        "expected SpiffeMappingConflict, got {err:?}"
    );

    let found = h
        .identity()
        .lookup_agent_by_spiffe_id(&realm_id, &shared_sid)
        .expect("lookup must not error")
        .expect("owner mapping must still exist");

    assert_eq!(
        found, owner_id,
        "lookup must return the original owner after squatting attempt"
    );
}

#[tokio::test]
async fn delete_nonexistent_spiffe_mapping_returns_error() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);

    let err = h
        .identity()
        .delete_spiffe_mapping(&realm_id, &agent_id)
        .expect_err("deleting nonexistent mapping must fail");

    assert!(
        matches!(err, IdentityError::SpiffeMappingNotFound),
        "expected SpiffeMappingNotFound, got {err:?}"
    );
}

fn cert_der_expired_spiffe_uri_san(spiffe_id: &str) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("cert params");
    params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::Ia5String::try_from(spiffe_id).expect("valid IA5 SPIFFE URI"),
    )];
    params.not_before = time::OffsetDateTime::UNIX_EPOCH;
    params.not_after = time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(365);
    let key = rcgen::KeyPair::generate().expect("keygen");
    params
        .self_signed(&key)
        .expect("self-signed")
        .der()
        .to_vec()
}

#[tokio::test]
async fn expired_svid_is_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register SPIFFE mapping");

    let der = cert_der_expired_spiffe_uri_san(&sid);

    let err = h
        .identity()
        .validate_spiffe_svid(&realm_id, &der)
        .expect_err("expired SVID must be rejected");

    assert!(
        matches!(err, IdentityError::SpiffeCertExpired),
        "expected SpiffeCertExpired, got {err:?}"
    );
}

fn cert_der_spiffe_in_cn_only(spiffe_id: &str) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("cert params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, spiffe_id);
    let key = rcgen::KeyPair::generate().expect("keygen");
    params
        .self_signed(&key)
        .expect("self-signed")
        .der()
        .to_vec()
}

fn cert_der_spiffe_uri_san(spiffe_id: &str) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("cert params");
    params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::Ia5String::try_from(spiffe_id).expect("valid IA5 SPIFFE URI"),
    )];
    let key = rcgen::KeyPair::generate().expect("keygen");
    params
        .self_signed(&key)
        .expect("self-signed")
        .der()
        .to_vec()
}

fn cert_der_two_spiffe_uri_sans(id1: &str, id2: &str) -> Vec<u8> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("cert params");
    params.subject_alt_names = vec![
        rcgen::SanType::URI(rcgen::Ia5String::try_from(id1).expect("valid IA5 SPIFFE URI")),
        rcgen::SanType::URI(rcgen::Ia5String::try_from(id2).expect("valid IA5 SPIFFE URI")),
    ];
    let key = rcgen::KeyPair::generate().expect("keygen");
    params
        .self_signed(&key)
        .expect("self-signed")
        .der()
        .to_vec()
}

#[tokio::test]
async fn spiffe_in_cn_not_san_is_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let victim_sid = spiffe_id(&agent_id);

    let der = cert_der_spiffe_in_cn_only(&victim_sid);

    let err = h
        .identity()
        .validate_spiffe_svid(&realm_id, &der)
        .expect_err("cert with SPIFFE ID only in CN must be rejected");

    assert!(
        matches!(err, IdentityError::SpiffeCertInvalid { .. }),
        "expected SpiffeCertInvalid, got {err:?}"
    );
}

#[tokio::test]
async fn spiffe_in_proper_uri_san_is_accepted() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid = spiffe_id(&agent_id);

    h.identity()
        .register_spiffe_mapping(
            &realm_id,
            &RegisterSpiffeIdRequest {
                agent_id: agent_id.clone(),
                spiffe_id: sid.clone(),
                trust_bundle_pem: None,
            },
        )
        .expect("register SPIFFE mapping");

    let der = cert_der_spiffe_uri_san(&sid);

    let found = h
        .identity()
        .validate_spiffe_svid(&realm_id, &der)
        .expect("cert with valid URI SAN must be accepted");

    assert_eq!(
        found, agent_id,
        "validate_spiffe_svid must return the registered agent"
    );
}

#[tokio::test]
async fn multiple_spiffe_uri_sans_is_rejected() {
    let h = TestHarness::in_process().await.expect("harness init");
    let realm_id = make_realm(&h);
    let agent_id = make_agent(&h, &realm_id);
    let sid1 = spiffe_id(&agent_id);
    let sid2 = format!("spiffe://other.example.com/agent/{}", uuid::Uuid::new_v4());

    let der = cert_der_two_spiffe_uri_sans(&sid1, &sid2);

    let err = h
        .identity()
        .validate_spiffe_svid(&realm_id, &der)
        .expect_err("cert with multiple SPIFFE URI SANs must be rejected");

    assert!(
        matches!(err, IdentityError::SpiffeCertInvalid { .. }),
        "expected SpiffeCertInvalid for ambiguous cert, got {err:?}"
    );
}
