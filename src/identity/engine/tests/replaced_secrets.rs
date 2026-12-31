use super::*;
use crate::audit::CreateAuditEvent;
use crate::cluster::ReplicatedWriteObserver;
use crate::identity::SamlKeyStep;

fn node_over(storage: &Arc<dyn StorageEngine>) -> EmbeddedIdentityEngine {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
    let audit = EmbeddedAuditEngine::new(Arc::clone(storage), Arc::clone(&clock));
    EmbeddedIdentityEngine::new(
        Arc::clone(storage),
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        Arc::new(audit) as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
}

fn second_factor_key(node: &EmbeddedIdentityEngine, realm: &RealmId) -> Vec<u8> {
    node.get_or_create_realm_mfa_dek(realm).unwrap().to_vec()
}

fn nonce_secret(node: &EmbeddedIdentityEngine, realm: &RealmId) -> Vec<u8> {
    node.get_realm_dpop_nonce_secret(realm).unwrap().to_vec()
}

#[test]
fn a_node_forgets_a_secret_that_another_node_replaced() {
    let (_dir, here, _clock) = setup_engine();
    let there = node_over(&here.storage);
    let realm = create_test_realm(&here);
    type Secret = fn(&EmbeddedIdentityEngine, &RealmId) -> Vec<u8>;
    let secrets: [(&RealmId, Vec<u8>, Secret); 2] = [
        (&realm, keys::mfa_dek_key(), second_factor_key),
        (&realm, keys::dpop_nonce_secret_key(), nonce_secret),
    ];

    for (owner, row, secret) in &secrets {
        for told_by in ["put", "delete", "snapshot"] {
            let row_name = String::from_utf8_lossy(row);
            let old = secret(&here, &realm);
            here.storage.delete(owner, row).unwrap();
            there.on_replicated_delete(owner, row);
            let new = secret(&there, &realm);
            assert_ne!(new, old);
            assert_eq!(secret(&here, &realm), old, "{row_name} is held in memory");

            match told_by {
                "put" => {
                    let value = here.storage.get(owner, row).unwrap().unwrap();
                    here.on_replicated_put(owner, row, &value);
                }
                "delete" => here.on_replicated_delete(owner, row),
                _ => here.on_replicated_reset(here.storage.as_ref()).unwrap(),
            }
            assert_eq!(
                secret(&here, &realm),
                new,
                "after a {told_by} of {row_name} the node uses a secret that is not stored"
            );
        }
    }
}

#[test]
fn a_node_signs_with_the_saml_key_that_another_node_replaced() {
    let (_dir, here, _clock) = setup_engine();
    let there = node_over(&here.storage);
    let realm = create_test_realm(&here);
    let signs_with = |node: &EmbeddedIdentityEngine| {
        let key = node.get_or_create_saml_signing_key(&realm, "hearth");
        key.unwrap().cert_der().to_vec()
    };
    let old = signs_with(&here);
    assert_eq!(signs_with(&there), old);

    let new = there
        .replace_saml_signing_key(&realm, SamlKeyStep::Now)
        .unwrap();

    assert_ne!(new, old);
    assert_eq!(signs_with(&here), new);
}

#[test]
fn a_node_that_installs_a_snapshot_reads_the_signing_keys_again() {
    let (_dir, here, _clock) = setup_engine();
    let realm = create_test_realm(&here);
    here.get_or_load_realm_signing_key(&realm).unwrap();
    assert!(here.realm_signing_keys.get(&realm).is_some());

    here.on_replicated_reset(here.storage.as_ref()).unwrap();

    assert!(here.realm_signing_keys.get(&realm).is_none());
    here.get_or_load_realm_signing_key(&realm).unwrap();
}

#[test]
fn a_node_forgets_a_realm_that_another_node_deleted() {
    let (_dir, here, _clock) = setup_engine();
    let there = node_over(&here.storage);
    let realm = create_test_realm(&here);
    let record = |node: &EmbeddedIdentityEngine| {
        let event = CreateAuditEvent {
            realm_id: realm.clone(),
            actor: "admin".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        };
        node.audit.append(&event).unwrap();
    };
    here.get_or_load_realm_signing_key(&realm).unwrap();
    assert!(here.realm_signing_keys.get(&realm).is_some());
    record(&here);

    let archive = UpdateRealmRequest {
        status: Some(RealmStatus::Archived),
        ..Default::default()
    };
    there.update_realm(&realm, &archive).unwrap();
    there.delete_realm(&realm).unwrap();
    here.on_replicated_delete(&keys::system_realm_id(), &keys::encode_realm_id(&realm));

    assert!(here.realm_signing_keys.get(&realm).is_none());
    record(&there);
    record(&here);
    let fresh = node_over(&here.storage);
    assert!(
        fresh.audit.verify_integrity(&realm, None, None).unwrap(),
        "a node that kept the old audit key breaks the chain of the realm that came back"
    );
}
