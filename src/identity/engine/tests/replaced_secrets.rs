use super::*;
use crate::cluster::ReplicatedWriteObserver;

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

fn saml_certificate(node: &EmbeddedIdentityEngine, realm: &RealmId) -> Vec<u8> {
    let key = node.get_or_create_saml_signing_key(realm, "hearth");
    key.unwrap().cert_der().to_vec()
}

#[test]
fn a_node_forgets_a_secret_that_another_node_replaced() {
    let (_dir, here, _clock) = setup_engine();
    let there = node_over(&here.storage);
    let realm = create_test_realm(&here);
    let system = keys::system_realm_id();
    type Secret = fn(&EmbeddedIdentityEngine, &RealmId) -> Vec<u8>;
    let secrets: [(&RealmId, Vec<u8>, Secret); 3] = [
        (&realm, keys::mfa_dek_key(), second_factor_key),
        (&realm, keys::dpop_nonce_secret_key(), nonce_secret),
        (
            &system,
            keys::encode_realm_saml_key(&realm),
            saml_certificate,
        ),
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
