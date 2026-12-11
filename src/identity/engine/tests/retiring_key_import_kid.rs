use super::*;

use crate::identity::tokens::SigningKey;

const DEADLINE_SECS: u64 = 10_000_000_000;

#[test]
fn a_purged_signing_key_is_refused_under_any_archive_label() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let leaked = engine
        .export_realm_signing_key_pkcs8(&realm)
        .expect("export the signing key");
    let leaked_kid = SigningKey::from_pkcs8(&leaked)
        .expect("parse the key")
        .key_id()
        .to_string();

    engine
        .rotate_realm_signing_key(&realm, 0)
        .expect("revoking rotation");

    let genuine = RetiringSigningKeyExport {
        key_id: leaked_kid,
        deadline_secs: DEADLINE_SECS,
        pkcs8: leaked.clone(),
    };
    assert!(
        matches!(
            engine.import_retiring_signing_key(&realm, &genuine, false),
            Err(IdentityError::InvalidInput { .. })
        ),
        "precondition: the purged key under its own kid is refused"
    );

    let relabelled = RetiringSigningKeyExport {
        key_id: "relabelled-kid".to_string(),
        ..genuine
    };
    let outcome = engine.import_retiring_signing_key(&realm, &relabelled, false);
    assert!(
        matches!(outcome, Err(IdentityError::InvalidInput { .. })),
        "the purged key's material under another archive label was reinstated ({outcome:?})"
    );
}

#[test]
fn a_retiring_key_whose_label_does_not_match_its_material_is_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let material = SigningKey::generate().expect("generate a key");

    let mislabelled = RetiringSigningKeyExport {
        key_id: "not-this-keys-kid".to_string(),
        deadline_secs: DEADLINE_SECS,
        pkcs8: material.pkcs8_bytes().to_vec(),
    };
    let outcome = engine.import_retiring_signing_key(&realm, &mislabelled, false);
    assert!(
        matches!(outcome, Err(IdentityError::InvalidInput { .. })),
        "a retiring key stored under a kid its material does not produce can never verify \
         the tokens it is restored for ({outcome:?})"
    );

    let labelled = RetiringSigningKeyExport {
        key_id: material.key_id().to_string(),
        ..mislabelled
    };
    assert_eq!(
        engine
            .import_retiring_signing_key(&realm, &labelled, false)
            .expect("a correctly labelled key imports"),
        ImportOutcome::Created
    );
}
