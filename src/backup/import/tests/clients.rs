use super::*;

fn restore_client_line(line: &serde_json::Value) -> (TestRig, RealmId, ClientId, ImportReport) {
    let rig = make_rig();
    let realm = rig
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("client-restore-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let cid: ClientId = serde_json::from_value(line["client_id"].clone()).expect("client id");
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );
    let mut report = ImportReport::default();
    let client = serde_json::from_value(line.clone()).expect("parse client line");
    importer
        .import_client_line(client, &realm, &opts_with_passphrase(), &mut report)
        .expect("import_client_line");
    (rig, realm, cid, report)
}

fn client_line(extra: &serde_json::Value) -> serde_json::Value {
    let mut line = serde_json::json!({
        "client_id": ClientId::generate(),
        "client_name": "Nightly M2M",
        "redirect_uris": [],
        "created_at": 0,
        "grant_types": ["client_credentials"],
    });
    for (k, v) in extra.as_object().expect("object") {
        line[k] = v.clone();
    }
    line
}

#[test]
fn a_client_record_missing_the_credential_its_grants_need_is_refused() {
    let (rig, realm, cid, report) = restore_client_line(&client_line(&serde_json::json!({})));
    assert!(
        rig.identity
            .get_client(&realm, &cid)
            .expect("get")
            .is_none(),
        "the client must not be restored as a public client"
    );
    assert_eq!(report.clients.errored, 1);
    assert_eq!(report.clients.created, 0);
    let conflict = report
        .conflicts
        .iter()
        .find(|c| c.entity_type == "client")
        .expect("the refusal must be reported");
    assert!(
        conflict.reason.contains("credential"),
        "the report must say the credential is missing: {}",
        conflict.reason
    );
}

#[test]
fn a_client_record_with_an_unknown_secret_hash_format_is_refused() {
    for bad in [
        "plaintext-secret",
        "$pbkdf2-sha256$i=1000$c2FsdA$aGFzaA",
        "$hearth-sha256$v=1$tooshort",
        "$hearth-sha256$v=2$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2i$v=19$m=256,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
    ] {
        let (rig, realm, cid, report) = restore_client_line(&client_line(
            &serde_json::json!({"client_secret_hash": bad}),
        ));
        assert!(
            rig.identity
                .get_client(&realm, &cid)
                .expect("get")
                .is_none(),
            "{bad}: must not be restored"
        );
        assert_eq!(report.clients.errored, 1, "{bad}");
        assert!(
            report.conflicts.iter().any(|c| c.entity_type == "client"),
            "{bad}: the refusal must be reported"
        );
    }
}

#[test]
fn a_client_record_with_an_extreme_argon2_cost_is_refused() {
    let hash = "$argon2id$v=19$m=4294967295,t=4294967295,p=1\
                    $c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYQ";
    let (rig, realm, cid, report) = restore_client_line(&client_line(
        &serde_json::json!({"client_secret_hash": hash}),
    ));
    assert!(
        rig.identity
            .get_client(&realm, &cid)
            .expect("get")
            .is_none(),
        "a client whose hash sets an extreme cost must not be restored"
    );
    assert_eq!(report.clients.errored, 1);
    let conflict = report
        .conflicts
        .iter()
        .find(|c| c.entity_type == "client")
        .expect("the refusal must be reported");
    assert!(
        conflict.reason.contains("argon2 parameter"),
        "the report must name the cost parameter: {}",
        conflict.reason
    );
}

fn restore_client_line_into(
    rig: &TestRig,
    realm: &RealmId,
    line: &serde_json::Value,
    opts: &ImportOptions,
) -> ImportReport {
    let importer = BackupImporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.webhooks),
    );
    let mut report = ImportReport::default();
    let client = serde_json::from_value(line.clone()).expect("parse client line");
    importer
        .import_client_line(client, realm, opts, &mut report)
        .expect("import_client_line");
    report
}

fn realm_with_live_client() -> (TestRig, RealmId, ClientId) {
    let rig = make_rig();
    let realm = rig
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("client-overwrite-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let cid = ClientId::generate();
    rig.identity
        .import_client(
            &realm,
            &crate::identity::ImportClientRequest {
                id: Some(cid.clone()),
                client_name: "Live M2M".to_string(),
                client_secret: Some("live-secret".to_string()),
                grant_types: vec!["client_credentials".to_string()],
                ..Default::default()
            },
        )
        .expect("live client");
    rig.identity
        .authenticate_confidential_client(&realm, &cid, Some("live-secret"))
        .expect("control: the live client authenticates before the restore");
    (rig, realm, cid)
}

fn invalid_jwks_line(cid: &ClientId) -> serde_json::Value {
    let mut line = client_line(&serde_json::json!({
        "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "jwks": "this is not a JWK set",
    }));
    line["client_id"] = serde_json::to_value(cid).expect("client id");
    line
}

#[test]
fn overwrite_keeps_the_live_client_when_the_archived_record_is_refused() {
    let (rig, realm, cid) = realm_with_live_client();
    let opts = ImportOptions {
        mode: RestoreMode::Overwrite,
        ..opts_with_passphrase()
    };
    let report = restore_client_line_into(&rig, &realm, &invalid_jwks_line(&cid), &opts);

    let live = rig
        .identity
        .get_client(&realm, &cid)
        .expect("get")
        .expect("the live client must survive a refused overwrite");
    assert_eq!(live.client_name(), "Live M2M", "and stay the live record");
    rig.identity
        .authenticate_confidential_client(&realm, &cid, Some("live-secret"))
        .expect("the live client must still authenticate with its own secret");
    assert_eq!(report.clients.overwritten, 0);
    assert_eq!(report.clients.errored, 1);
    let conflict = report
        .conflicts
        .iter()
        .find(|c| c.entity_type == "client")
        .expect("the refusal must be reported");
    assert!(
        conflict.reason.contains("not restored") && conflict.reason.contains("jwks"),
        "the report must say why: {}",
        conflict.reason
    );
}

#[test]
fn overwrite_replaces_the_live_client_with_a_valid_archived_record() {
    let (rig, realm, cid) = realm_with_live_client();
    let mut line = client_line(&serde_json::json!({
        "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }));
    line["client_id"] = serde_json::to_value(&cid).expect("client id");
    let opts = ImportOptions {
        mode: RestoreMode::Overwrite,
        ..opts_with_passphrase()
    };
    let report = restore_client_line_into(&rig, &realm, &line, &opts);
    assert_eq!(report.clients.overwritten, 1, "{:?}", report.conflicts);
    let restored = rig
        .identity
        .get_client(&realm, &cid)
        .expect("get")
        .expect("restored");
    assert_eq!(restored.client_name(), "Nightly M2M");
}

#[test]
fn dry_run_reports_a_client_the_real_restore_would_refuse() {
    let rig = make_rig();
    let realm = rig
        .identity
        .create_realm(&crate::identity::CreateRealmRequest {
            name: format!("client-dry-run-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();
    let opts = ImportOptions {
        dry_run: true,
        ..opts_with_passphrase()
    };

    let bad_id = ClientId::generate();
    let report = restore_client_line_into(&rig, &realm, &invalid_jwks_line(&bad_id), &opts);
    assert_eq!(
        report.clients.created, 0,
        "a refused client is not 'created'"
    );
    assert_eq!(report.clients.errored, 1);
    assert!(
        report
            .conflicts
            .iter()
            .any(|c| c.entity_type == "client" && c.reason.contains("jwks")),
        "the dry run must report the refusal: {:?}",
        report.conflicts
    );

    let good = client_line(&serde_json::json!({
        "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }));
    let good_id: ClientId = serde_json::from_value(good["client_id"].clone()).expect("id");
    let report = restore_client_line_into(&rig, &realm, &good, &opts);
    assert_eq!(report.clients.created, 1, "{:?}", report.conflicts);
    for cid in [&bad_id, &good_id] {
        assert!(
            rig.identity.get_client(&realm, cid).expect("get").is_none(),
            "a dry run writes nothing"
        );
    }
}

#[test]
fn a_client_record_with_a_supported_hash_is_restored_verbatim() {
    for hash in [
        "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "$argon2id$v=19$m=256,t=1,p=1$48W7IQncfP/IRd+UEMNchQ$RVK0enJVqYZ2Ro4u93PK5B9jFWPeS0jq9iTiOAaI1uI",
    ] {
        let (rig, realm, cid, report) = restore_client_line(&client_line(
            &serde_json::json!({"client_secret_hash": hash}),
        ));
        assert_eq!(report.clients.created, 1, "{hash}: {:?}", report.conflicts);
        let client = rig
            .identity
            .get_client(&realm, &cid)
            .expect("get")
            .expect("restored");
        assert_eq!(client.client_secret_hash(), Some(hash));
        assert!(!client.is_public());
    }
}

#[test]
fn an_archived_client_record_is_restored_archived() {
    let (rig, realm, cid, _report) = restore_client_line(&client_line(&serde_json::json!({
        "client_secret_hash": "$hearth-sha256$v=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "status": "archived",
    })));
    let client = rig
        .identity
        .get_client(&realm, &cid)
        .expect("get")
        .expect("restored");
    assert_eq!(
        client.status(),
        crate::identity::ApplicationStatus::Archived
    );
}
