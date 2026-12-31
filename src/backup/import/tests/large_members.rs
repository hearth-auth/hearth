use super::*;

const BATCH_REALM: &str = "00000000-0000-0000-0000-000000000896";

const AUDITOR_ROLE: &str = "00000000-0000-0000-0000-0000000000a0";

const LARGE_MEMBERS: &[&str] = &[
    "mfa_factors.ndjson",
    "groups.ndjson",
    "organizations.ndjson",
    "assignments.ndjson",
    "group_memberships.ndjson",
    "organization_memberships.ndjson",
    "user_permissions.ndjson",
    "organization_roles.ndjson",
    "consents.ndjson",
    "agents.ndjson",
    "federation_links.ndjson",
    "scim_mappings.ndjson",
    "invitations.ndjson",
    "revocations.ndjson",
];

fn test_uuid(kind: u16, i: u32) -> String {
    format!("00000000-0000-0000-{kind:04x}-{i:012}")
}

fn test_digest(i: u32) -> String {
    format!("{i:064x}")
}

#[allow(clippy::too_many_lines)]
fn large_member_record(member: &str, i: u32) -> serde_json::Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use serde_json::json;
    let user = test_uuid(0x0001, i);
    match member {
        "mfa_factors.ndjson" if i.is_multiple_of(2) => json!({
            "kind": "totp",
            "user_id": user,
            "state": {
                "secret_base32": "JBSWY3DPEHPK3PXP",
                "enabled": true,
                "recovery_code_hashes": [],
                "last_used_step": null,
                "enabled_at": 1
            }
        }),
        "mfa_factors.ndjson" => json!({
            "kind": "passkey",
            "user_id": user,
            "credential": {
                "credential_id_b64": URL_SAFE_NO_PAD.encode(format!("credential-{i}")),
                "cose_public_key_b64": "AQID",
                "algorithm": -7,
                "sign_count": 0,
                "discoverable": i % 4 == 1,
                "rp_id": "example.com",
                "created_at": 1
            }
        }),
        "groups.ndjson" => json!({
            "id": test_uuid(0x0002, i),
            "realm_id": BATCH_REALM,
            "name": format!("Group {i}"),
            "slug": format!("group-{i}"),
            "description": null,
            "created_at": 1,
            "updated_at": 1,
            "yaml_managed": false
        }),
        "organizations.ndjson" => json!({
            "id": test_uuid(0x0003, i),
            "name": format!("Org {i}"),
            "slug": format!("org-{i}"),
            "description": "",
            "status": "Active",
            "config": { "max_members": null, "mfa_required": false },
            "created_at": 1,
            "updated_at": 1
        }),
        "assignments.ndjson" => json!({
            "id": test_uuid(0x0004, i),
            "realm_id": BATCH_REALM,
            "subject": { "type": "user", "id": user },
            "role_id": test_uuid(0x0005, i % 3),
            "scope": { "type": "realm" },
            "assigned_at": 1,
            "assigned_by": null
        }),
        "group_memberships.ndjson" => json!({
            "group_id": test_uuid(0x0002, i % 7),
            "member": { "type": "user", "id": user }
        }),
        "organization_memberships.ndjson" => json!({
            "org_id": test_uuid(0x0003, i % 5),
            "user_id": user,
            "role": "Member",
            "joined_at": 1,
            "invited_by": null
        }),
        "user_permissions.ndjson" => json!({
            "realm_id": BATCH_REALM,
            "user_id": user,
            "permission": "invoice.read",
            "scope": { "type": "realm" },
            "granted_at": 1,
            "granted_by": null
        }),
        "organization_roles.ndjson" => json!({
            "org_id": test_uuid(0x0003, i % 5),
            "user_id": user,
            "role_name": "auditor",
            "role_id": AUDITOR_ROLE
        }),
        "consents.ndjson" => {
            let client = test_uuid(0x0006, i % 3);
            json!({
                "storage_key": format!("oauth:consent:{user}:{client}"),
                "record": {
                    "user_id": user,
                    "client_id": client,
                    "granted_scopes": ["openid"],
                    "disclosure": { "permissions": [], "oidc_scopes": ["openid"], "claims": [] },
                    "granted_at": 1,
                    "updated_at": 1,
                    "granted_by": user,
                    "granted_via": "web"
                }
            })
        }
        "agents.ndjson" => {
            let agent = test_uuid(0x0007, i);
            json!({
                "agent": {
                    "id": agent,
                    "realm_id": BATCH_REALM,
                    "owner": { "type": "user", "id": user },
                    "display_name": format!("Agent {i}"),
                    "description": "",
                    "capabilities": [],
                    "status": "active",
                    "max_delegation_depth": 1,
                    "created_at": 1,
                    "updated_at": 1
                },
                "credentials": [{
                    "id": test_uuid(0x0008, i),
                    "agent_id": agent,
                    "kind": "api_key",
                    "label": "key",
                    "credential_hash": test_digest(i),
                    "created_at": 1,
                    "revoked_at": null
                }]
            })
        }
        "federation_links.ndjson" => json!({
            "user_id": user,
            "idp_id": test_uuid(0x0009, i % 2),
            "external_sub": format!("subject-{i}")
        }),
        "scim_mappings.ndjson" => json!({
            "kind": if i.is_multiple_of(2) { "user" } else { "group" },
            "external_id": format!("external-{i}"),
            "subject_id": user
        }),
        "invitations.ndjson" => json!({
            "id": test_uuid(0x000a, i),
            "org_id": test_uuid(0x0003, i % 5),
            "email": format!("invitee{i}@example.com"),
            "role": "Member",
            "token_hash": test_digest(i),
            "status": "Pending",
            "expires_at": 4_000_000_000_000_000_i64,
            "invited_by": test_uuid(0x0001, 0),
            "created_at": 1
        }),
        "revocations.ndjson" => match i % 5 {
            0 => json!({ "kind": "jti", "jti": format!("jti-{i}"), "exp": 10_000 }),
            1 => json!({ "kind": "dpop_jkt", "jkt": format!("jkt-{i}") }),
            2 => json!({ "kind": "aat_jti", "jti": format!("aat-{i}") }),
            3 => json!({ "kind": "ra_generation", "user_id": user, "generation": 3 }),
            _ => json!({
                "kind": "ra_consumed",
                "marker": "ra-flow",
                "hash": test_digest(i),
                "expires_at": 10_000
            }),
        },
        other => panic!("no test records for {other}"),
    }
}

fn large_member_lines(member: &str, n: u32) -> String {
    (0..n)
        .map(|i| large_member_record(member, i).to_string() + "\n")
        .collect()
}

fn member_counts<'r>(report: &'r ImportReport, member: &str) -> &'r EntityCounts {
    match member {
        "mfa_factors.ndjson" => &report.mfa_factors,
        "groups.ndjson" => &report.groups,
        "organizations.ndjson" => &report.organizations,
        "assignments.ndjson" => &report.assignments,
        "group_memberships.ndjson" => &report.group_memberships,
        "organization_memberships.ndjson" => &report.organization_memberships,
        "user_permissions.ndjson" => &report.user_permissions,
        "organization_roles.ndjson" => &report.organization_roles,
        "consents.ndjson" => &report.consents,
        "agents.ndjson" => &report.agents,
        "federation_links.ndjson" => &report.federation_links,
        "scim_mappings.ndjson" => &report.scim_mappings,
        "invitations.ndjson" => &report.invitations,
        "revocations.ndjson" => &report.revocations,
        other => panic!("no counts for {other}"),
    }
}

fn restore_members(
    rig: &TestRig,
    extra: &[(&str, &str)],
    mode: RestoreMode,
) -> (ImportReport, u64) {
    let opts = ImportOptions {
        mode,
        ..opts_with_passphrase()
    };
    restore_members_with(rig, extra, &opts)
}

fn restore_members_with(
    rig: &TestRig,
    extra: &[(&str, &str)],
    opts: &ImportOptions,
) -> (ImportReport, u64) {
    let archive_dir = TempDir::new().expect("archive tmpdir");
    let slug = "batched-members";
    let auditor = serde_json::json!({
        "id": AUDITOR_ROLE,
        "realm_id": BATCH_REALM,
        "name": "auditor",
        "description": null,
        "permissions": [],
        "parent_roles": [],
        "created_at": 1,
        "updated_at": 1
    })
    .to_string();
    let mut members = extra.to_vec();
    if extra.iter().any(|(m, _)| *m == ORGANIZATION_ROLES_MEMBER) {
        members.push(("roles.ndjson", &auditor));
    }
    let archive_path = make_archive(&archive_dir, slug, BATCH_REALM, "", &members, &[]);
    let reader = BackupArchive::open(&archive_path).expect("open");
    let before = rig.storage.wal_sync_count();
    let report = importer(rig)
        .import_realm(slug, &reader, opts)
        .expect("import");
    (report, rig.storage.wal_sync_count() - before)
}

#[test]
fn a_restore_shares_each_durable_write_among_many_records_of_every_large_member() {
    let n: u32 = 600;
    let mut failures = Vec::new();
    for member in LARGE_MEMBERS {
        let rig = make_durable_rig();
        let lines = large_member_lines(member, n);

        let (report, syncs) = restore_members(&rig, &[(member, &lines)], RestoreMode::Skip);

        let counts = member_counts(&report, member);
        assert_eq!(
            (counts.created, counts.skipped, counts.errored),
            (u64::from(n), 0, 0),
            "{member}: every record is restored"
        );
        if syncs > u64::from(n) / 10 {
            failures.push(format!("{member}: {syncs} durable writes for {n} records"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_repeated_record_in_the_archive_is_restored_once_in_every_mode() {
    let n: u32 = 20;
    for mode in [
        RestoreMode::Skip,
        RestoreMode::Merge,
        RestoreMode::Overwrite,
    ] {
        for member in LARGE_MEMBERS {
            let rig = make_rig();
            let lines = large_member_lines(member, n).repeat(2);

            let (report, _) = restore_members(&rig, &[(member, &lines)], mode.clone());

            let counts = member_counts(&report, member);
            assert_eq!(
                (
                    counts.created,
                    counts.skipped,
                    counts.overwritten,
                    counts.errored
                ),
                (u64::from(n), u64::from(n), 0, 0),
                "{mode:?} {member}: created, skipped, overwritten, errored"
            );
        }
    }
}

#[test]
fn a_refused_record_is_counted_and_the_rest_of_its_batch_restored() {
    let rig = make_rig();
    let mut lines = large_member_lines("consents.ndjson", 10);
    lines.push_str(
        &serde_json::json!({
            "storage_key": "user:elsewhere",
            "record": large_member_record("consents.ndjson", 10)["record"]
        })
        .to_string(),
    );
    lines.push('\n');
    lines.push_str(&large_member_lines("consents.ndjson", 12)[..]);

    let (report, _) = restore_members(&rig, &[("consents.ndjson", &lines)], RestoreMode::Skip);

    assert_eq!(
        (
            report.consents.created,
            report.consents.skipped,
            report.consents.errored
        ),
        (12, 10, 1)
    );
}

#[test]
fn a_second_restore_skips_every_record_of_every_large_member() {
    let n: u32 = 40;
    let members: Vec<(&str, String)> = LARGE_MEMBERS
        .iter()
        .map(|m| (*m, large_member_lines(m, n)))
        .collect();
    let extra: Vec<(&str, &str)> = members.iter().map(|(m, l)| (*m, l.as_str())).collect();
    let rig = make_rig();
    restore_members(&rig, &extra, RestoreMode::Skip);

    let (skipped, _) = restore_members(&rig, &extra, RestoreMode::Skip);
    let (merged, _) = restore_members(&rig, &extra, RestoreMode::Merge);

    for member in LARGE_MEMBERS {
        for report in [&skipped, &merged] {
            let counts = member_counts(report, member);
            assert_eq!(
                (counts.created, counts.skipped, counts.errored),
                (0, u64::from(n), 0),
                "{member}: every record is already there"
            );
        }
    }
}

#[test]
fn a_dry_run_counts_every_large_member_as_the_restore_does() {
    let lines_of = |n: u32| -> Vec<(&str, String)> {
        let lines = |m: &&'static str| (*m, large_member_lines(m, n));
        LARGE_MEMBERS.iter().map(lines).collect()
    };
    let (some, all) = (lines_of(20), lines_of(40));
    let some: Vec<(&str, &str)> = some.iter().map(|(m, l)| (*m, l.as_str())).collect();
    let all: Vec<(&str, &str)> = all.iter().map(|(m, l)| (*m, l.as_str())).collect();
    let rig = make_rig();
    restore_members(&rig, &some, RestoreMode::Skip);
    let dry_run = ImportOptions {
        dry_run: true,
        ..opts_with_passphrase()
    };

    let (dry, _) = restore_members_with(&rig, &all, &dry_run);
    let (real, _) = restore_members(&rig, &all, RestoreMode::Skip);

    for member in LARGE_MEMBERS {
        let counts = member_counts(&dry, member);
        assert_eq!((counts.created, counts.skipped), (20, 20), "{member}");
        let real = member_counts(&real, member);
        assert_eq!(format!("{counts:?}"), format!("{real:?}"), "{member}");
    }
}

#[test]
fn every_large_member_round_trips_through_a_restore() {
    let n: u32 = 600;
    let members: Vec<(&str, String)> = LARGE_MEMBERS
        .iter()
        .map(|m| (*m, large_member_lines(m, n)))
        .collect();
    let extra: Vec<(&str, &str)> = members.iter().map(|(m, l)| (*m, l.as_str())).collect();
    let rig = make_rig();

    let (report, _) = restore_members(&rig, &extra, RestoreMode::Skip);
    for member in LARGE_MEMBERS {
        assert_eq!(
            member_counts(&report, member).created,
            u64::from(n),
            "{member}: every record is restored"
        );
    }

    let realm = RealmId::new(uuid::Uuid::parse_str(BATCH_REALM).expect("uuid"));
    let out_dir = TempDir::new().expect("export tmpdir");
    let out_path = out_dir.path().join("export.hearth-backup");
    let dek = BackupExporter::generate_dek().expect("generate DEK");
    let mut writer = BackupArchive::create(&out_path).expect("create archive");
    let realm_manifest = BackupExporter::new(
        Arc::clone(&rig.identity),
        Arc::clone(&rig.audit),
        Arc::clone(&rig.rbac),
        Arc::clone(&rig.webhooks),
    )
    .snapshot()
    .expect("snapshot")
    .export_realm(
        &realm,
        &mut writer,
        &crate::backup::ExportOptions::default(),
        &dek,
    )
    .expect("export");
    let slug = realm_manifest.slug.clone();
    let mut manifest = BackupManifest::new(vec![realm_manifest], SystemClock.now());
    manifest.sections_encrypted = true;
    let (wrapped, params) = wrap_dek(&dek, &test_passphrase()).expect("wrap DEK");
    manifest.wrapped_dek_b64 = Some(wrapped);
    manifest.dek_wrapping_params = Some(params);
    writer.finish(manifest).expect("finish export");

    let reader = BackupArchive::open(&out_path).expect("open export");
    let paths: Vec<String> = LARGE_MEMBERS
        .iter()
        .map(|m| format!("realms/{slug}/{m}"))
        .collect();
    let mut exported: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    reader
        .visit_members_in_order(&paths, &mut |path, raw| {
            let mut member = open_member(path, raw, Some(&dek))?;
            let mut lines = Vec::new();
            for record in NdjsonRecords::<serde_json::Value>::new(&mut *member) {
                lines.push(record?.to_string());
            }
            let name = path.rsplit('/').next().unwrap_or(path).to_string();
            exported.insert(name, lines);
            Ok(())
        })
        .expect("read export");

    for member in LARGE_MEMBERS {
        let mut archived: Vec<String> = (0..n)
            .map(|i| {
                let mut record = large_member_record(member, i);
                if *member == "agents.ndjson" {
                    let old_keys = record
                        .as_object_mut()
                        .expect("object")
                        .remove("credentials");
                    assert!(old_keys.is_some(), "the archive carries retired agent keys");
                }
                record.to_string()
            })
            .collect();
        archived.sort();
        let mut restored = exported.remove(*member).unwrap_or_default();
        restored.sort();
        assert_eq!(restored.len(), archived.len(), "{member}: record count");
        assert!(
            restored == archived,
            "{member}: the export of the restored realm differs from the archive"
        );
    }
}

#[test]
fn a_restored_passkey_does_not_take_the_id_of_another_users_passkey() {
    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let rig = make_rig();
        let mut line = large_member_record("mfa_factors.ndjson", 1);
        restore_members(
            &rig,
            &[("mfa_factors.ndjson", &line.to_string())],
            RestoreMode::Skip,
        );
        let realm = RealmId::new(BATCH_REALM.parse().expect("uuid"));
        let rows = |rig: &TestRig| {
            rig.storage
                .scan(&realm, b"webauthn", b"webauthp")
                .expect("scan")
                .into_iter()
                .map(|row| (row.key, row.value))
                .collect::<Vec<_>>()
        };
        let before = rows(&rig);
        assert_ne!(before.len(), 0);

        line["user_id"] = test_uuid(0x0001, 77).into();
        let (report, _) = restore_members(&rig, &[("mfa_factors.ndjson", &line.to_string())], mode);

        assert_eq!(
            (report.mfa_factors.created, report.mfa_factors.errored),
            (0, 1)
        );
        assert_eq!(rows(&rig), before);
    }
}
