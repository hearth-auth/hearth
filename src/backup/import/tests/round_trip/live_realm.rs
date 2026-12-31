use std::path::Path;

use super::unfinished::{restore, restore_with, rows, write_archive, Source};
use super::*;
use crate::identity::{CreateCrossRealmPolicyRequest, RegisterClientRequest};
use crate::webhook::CreateWebhookRequest;

const SP: &str = "https://auth.example.com/saml";

fn saml_key(rig: &TestRig, realm: &RealmId) -> Option<Vec<u8>> {
    let key = rig.identity.export_realm_saml_key(realm).expect("export");
    key.map(|key| key.to_vec())
}

fn counts(report: &ImportReport) -> Vec<(&'static str, String)> {
    report
        .families()
        .into_iter()
        .filter(|(name, _)| *name != "audit_events")
        .map(|(name, counts)| (name, format!("{counts:?}")))
        .collect()
}

fn conflicts(report: &ImportReport) -> Vec<String> {
    report.conflicts.iter().map(|c| format!("{c:?}")).collect()
}

fn dry_run_then_restore(rig: &TestRig, realm: &RealmId, path: &Path, mode: &RestoreMode) {
    let opts = ImportOptions {
        mode: mode.clone(),
        ..opts_with_passphrase()
    };
    let dry_opts = ImportOptions {
        dry_run: true,
        ..opts.clone()
    };
    let before = rows(rig, realm);
    let dry = restore_with(rig, path, &dry_opts).expect("dry run");
    assert_eq!(rows(rig, realm), before, "a dry run writes nothing");
    let real = restore_with(rig, path, &opts).expect("restore");
    assert_eq!(counts(&dry), counts(&real), "{mode:?}");
    assert_eq!(dry.returned, real.returned, "{mode:?}");
    assert_eq!(conflicts(&dry), conflicts(&real), "{mode:?}");
}

#[test]
fn a_dry_run_counts_what_the_restore_then_does() {
    let source = Source::new();
    let Source {
        rig, realm, ada, ..
    } = &source;
    rig.identity
        .get_or_create_saml_signing_key(realm, SP)
        .expect("saml key");
    rig.identity
        .register_client(
            realm,
            &RegisterClientRequest {
                client_name: "rs256".to_string(),
                redirect_uris: vec!["https://rs.example.com/cb".to_string()],
                grant_types: vec!["authorization_code".to_string()],
                id_token_signed_response_alg: Some("RS256".to_string()),
                ..RegisterClientRequest::default()
            },
        )
        .expect("client");
    let hook = rig
        .webhooks
        .create(&CreateWebhookRequest {
            realm_id: realm.clone(),
            url: "https://ops.example.com/hook".to_string(),
            secret: "a-long-enough-webhook-secret-value".to_string(),
            enabled: true,
            event_filters: Vec::new(),
        })
        .expect("webhook");
    for capability in ["hearth.admin", "agents:read"] {
        let policy = CreateCrossRealmPolicyRequest {
            source_realm_id: RealmId::new(uuid::Uuid::nil()),
            allowed_capabilities: vec![capability.to_string()],
            expires_in_secs: None,
        };
        rig.identity
            .create_cross_realm_policy(realm, &policy)
            .expect("trust policy");
    }
    let path = source.archive("a.bak");

    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let target = make_rig();
        dry_run_then_restore(&target, realm, &path, &mode);
        let policies = target.identity.list_cross_realm_policies(realm);
        assert_eq!(policies.expect("policies").len(), 2);
        dry_run_then_restore(&target, realm, &path, &mode);
        target.identity.delete_user(realm, ada).expect("delete");
        target.webhooks.delete(realm, &hook.id).expect("delete");
        dry_run_then_restore(&target, realm, &path, &mode);
    }
}

#[test]
fn a_restore_into_a_live_realm_keeps_the_saml_key_of_the_realm() {
    let source = Source::new();
    let path = source.archive("without-key.bak");
    source
        .rig
        .identity
        .get_or_create_saml_signing_key(&source.realm, SP)
        .expect("saml key");
    let with_key = source.archive("with-key.bak");
    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        let target = make_rig();
        let opts = ImportOptions {
            mode,
            ..opts_with_passphrase()
        };
        restore_with(&target, &path, &opts).expect("restore");
        target
            .identity
            .get_or_create_saml_signing_key(&source.realm, SP)
            .expect("saml key");
        let live = saml_key(&target, &source.realm);
        assert!(live.is_some());

        let report = restore_with(&target, &with_key, &opts).expect("restore");

        assert!(
            saml_key(&target, &source.realm) == live,
            "{:?}: providers trust the certificate of the live key",
            opts.mode
        );
        assert_eq!(report.saml_signing_key.skipped, 1);
    }

    let empty = make_rig();
    let report = restore_with(&empty, &with_key, &opts_with_passphrase()).expect("restore");
    assert_eq!(report.saml_signing_key.created, 1);
    assert_eq!(
        saml_key(&empty, &source.realm),
        saml_key(&source.rig, &source.realm)
    );
}

#[test]
fn a_dry_run_sees_that_the_role_of_a_member_has_another_name_now() {
    for mode in [RestoreMode::Skip, RestoreMode::Merge] {
        for (renamed, name_taken) in [(true, false), (true, true), (false, false)] {
            let source = make_rig();
            let (realm, user) = realm_with_user(&source);
            let role = |rig: &TestRig, name: &str| {
                let request = CreateRoleRequest {
                    name: name.to_string(),
                    scope_kind: RoleScopeKind::Any,
                    ..CreateRoleRequest::default()
                };
                rig.rbac.create_role(&realm, &request).expect("role").id
            };
            let billing = role(&source, "billing");
            grant_in_an_organization(&source, &realm, &user);
            let dir = TempDir::new().expect("dir");
            let path = dir.path().join("a.bak");
            write_archive(&source, &realm, &path);
            let target = make_rig();
            restore(&target, &path, RestoreMode::Skip).expect("restore");
            let org = target.identity.get_organization_by_slug(&realm, "acme");
            let org = org.expect("read").expect("organization").id().clone();
            let removed = target
                .rbac
                .remove_additional_role(&realm, &org, &user, "billing");
            removed.expect("remove");
            if renamed {
                let name = UpdateRoleRequest {
                    name: Some("finance".to_string()),
                    ..UpdateRoleRequest::default()
                };
                let result = target.rbac.update_role(&realm, &billing, &name);
                result.expect("rename");
            }
            if name_taken {
                role(&target, "billing");
            }

            dry_run_then_restore(&target, &realm, &path, &mode);
        }
    }
}
