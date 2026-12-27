use hearth_test_support::common;
use hearth_test_support::hooked_storage::HookedStorage;

use std::sync::Arc;

use hearth::audit::EmbeddedAuditEngine;
use hearth::config::reconcile::reconcile_realms;
use hearth::config::Config;
use hearth::core::RealmId;
use hearth::identity::{
    CreateUserRequest, EmbeddedIdentityEngine, FederationEngine as _, IdentityConfig, IdentityError,
};
use hearth::rbac::{PermissionStatus, RoleScopeKind, RoleStatus};
use hearth::storage::StorageEngine;

const CONNECTORS: &str = r#"
    federation:
      providers:
        corp:
          type: oidc
          display_name: "Corp"
          issuer: "https://idp.example.com"
          authorization_endpoint: "https://idp.example.com/auth"
          token_endpoint: "https://idp.example.com/token"
          jwks_uri: "https://idp.example.com/jwks"
          client_id: "hearth"
          client_secret: "secret-of-the-connector"
"#;

const RBAC: &str = r#"
    permissions:
      - name: billing.read
        display_name: "Read billing"
    roles:
      - name: billing.clerk
        permissions: [billing.read]
    groups:
      - name: Billing
"#;

fn config(blocks: &str) -> Config {
    let yaml = format!("realms:\n  acme:\n    session_ttl: 1h\n{blocks}");
    let mut config = Config::from_yaml_str_unchecked(&yaml).expect("parse yaml");
    config.dev_mode = true;
    config
}

fn apply(h: &common::TestHarness, blocks: &str) -> Result<RealmId, IdentityError> {
    reconcile_realms(h.identity(), h.authz(), &config(blocks))?;
    let realm = h.identity().get_realm_by_name("acme")?.expect("the realm");
    Ok(realm.id().clone())
}

fn issues(blocks: &str) -> String {
    config(blocks)
        .validate_all()
        .iter()
        .map(|i| format!("{}: {}", i.field, i.reason))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn a_connector_that_leaves_the_file_is_off_and_keeps_the_links_of_its_users() {
    for without in ["", "    federation:\n      providers: {}\n"] {
        let h = common::TestHarness::in_process().await.expect("harness");
        let realm = apply(&h, CONNECTORS).unwrap();
        let connector = h.identity().list_idps(&realm).unwrap().remove(0);
        let user = h
            .identity()
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "ana@example.com".to_string(),
                    display_name: "Ana".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
        h.identity()
            .link_external_identity(
                &realm,
                user.id(),
                &connector.id,
                &connector.issuer,
                "upstream-1",
            )
            .unwrap();

        apply(&h, without).unwrap();
        assert_eq!(h.identity().list_idps(&realm).unwrap(), [], "{without:?}");
        assert_eq!(
            h.identity().get_idp_by_name(&realm, "corp").unwrap(),
            None,
            "{without:?}"
        );

        apply(&h, CONNECTORS).unwrap();
        assert_eq!(
            h.identity().list_idps(&realm).unwrap(),
            std::slice::from_ref(&connector),
            "{without:?}"
        );
        assert_eq!(
            h.identity()
                .find_user_by_external_identity(&realm, &connector.id, "upstream-1")
                .unwrap()
                .as_ref(),
            Some(user.id()),
            "{without:?}: the link survives"
        );
    }
}

#[tokio::test]
async fn a_connector_that_cannot_be_switched_off_does_not_keep_the_others_on() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let corp = CONNECTORS.split_once("        corp:").expect("corp").1;
    let two = format!("{CONNECTORS}        other:{corp}");
    let realm = apply(&h, &two).unwrap();
    assert_eq!(h.identity().list_idps(&realm).unwrap().len(), 2);

    let storage = Arc::new(HookedStorage::new(h.storage_arc()));
    let shared = || Arc::clone(&storage) as Arc<dyn StorageEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(shared(), h.clock_arc()));
    let config_of_node = IdentityConfig::default();
    let node = EmbeddedIdentityEngine::new(shared(), h.clock_arc(), config_of_node, audit);
    let node = node.expect("engine");
    storage.refuse_next_write("fed:idp:");
    let told = reconcile_realms(&node, h.authz(), &config(""));
    assert_eq!(node.list_idps(&realm).unwrap().len(), 1, "{told:?}");
}

#[tokio::test]
async fn roles_and_permissions_are_off_when_their_whole_block_is_removed() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = apply(&h, RBAC).unwrap();
    let role = || {
        h.rbac()
            .get_role_by_name(&realm, "billing.clerk")
            .unwrap()
            .expect("the role")
    };
    let permission = || {
        h.rbac()
            .export_all_permissions(&realm)
            .unwrap()
            .into_iter()
            .find(|p| p.name.as_str() == "billing.read")
            .expect("the permission")
            .status
    };
    assert_eq!(role().status, RoleStatus::Active);

    apply(&h, "").unwrap();
    assert_eq!(role().status, RoleStatus::Archived);
    assert_eq!(permission(), PermissionStatus::Archived);

    apply(&h, RBAC).unwrap();
    assert_eq!(role().status, RoleStatus::Active);
    assert_eq!(permission(), PermissionStatus::Active);
}

#[tokio::test]
async fn a_permissions_list_does_not_switch_off_the_built_in_permissions() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = apply(&h, RBAC).unwrap();
    for name in ["org.read", "user.read"] {
        let found = h
            .rbac()
            .export_all_permissions(&realm)
            .unwrap()
            .into_iter()
            .find(|p| p.name.as_str() == name);
        assert_eq!(
            found.expect(name).status,
            PermissionStatus::Active,
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_role_may_stand_before_its_parent() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let realm = apply(
        &h,
        r#"
    permissions:
      - { name: docs.read, display_name: "Read" }
      - { name: docs.edit, display_name: "Edit" }
    roles:
      - { name: docs.editor, permissions: [docs.edit], parents: [docs.reader] }
      - { name: docs.reader, permissions: [docs.read], scope_kind: organization }
      - { name: docs.auditor, permissions: [docs.read], scope_kind: any }
"#,
    )
    .unwrap();
    let get = |name: &str| {
        h.rbac()
            .get_role_by_name(&realm, name)
            .unwrap()
            .expect(name)
    };
    assert_eq!(get("docs.editor").parent_roles, [get("docs.reader").id]);
    assert_eq!(get("docs.reader").scope_kind, RoleScopeKind::Organization);
    assert_eq!(get("docs.auditor").scope_kind, RoleScopeKind::Any);
    assert_eq!(get("docs.editor").scope_kind, RoleScopeKind::Realm);
}

#[test]
fn a_role_that_cannot_be_applied_fails_the_check() {
    let cases = [
        ("{ name: a.role, parents: [a.missing] }", "a.missing"),
        (
            "{ name: a.role, permissions: [hearth.admin] }",
            "hearth.admin",
        ),
        ("{ name: a.role, scope_kind: organisation }", "organisation"),
        ("{ name: a.role }\n      - { name: a.role }", "twice"),
    ];
    for (role, expected) in cases {
        let found = issues(&format!("    roles:\n      - {role}\n"));
        assert!(found.contains(expected), "{role}: {found}");
    }
    let built_in = issues("    roles:\n      - { name: a.role, parents: [org.member] }\n");
    assert!(!built_in.contains("a.role"), "{built_in}");
}
