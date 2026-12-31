use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::config::reconcile::{reconcile_realms, ReconcileReport};
use hearth::config::{Config, SeedUserYamlConfig};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, OrganizationRole, OrganizationStatus,
    RealmConfig, RealmStatus, SessionContext, SessionLimitPolicy, UpdateOrganizationRequest,
    UpdateRealmRequest,
};
use hearth::rbac::prelude::*;
use hearth::rbac::{CreateRoleRequest, EmbeddedRbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
use hearth_test_support::hooked_storage::HookedStorage;

struct TwoNodes {
    storage: Arc<HookedStorage>,
    here: EmbeddedIdentityEngine,
    there: Arc<EmbeddedIdentityEngine>,
    _dir: tempfile::TempDir,
}

fn engine(storage: Arc<dyn StorageEngine>) -> EmbeddedIdentityEngine {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    ));
    EmbeddedIdentityEngine::new(
        storage,
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .unwrap()
}

fn named(name: &str) -> CreateRealmRequest {
    CreateRealmRequest {
        name: name.to_string(),
        config: None,
    }
}

fn rename(name: &str) -> UpdateRealmRequest {
    UpdateRealmRequest {
        name: Some(name.to_string()),
        ..UpdateRealmRequest::default()
    }
}

fn status(status: RealmStatus) -> UpdateRealmRequest {
    UpdateRealmRequest {
        status: Some(status),
        ..UpdateRealmRequest::default()
    }
}

fn with_slug(slug: &str) -> CreateOrganizationRequest {
    CreateOrganizationRequest {
        name: "Team".to_string(),
        slug: slug.to_string(),
        ..CreateOrganizationRequest::default()
    }
}

impl TwoNodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(HookedStorage::new(Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        )));
        let here = engine(Arc::clone(&storage) as _);
        let there = Arc::new(engine(Arc::clone(&storage) as _));
        Self {
            storage,
            here,
            there,
            _dir: dir,
        }
    }

    fn realm(&self, name: &str) -> RealmId {
        self.here.create_realm(&named(name)).unwrap().id().clone()
    }

    fn there_after_reading(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedIdentityEngine) + Send + 'static,
    ) {
        let there = Arc::clone(&self.there);
        self.storage.after_next_read(prefix, move || act(&there));
    }

    fn there_before_writing(
        &self,
        prefix: &str,
        act: impl FnOnce(&EmbeddedIdentityEngine) + Send + 'static,
    ) {
        let there = Arc::clone(&self.there);
        self.storage.before_next_write(prefix, move || act(&there));
    }

    fn realm_named(&self, name: &str) -> Option<RealmId> {
        self.here
            .get_realm_by_name(name)
            .unwrap()
            .map(|realm| realm.id().clone())
    }
}

#[test]
fn a_realm_suspended_during_a_settings_change_stays_suspended() {
    let nodes = TwoNodes::new();
    let realm = nodes.realm("one");
    let id = realm.clone();
    nodes.there_after_reading("realm:id:", move |there| {
        there
            .update_realm(&id, &status(RealmStatus::Suspended))
            .unwrap();
    });

    let changed = nodes
        .here
        .update_realm(
            &realm,
            &UpdateRealmRequest {
                config: Some(RealmConfig {
                    session_ttl_micros: Some(42),
                    ..RealmConfig::default()
                }),
                ..UpdateRealmRequest::default()
            },
        )
        .unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(changed.status(), RealmStatus::Suspended);
    let stored = nodes.here.get_realm(&realm).unwrap().unwrap();
    assert_eq!(stored.status(), RealmStatus::Suspended);
    assert_eq!(stored.config().session_ttl_micros, Some(42));
}

#[test]
fn a_realm_name_created_twice_at_once_belongs_to_the_first() {
    let nodes = TwoNodes::new();
    nodes.there_before_writing("realm:name:", |there| {
        there.create_realm(&named("one")).unwrap();
    });

    let second = nodes.here.create_realm(&named("one"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::DuplicateRealmName)));
    let first = nodes.realm_named("one").unwrap();
    let page = hearth::core::PageRequest::new(0, 10);
    let listed = nodes.here.list_realms(&page).unwrap().items;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id(), &first);
}

#[test]
fn a_realm_cannot_be_renamed_to_a_name_in_use() {
    let nodes = TwoNodes::new();
    let one = nodes.realm("one");
    let two = nodes.realm("two");

    let refused = nodes.here.update_realm(&two, &rename("one"));

    assert!(matches!(refused, Err(IdentityError::DuplicateRealmName)));
    assert_eq!(nodes.realm_named("one"), Some(one));
    assert_eq!(nodes.realm_named("two"), Some(two));
}

#[test]
fn a_realm_name_taken_during_a_rename_is_refused() {
    let nodes = TwoNodes::new();
    let one = nodes.realm("one");
    nodes.there_before_writing("realm:name:", |there| {
        there.create_realm(&named("other")).unwrap();
    });

    let refused = nodes.here.update_realm(&one, &rename("other"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(refused, Err(IdentityError::DuplicateRealmName)));
    assert_eq!(nodes.realm_named("one"), Some(one.clone()));
    assert_ne!(nodes.realm_named("other"), Some(one));
}

#[test]
fn deleting_a_realm_keeps_a_name_that_belongs_to_another_realm() {
    let nodes = TwoNodes::new();
    let one = nodes.realm("one");
    let two = nodes.realm("two");
    nodes
        .storage
        .put(
            &RealmId::new(uuid::Uuid::nil()),
            b"realm:name:one",
            two.as_uuid().as_bytes(),
        )
        .unwrap();
    nodes
        .here
        .update_realm(&one, &status(RealmStatus::Archived))
        .unwrap();

    nodes.here.delete_realm(&one).unwrap();

    assert_eq!(nodes.realm_named("one"), Some(two));
}

#[test]
fn an_organization_slug_created_twice_at_once_belongs_to_the_first() {
    let nodes = TwoNodes::new();
    let realm = nodes.realm("one");
    let id = realm.clone();
    nodes.there_before_writing("org:slug:", move |there| {
        there.create_organization(&id, &with_slug("team")).unwrap();
    });

    let second = nodes.here.create_organization(&realm, &with_slug("team"));

    nodes.storage.assert_hook_ran();
    assert!(matches!(second, Err(IdentityError::DuplicateOrgSlug)));
    let page = hearth::core::PageRequest::new(0, 10);
    assert_eq!(
        nodes
            .here
            .list_organizations(&realm, &page)
            .unwrap()
            .items
            .len(),
        1
    );
}

#[test]
fn an_organization_change_keeps_a_change_made_at_the_same_moment() {
    let nodes = TwoNodes::new();
    let realm = nodes.realm("one");
    let org = nodes
        .here
        .create_organization(&realm, &with_slug("team"))
        .unwrap()
        .id()
        .clone();
    let (realm_there, org_there) = (realm.clone(), org.clone());
    nodes.there_after_reading("org:id:", move |there| {
        there
            .update_organization(
                &realm_there,
                &org_there,
                &UpdateOrganizationRequest {
                    status: Some(OrganizationStatus::Suspended),
                    ..UpdateOrganizationRequest::default()
                },
            )
            .unwrap();
    });

    nodes
        .here
        .update_organization(
            &realm,
            &org,
            &UpdateOrganizationRequest {
                name: Some("Renamed".to_string()),
                ..UpdateOrganizationRequest::default()
            },
        )
        .unwrap();

    nodes.storage.assert_hook_ran();
    let stored = nodes.here.get_organization(&realm, &org).unwrap().unwrap();
    assert_eq!(stored.status(), OrganizationStatus::Suspended);
    assert_eq!(stored.name(), "Renamed");
}

#[test]
fn a_member_removed_during_a_role_grant_does_not_get_the_role() {
    let nodes = TwoNodes::new();
    let realm = nodes.realm("one");
    let roles = rbac(&nodes.storage);
    let editor = CreateRoleRequest {
        name: "editor".to_string(),
        scope_kind: hearth::rbac::RoleScopeKind::Any,
        ..CreateRoleRequest::default()
    };
    roles.create_role(&realm, &editor).unwrap();
    let org = nodes
        .here
        .create_organization(&realm, &with_slug("team"))
        .unwrap()
        .id()
        .clone();
    let user = nodes
        .here
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "member@example.com".to_string(),
                display_name: "Member".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    nodes
        .here
        .add_member(&realm, &org, &user, OrganizationRole::Member)
        .unwrap();
    let (realm_there, org_there, user_there) = (realm.clone(), org.clone(), user.clone());
    nodes.there_before_writing("rba:org_role:", move |there| {
        there
            .remove_member(&realm_there, &org_there, &user_there)
            .unwrap();
    });

    let granted = nodes
        .here
        .grant_organization_role(&realm, &org, &user, "editor");

    nodes.storage.assert_hook_ran();
    assert!(matches!(granted, Err(IdentityError::NotAMember)));
    let held = roles.list_additional_roles(&realm, &org, &user).unwrap();
    assert_eq!(held, [] as [&str; 0]);
}

#[test]
fn an_organization_deleted_during_a_change_stays_deleted() {
    let nodes = TwoNodes::new();
    let realm = nodes.realm("one");
    let org = nodes
        .here
        .create_organization(&realm, &with_slug("team"))
        .unwrap()
        .id()
        .clone();
    let (realm_there, org_there) = (realm.clone(), org.clone());
    nodes.there_after_reading("org:id:", move |there| {
        there.delete_organization(&realm_there, &org_there).unwrap();
    });

    let changed = nodes.here.update_organization(
        &realm,
        &org,
        &UpdateOrganizationRequest {
            name: Some("Renamed".to_string()),
            ..UpdateOrganizationRequest::default()
        },
    );

    nodes.storage.assert_hook_ran();
    assert!(matches!(changed, Err(IdentityError::OrganizationNotFound)));
    assert!(nodes.here.get_organization(&realm, &org).unwrap().is_none());
}

#[test]
fn two_sign_ins_at_once_stay_within_the_session_limit() {
    for policy in [
        SessionLimitPolicy::RejectNew,
        SessionLimitPolicy::EvictOldest,
    ] {
        let nodes = TwoNodes::new();
        let realm = nodes
            .here
            .create_realm(&CreateRealmRequest {
                name: "one".to_string(),
                config: Some(RealmConfig {
                    max_concurrent_sessions: Some(2),
                    session_over_limit_policy: policy.clone(),
                    ..RealmConfig::default()
                }),
            })
            .unwrap()
            .id()
            .clone();
        let user = nodes
            .here
            .create_user(
                &realm,
                &CreateUserRequest {
                    email: "user@example.com".to_string(),
                    display_name: "User".to_string(),
                    ..CreateUserRequest::default()
                },
            )
            .unwrap()
            .id()
            .clone();
        let context = SessionContext::default();
        nodes.here.create_session(&realm, &user, &context).unwrap();
        let (realm_there, user_there) = (realm.clone(), user.clone());
        nodes.there_after_reading("ses:id:", move |there| {
            there
                .create_session(&realm_there, &user_there, &SessionContext::default())
                .unwrap();
        });

        let third = nodes.here.create_session(&realm, &user, &context);

        nodes.storage.assert_hook_ran();
        if policy == SessionLimitPolicy::RejectNew {
            assert!(matches!(
                third,
                Err(IdentityError::SessionLimitExceeded {
                    limit: 2,
                    active: 2
                })
            ));
        } else {
            third.unwrap();
        }
        let page = hearth::core::PageRequest::new(0, 10);
        let live = nodes
            .here
            .list_sessions_by_user(&realm, &user, &page)
            .unwrap()
            .items
            .iter()
            .filter(|session| {
                nodes
                    .here
                    .get_session(&realm, session.id())
                    .unwrap()
                    .is_some()
            })
            .count();
        assert_eq!(live, 2, "{policy:?}");
    }
}

fn whole_file() -> Config {
    let example = include_str!("../hearth.maximal.yaml").replace("${", "secret-{");
    let mut config = Config::from_yaml_str_unchecked(&example).unwrap();
    let realms = config.realms.as_mut().unwrap();
    let portal = realms.get_mut("customer-portal").unwrap();
    let providers = &mut portal.federation.as_mut().unwrap().providers;
    providers.get_mut("apple").unwrap().apple_private_key_pem =
        Some("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_string());
    let gateway = realms.get_mut("api-gateway").unwrap();
    gateway.seed_users = Some(vec![SeedUserYamlConfig {
        email: "seed@example.com".to_string(),
        display_name: "Seed".to_string(),
        password: "a seed password of these tests, 7f3c".to_string(),
        roles: vec!["service.client".to_string()],
        email_verified: true,
        attributes: std::collections::BTreeMap::default(),
    }]);
    config
}

fn rbac(storage: &Arc<HookedStorage>) -> EmbeddedRbacEngine {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    EmbeddedRbacEngine::new(Arc::clone(storage) as _, clock)
}

fn start(storage: &Arc<HookedStorage>, engine: &EmbeddedIdentityEngine) -> ReconcileReport {
    reconcile_realms(engine, &rbac(storage), &whole_file()).unwrap()
}

fn declared_objects(nodes: &TwoNodes) -> Vec<String> {
    let page = hearth::core::PageRequest::new(0, 1_000);
    let (engine, rbac) = (&nodes.here, rbac(&nodes.storage));
    let mut found = Vec::new();
    for realm in engine.list_realms(&page).unwrap().items {
        let (id, name) = (realm.id(), realm.name());
        let mut add = |kind: &str, object: &str| found.push(format!("{name} {kind} {object}"));
        for rows in ["rba:role:", "rba:group:", "rs:id:", "oauth:client:"] {
            let end = [rows.as_bytes(), &[0xff]].concat();
            let stored = nodes.storage.scan(id, rows.as_bytes(), &end).unwrap();
            add(rows, &stored.len().to_string());
        }
        add("realm", &format!("{:?}", realm.status()));
        for client in engine.list_clients(id, &page).unwrap().items {
            add("application", client.client_name());
        }
        for resource in engine.list_protected_resources(id).unwrap() {
            add("resource", &resource.resource_uri);
        }
        for provider in engine.list_idps(id).unwrap() {
            add("provider", &provider.name);
        }
        for role in rbac.list_roles(id, None, 1_000).unwrap().items {
            add("role", &role.name);
        }
        for group in rbac.list_groups(id, &page).unwrap().items {
            add("group", &group.slug);
        }
        for user in engine.list_users(id, &page).unwrap().items {
            add("user", user.email());
            let roles = rbac.resolve_permissions(user.id(), id, None, None).unwrap();
            add("user roles", &format!("{:?}", roles.roles));
        }
    }
    found.sort();
    found
}

#[test]
fn a_node_that_starts_beside_another_applies_the_whole_configuration() {
    let alone = TwoNodes::new();
    start(&alone.storage, &alone.here);
    let expected = declared_objects(&alone);
    for kind in [
        "realm Active",
        "application",
        "resource",
        "provider",
        "role",
        "group",
        "user",
    ] {
        assert!(
            expected.iter().any(|object| object.contains(kind)),
            "the file declares no {kind}"
        );
    }

    for name in [
        "realm:name:",
        "rba:role:name:",
        "rs:uri:",
        "usr:email:",
        "oauth:client:",
        "rba:group:slug:",
    ] {
        for after_reading in [true, false] {
            let nodes = TwoNodes::new();
            let storage = Arc::clone(&nodes.storage);
            let start_there = move |there: &EmbeddedIdentityEngine| {
                start(&storage, there);
            };
            if after_reading {
                nodes.there_after_reading(name, start_there);
            } else {
                nodes.there_before_writing(name, start_there);
            }

            start(&nodes.storage, &nodes.here);

            nodes.storage.assert_hook_ran();
            let found = declared_objects(&nodes);
            assert_eq!(found, expected, "{name} after reading: {after_reading}");
        }
    }
}

#[test]
fn two_starts_at_once_apply_the_whole_configuration_once() {
    let alone = TwoNodes::new();
    start(&alone.storage, &alone.here);
    let expected = declared_objects(&alone);

    for round in 0..10 {
        let nodes = TwoNodes::new();
        let together = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            for engine in [&nodes.here, &*nodes.there] {
                threads.spawn(|| {
                    together.wait();
                    start(&nodes.storage, engine)
                });
            }
        });
        assert_eq!(declared_objects(&nodes), expected, "round {round}");
    }
}

#[test]
fn a_start_does_not_undo_a_suspension_made_at_the_same_moment() {
    let nodes = TwoNodes::new();
    start(&nodes.storage, &nodes.here);
    let realm = nodes.realm_named("internal-tools").unwrap();
    nodes
        .here
        .update_realm(&realm, &status(RealmStatus::Archived))
        .unwrap();
    let id = realm.clone();
    nodes.there_before_writing("realm:id:", move |there| {
        there
            .update_realm(&id, &status(RealmStatus::Suspended))
            .unwrap();
    });

    let report = start(&nodes.storage, &nodes.here);

    nodes.storage.assert_hook_ran();
    let stored = nodes.here.get_realm(&realm).unwrap().unwrap();
    assert_eq!(stored.status(), RealmStatus::Suspended);
    assert_eq!(report.unarchived, [] as [String; 0]);
}

#[test]
fn a_suspended_realm_takes_the_file_and_keeps_no_other_realm_from_it() {
    let nodes = TwoNodes::new();
    let suspended = nodes.here.create_realm(&named("customer-portal")).unwrap();
    nodes
        .here
        .update_realm(suspended.id(), &status(RealmStatus::Suspended))
        .unwrap();

    start(&nodes.storage, &nodes.here);

    let alone = TwoNodes::new();
    start(&alone.storage, &alone.here);
    let mut expected = declared_objects(&alone);
    expected.retain(|object| !object.starts_with("customer-portal user"));
    for object in &mut expected {
        if object == "customer-portal realm Active" {
            *object = "customer-portal realm Suspended".into();
        }
    }
    expected.sort();
    assert_eq!(declared_objects(&nodes), expected);
}

#[test]
fn a_sign_in_whose_answer_was_lost_stores_one_session() {
    let nodes = TwoNodes::new();
    let realm = nodes
        .here
        .create_realm(&CreateRealmRequest {
            name: "one".to_string(),
            config: Some(RealmConfig {
                max_concurrent_sessions: Some(5),
                ..RealmConfig::default()
            }),
        })
        .unwrap()
        .id()
        .clone();
    let user = nodes
        .here
        .create_user(
            &realm,
            &CreateUserRequest {
                email: "u@example.com".to_string(),
                display_name: "U".to_string(),
                ..CreateUserRequest::default()
            },
        )
        .unwrap()
        .id()
        .clone();
    nodes.storage.lose_answer_of_next_write("ses:latest:");

    let session = nodes
        .here
        .create_session(&realm, &user, &SessionContext::default())
        .unwrap();

    let page = hearth::core::PageRequest::new(0, 10);
    let stored = nodes
        .here
        .list_sessions_by_user(&realm, &user, &page)
        .unwrap();
    let ids: Vec<_> = stored.items.iter().map(|s| s.id().clone()).collect();
    assert_eq!(ids, [session.id().clone()]);
}

#[test]
fn two_nodes_that_start_without_declared_realms_share_the_default_realm() {
    let nodes = TwoNodes::new();
    let storage = Arc::clone(&nodes.storage);
    nodes.there_before_writing("realm:name:default", move |there| {
        let report = reconcile_realms(there, &rbac(&storage), &Config::dev()).unwrap();
        assert_eq!(report.created, ["default"]);
    });

    let report = reconcile_realms(&nodes.here, &rbac(&nodes.storage), &Config::dev()).unwrap();

    nodes.storage.assert_hook_ran();
    assert_eq!(report.created, [] as [&str; 0]);
    let page = hearth::core::PageRequest::new(0, 10);
    assert_eq!(nodes.here.list_realms(&page).unwrap().items.len(), 1);
}
