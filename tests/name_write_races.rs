use std::sync::Arc;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, IdentityError, OrganizationStatus, RealmConfig,
    RealmStatus, SessionContext, SessionLimitPolicy, UpdateOrganizationRequest, UpdateRealmRequest,
};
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

fn config_with_realm_one() -> hearth::config::Config {
    hearth::config::Config::from_yaml_str_unchecked(
        "realms: { one: {\n\
           organizations: { team: { name: Team } },\n\
           applications: { app: { name: App, redirect_uris: [\"https://app.example.com/cb\"] } }\n\
         } }",
    )
    .unwrap()
}

fn start(storage: &Arc<HookedStorage>, engine: &EmbeddedIdentityEngine) {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let rbac = hearth::rbac::EmbeddedRbacEngine::new(Arc::clone(storage) as _, clock);
    hearth::config::reconcile::reconcile_realms(engine, &rbac, &config_with_realm_one()).unwrap();
}

#[test]
fn a_node_that_starts_beside_another_applies_the_whole_configuration() {
    for lost_race in ["realm:name:one", "org:slug:team", "oauth:client:"] {
        let nodes = TwoNodes::new();
        let storage = Arc::clone(&nodes.storage);
        nodes.there_after_reading(lost_race, move |there| start(&storage, there));

        start(&nodes.storage, &nodes.here);

        nodes.storage.assert_hook_ran();
        let realm = nodes.realm_named("one").unwrap();
        let team = nodes.here.get_organization_by_slug(&realm, "team").unwrap();
        assert_eq!(team.unwrap().status(), OrganizationStatus::Active);
        let app = hearth::config::reconcile::deterministic_client_id("one", "app");
        assert!(nodes.here.get_client(&realm, &app).unwrap().is_some());
    }
}

#[test]
fn a_start_does_not_undo_a_suspension_made_at_the_same_moment() {
    let nodes = TwoNodes::new();
    start(&nodes.storage, &nodes.here);
    let realm = nodes.realm_named("one").unwrap();
    let team = nodes
        .here
        .get_organization_by_slug(&realm, "team")
        .unwrap()
        .unwrap()
        .id()
        .clone();
    let set_team = |status| UpdateOrganizationRequest {
        status: Some(status),
        ..UpdateOrganizationRequest::default()
    };
    nodes
        .here
        .update_organization(&realm, &team, &set_team(OrganizationStatus::Archived))
        .unwrap();
    let (realm_there, team_there) = (realm.clone(), team.clone());
    let suspend_team = set_team(OrganizationStatus::Suspended);
    nodes.there_before_writing("org:id:", move |there| {
        there
            .update_organization(&realm_there, &team_there, &suspend_team)
            .unwrap();
    });
    start(&nodes.storage, &nodes.here);
    nodes.storage.assert_hook_ran();
    let stored = nodes.here.get_organization(&realm, &team).unwrap().unwrap();
    assert_eq!(stored.status(), OrganizationStatus::Suspended);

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
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let rbac = hearth::rbac::EmbeddedRbacEngine::new(Arc::clone(&nodes.storage) as _, clock);
    let _ =
        hearth::config::reconcile::reconcile_realms(&nodes.here, &rbac, &config_with_realm_one());
    nodes.storage.assert_hook_ran();
    let stored = nodes.here.get_realm(&realm).unwrap().unwrap();
    assert_eq!(stored.status(), RealmStatus::Suspended);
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
    nodes
        .storage
        .lose_answer_of_next_conditional_write("ses:latest:");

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
