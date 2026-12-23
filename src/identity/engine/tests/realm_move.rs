use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::identity::federation::{FederationSecret, IdpConfig, IdpKind};
use crate::identity::migration::cross_realm::{
    execute_cross_realm_migration, CrossRealmMigrateOptions, CrossRealmMigrationError,
    CrossRealmMigrationReport,
};
use crate::identity::{
    AgentOwner, CreateAgentRequest, CreateOrganizationRequest, OrganizationRole,
};
use crate::rbac::{
    AssignRoleRequest, CreateRoleRequest, EmbeddedRbacEngine, RbacEngine, Scope, Subject,
};
use crate::storage::{ScanEntry, StorageError};

struct FailingWrites {
    inner: EmbeddedStorageEngine,
    writes: AtomicUsize,
    fail_from: AtomicUsize,
    only_one: AtomicBool,
}

impl FailingWrites {
    fn arm(&self, fail_from: usize, only_one: bool) {
        self.writes.store(0, Ordering::SeqCst);
        self.fail_from.store(fail_from, Ordering::SeqCst);
        self.only_one.store(only_one, Ordering::SeqCst);
    }

    fn write(&self) -> Result<(), StorageError> {
        let number = self.writes.fetch_add(1, Ordering::SeqCst);
        let first = self.fail_from.load(Ordering::SeqCst);
        if number == first || (number > first && !self.only_one.load(Ordering::SeqCst)) {
            return Err(StorageError::Io(std::io::Error::other("test: disk error")));
        }
        Ok(())
    }
}

impl StorageEngine for FailingWrites {
    fn get(&self, realm: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm, key)
    }

    fn put(&self, realm: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put(realm, key, value)
    }

    fn delete(&self, realm: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.write()?;
        self.inner.delete(realm, key)
    }

    fn scan(
        &self,
        realm: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.inner.scan(realm, start, end)
    }

    fn put_batch(
        &self,
        realm: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.write()?;
        self.inner.put_batch(realm, entries)
    }

    fn write_batch(
        &self,
        realm: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.write()?;
        self.inner.write_batch(realm, puts, deletes)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

struct Portal {
    _dir: tempfile::TempDir,
    storage: Arc<FailingWrites>,
    engine: EmbeddedIdentityEngine,
    rbac: Arc<dyn RbacEngine>,
    source: RealmId,
    destination: RealmId,
    other: RealmId,
    user: UserId,
}

const NEVER: usize = usize::MAX;

impl Portal {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(FailingWrites {
            inner: EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
            writes: AtomicUsize::new(0),
            fail_from: AtomicUsize::new(NEVER),
            only_one: AtomicBool::new(false),
        });
        let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let rbac: Arc<dyn RbacEngine> = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let engine = EmbeddedIdentityEngine::with_rbac(
            shared,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            Arc::clone(&rbac),
            audit as Arc<dyn AuditEngine>,
        )
        .expect("engine")
        .with_hibp_transport(Arc::new(NeverPwnedStub));
        let [source, destination, other] =
            ["old-portal", "new-portal", "other-portal"].map(|name| {
                let request = CreateRealmRequest {
                    name: name.to_string(),
                    config: None,
                };
                let realm = engine.create_realm(&request).expect("realm").id().clone();
                let role = CreateRoleRequest {
                    name: "billing".to_string(),
                    ..Default::default()
                };
                rbac.create_role(&realm, &role).expect("role");
                let org = CreateOrganizationRequest {
                    name: "Acme".to_string(),
                    slug: "acme".to_string(),
                    ..Default::default()
                };
                engine.create_organization(&realm, &org).expect("org");
                realm
            });
        let request = CreateUserRequest {
            email: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
            ..Default::default()
        };
        let user = engine
            .create_user(&source, &request)
            .expect("user")
            .id()
            .clone();
        let org = engine
            .get_organization_by_slug(&source, "acme")
            .expect("read")
            .expect("org");
        engine
            .add_member(&source, org.id(), &user, OrganizationRole::Member)
            .expect("member");
        let role = rbac
            .get_role_by_name(&source, "billing")
            .expect("read")
            .expect("role");
        let assignment = AssignRoleRequest {
            subject: Subject::User(user.clone()),
            role_id: role.id,
            scope: Scope::Realm,
            assigned_by: None,
        };
        rbac.assign_role(&source, &assignment).expect("assign");
        Self {
            _dir: dir,
            storage,
            engine,
            rbac,
            source,
            destination,
            other,
            user,
        }
    }

    fn move_to(
        &self,
        destination: &RealmId,
    ) -> Result<CrossRealmMigrationReport, CrossRealmMigrationError> {
        execute_cross_realm_migration(
            &self.engine,
            self.rbac.as_ref(),
            self.storage.as_ref(),
            &self.source,
            destination,
            "old-portal",
            &CrossRealmMigrateOptions::default(),
        )
    }

    fn is_complete_in(&self, realm: &RealmId) -> bool {
        let user = self.engine.get_user(realm, &self.user).expect("read user");
        let roles = self.rbac.list_user_assignments(realm, &self.user);
        let orgs = self
            .engine
            .list_user_organizations(realm, &self.user, None, 10)
            .expect("read memberships");
        user.is_some() && roles.expect("read roles").len() == 1 && orgs.items.len() == 1
    }
}

#[test]
fn a_move_with_failed_writes_never_loses_a_role_or_a_membership() {
    for only_one in [true, false] {
        let mut failed_runs = 0;
        for write in 0.. {
            let portal = Portal::new();
            portal.storage.arm(write, only_one);
            let first = portal.move_to(&portal.destination);
            let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
            portal.storage.arm(NEVER, true);
            let when = format!("only one {only_one}, write {write}: {first:?}");

            let moved = portal.is_complete_in(&portal.destination);
            assert!(moved || portal.is_complete_in(&portal.source), "{when}");
            if let Ok(report) = &first {
                assert_eq!(report.failed_users.len() as u64, report.failed, "{when}");
                if report.failed > 0 {
                    failed_runs += 1;
                    let id = portal.user.as_uuid().to_string();
                    assert!(report.failed_users[0].starts_with(&id), "{when}");
                } else {
                    assert!(moved, "{when}");
                }
            }

            let second = portal.move_to(&portal.destination).expect("no conflict");
            assert_eq!(second.failed, 0, "{when}, then {second:?}");
            assert!(portal.is_complete_in(&portal.destination), "{when}");
            let left = portal.engine.get_user(&portal.source, &portal.user);
            assert_eq!(left.expect("read"), None, "{when}");
            if !reached {
                break;
            }
        }
        assert!(failed_runs > 5, "only {failed_runs} runs failed");
    }
}

#[test]
fn an_unfinished_move_refuses_another_destination_and_changes_nothing() {
    let mut refused = 0;
    for write in 0.. {
        let portal = Portal::new();
        portal.storage.arm(write, false);
        let first = portal.move_to(&portal.destination);
        let reached = portal.storage.writes.load(Ordering::SeqCst) > write;
        portal.storage.arm(NEVER, true);
        if !reached {
            break;
        }
        let when = format!("stopped at write {write}: {first:?}");
        let source = portal.is_complete_in(&portal.source);

        match portal.move_to(&portal.other) {
            Ok(report) if matches!(first, Err(CrossRealmMigrationError::NotRecorded { .. })) => {
                assert_eq!(report.migrated, 1, "{when}");
                assert!(portal.is_complete_in(&portal.other), "{when}");
                continue;
            }
            Ok(report) if report.migrated == 0 && !source => {
                assert!(portal.is_complete_in(&portal.destination), "{when}");
                continue;
            }
            Err(error @ CrossRealmMigrationError::OtherDestination { .. }) => {
                refused += 1;
                let text = error.to_string();
                for name in ["old-portal", "new-portal", "other-portal"] {
                    assert!(text.contains(name), "{text}");
                }
            }
            result => panic!("{when}: {result:?}"),
        }

        assert_eq!(portal.is_complete_in(&portal.source), source, "{when}");
        let taken = portal.engine.get_user(&portal.other, &portal.user);
        assert_eq!(taken.expect("read"), None, "{when}");
        portal.move_to(&portal.destination).expect("put back");
        assert!(portal.is_complete_in(&portal.destination), "{when}");
    }
    assert!(refused > 5, "only {refused} moves were refused");
}

#[test]
fn a_move_names_the_agents_and_provider_links_that_it_does_not_copy() {
    for has_password in [false, true] {
        let portal = Portal::new();
        let (engine, source, user) = (&portal.engine, &portal.source, &portal.user);
        if has_password {
            let password = CleartextPassword::from_string("Correct-Horse-Battery-9!".to_string());
            engine.set_password(source, user, &password).expect("set");
        }
        let idp = corporate_provider(source);
        engine.register_idp(&idp).expect("provider");
        engine
            .link_external_identity(source, user, &idp.id, "external-1")
            .expect("link");
        let agent = CreateAgentRequest {
            display_name: "Report bot".to_string(),
            description: None,
            owner: AgentOwner::User(user.clone()),
            capabilities: Vec::new(),
            max_delegation_depth: 1,
            endpoint_url: None,
        };
        engine.create_agent(source, &agent, None).expect("agent");

        let report = portal.move_to(&portal.destination).expect("move");

        assert_eq!(report.migrated, 1);
        let notes = &report.not_copied;
        let id = user.as_uuid().to_string();
        assert!(notes.iter().all(|note| note.contains(&id)), "{notes:?}");
        let named = |words: &[&str]| {
            let all = |note: &&String| words.iter().all(|word| note.contains(word));
            notes.iter().filter(all).count()
        };
        assert_eq!(named(&["'corporate'", "link the account again"]), 1);
        assert_eq!(named(&["'Report bot'", "create it again"]), 1);
        let only_provider = usize::from(!has_password);
        assert_eq!(named(&["no password", "'corporate'"]), only_provider);
        assert_eq!(notes.len(), 2 + only_provider, "{notes:?}");
        assert!(!notes.concat().contains("alice@example.com"), "{notes:?}");
    }
}

fn corporate_provider(realm: &RealmId) -> IdpConfig {
    let now = Timestamp::from_micros(1_000_000);
    IdpConfig {
        id: crate::core::IdpId::generate(),
        realm_id: realm.clone(),
        name: "corporate".to_string(),
        kind: IdpKind::Oidc,
        display_name: "Corporate".to_string(),
        issuer: "https://idp.example.com".to_string(),
        authorization_endpoint: "https://idp.example.com/authorize".to_string(),
        token_endpoint: "https://idp.example.com/token".to_string(),
        userinfo_endpoint: None,
        jwks_uri: Some("https://idp.example.com/jwks".to_string()),
        scopes: vec!["openid".to_string()],
        client_id: "hearth".to_string(),
        client_secret: FederationSecret::new("secret".to_string()),
        claim_mappings: BTreeMap::new(),
        leeway_seconds: 60,
        want_assertions_signed: false,
        trust_asserted_email: false,
        apple: None,
        created_at: now,
        updated_at: now,
    }
}
