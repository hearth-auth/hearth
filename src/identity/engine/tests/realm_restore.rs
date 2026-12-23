use super::*;
use crate::audit::Actor;
use crate::identity::types::{RealmRestoreStart, RestoreRunId, RESTORE_LEASE_MICROS};
use crate::identity::AuditContext;

struct Nodes {
    _dir: tempfile::TempDir,
    storage: Arc<dyn StorageEngine>,
    clock: Arc<FakeClock>,
}

impl Nodes {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = StorageConfig::dev(dir.path().to_path_buf());
        Self {
            storage: Arc::new(EmbeddedStorageEngine::open(config).expect("open")),
            clock: Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))),
            _dir: dir,
        }
    }

    fn start(&self, node: u64) -> EmbeddedIdentityEngine {
        let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
        EmbeddedIdentityEngine::new(
            Arc::clone(&self.storage),
            Arc::clone(&clock),
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                cluster_node_id: Some(node),
                ..IdentityConfig::default()
            },
            Arc::new(EmbeddedAuditEngine::new(Arc::clone(&self.storage), clock)),
        )
        .expect("engine")
    }
}

fn restore_of(archive: &str) -> RealmRestoreStart {
    RealmRestoreStart {
        run: RestoreRunId::generate(),
        archive: archive.to_string(),
        status: RealmStatus::Active,
    }
}

fn request() -> CreateRealmRequest {
    CreateRealmRequest {
        name: "restored".to_string(),
        config: None,
    }
}

fn begin(node: &EmbeddedIdentityEngine, restore: &RealmRestoreStart) -> RealmId {
    node.import_realm(&request(), None, None, Some(restore))
        .expect("begin the restore")
        .id()
        .clone()
}

fn status(node: &EmbeddedIdentityEngine, realm: &RealmId) -> RealmStatus {
    node.get_realm(realm)
        .expect("read")
        .expect("realm")
        .status()
}

#[test]
fn only_one_node_restores_a_realm_at_a_time() {
    let nodes = Nodes::new();
    let (one, two) = (nodes.start(1), nodes.start(2));
    let (first, second) = (restore_of("a"), restore_of("a"));
    let realm = begin(&one, &first);

    for error in [
        two.continue_realm_restore(&realm, &second),
        two.restart_realm_restore(&realm, &request(), None, &second),
    ] {
        assert!(
            matches!(error, Err(IdentityError::RealmRestoreRunning)),
            "{error:?}"
        );
    }
    assert!(matches!(
        two.finish_realm_restore(&realm, second.run),
        Err(IdentityError::RealmRestoreLost)
    ));
    assert_eq!(status(&two, &realm), RealmStatus::Suspended);

    one.finish_realm_restore(&realm, first.run).expect("finish");
    assert_eq!(status(&one, &realm), RealmStatus::Active);
}

#[test]
fn a_renewed_restore_is_kept_and_a_silent_one_is_taken_over() {
    let nodes = Nodes::new();
    let (one, two) = (nodes.start(1), nodes.start(2));
    let (first, second) = (restore_of("a"), restore_of("a"));
    let realm = begin(&one, &first);

    nodes.clock.advance(RESTORE_LEASE_MICROS - 1);
    one.renew_realm_restore(&realm, first.run).expect("renew");
    nodes.clock.advance(RESTORE_LEASE_MICROS - 1);
    let refused = two.continue_realm_restore(&realm, &second);
    assert!(
        matches!(refused, Err(IdentityError::RealmRestoreRunning)),
        "{refused:?}"
    );

    nodes.clock.advance(1);
    two.continue_realm_restore(&realm, &second)
        .expect("take over");

    for lost in [
        one.renew_realm_restore(&realm, first.run),
        one.finish_realm_restore(&realm, first.run),
    ] {
        assert!(
            matches!(lost, Err(IdentityError::RealmRestoreLost)),
            "{lost:?}"
        );
    }
    one.stop_realm_restore(&realm, first.run).expect("stop");
    two.finish_realm_restore(&realm, second.run)
        .expect("the stopped one did not touch the claim");
    assert_eq!(status(&two, &realm), RealmStatus::Active);
}

#[test]
fn a_node_that_started_again_continues_its_own_restore_at_once() {
    let nodes = Nodes::new();
    let one = nodes.start(1);
    let realm = begin(&one, &restore_of("a"));
    let second = restore_of("a");
    let refused = one.continue_realm_restore(&realm, &second);
    assert!(
        matches!(refused, Err(IdentityError::RealmRestoreRunning)),
        "{refused:?}"
    );
    drop(one);

    let again = nodes.start(1);
    again
        .continue_realm_restore(&realm, &second)
        .expect("the first run ended with its process");
    again
        .finish_realm_restore(&realm, second.run)
        .expect("finish");
    assert_eq!(status(&again, &realm), RealmStatus::Active);
}

#[test]
fn a_restore_that_an_operator_opened_is_not_closed_again() {
    let nodes = Nodes::new();
    let one = nodes.start(1);
    let restore = restore_of("a");
    let realm = begin(&one, &restore);
    one.set_realm_suspended(
        &realm,
        false,
        &AuditContext {
            actor: Actor::System,
            metadata: None,
        },
    )
    .expect("open");

    one.renew_realm_restore(&realm, restore.run).expect("renew");
    one.finish_realm_restore(&realm, restore.run)
        .expect("finish");
    assert_eq!(status(&one, &realm), RealmStatus::Active);
}
