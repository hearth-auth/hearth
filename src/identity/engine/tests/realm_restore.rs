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
        suspended_before_archive: false,
        created_at: None,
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

fn system() -> AuditContext {
    AuditContext {
        actor: Actor::System,
        metadata: None,
    }
}

fn archive_realm(node: &EmbeddedIdentityEngine, realm: &RealmId) {
    node.update_realm(
        realm,
        &UpdateRealmRequest {
            status: Some(RealmStatus::Archived),
            ..UpdateRealmRequest::default()
        },
    )
    .expect("archive");
}

#[test]
fn a_realm_is_not_deleted_or_opened_while_its_restore_runs() {
    let nodes = Nodes::new();
    let (one, two) = (nodes.start(1), nodes.start(2));
    let restore = restore_of("a");
    let realm = begin(&one, &restore);
    for node in [&one, &two] {
        let opened = node.set_realm_suspended(&realm, false, &system());
        assert!(
            matches!(opened, Err(IdentityError::RealmRestoreRunning)),
            "{opened:?}"
        );
    }
    archive_realm(&two, &realm);

    for node in [&one, &two] {
        let deleted = node.delete_realm(&realm);
        assert!(
            matches!(deleted, Err(IdentityError::RealmRestoreRunning)),
            "{deleted:?}"
        );
    }
    one.renew_realm_restore(&realm, restore.run)
        .expect("the restore still holds the realm");

    nodes.clock.advance(RESTORE_LEASE_MICROS);
    two.delete_realm(&realm)
        .expect("the restore was silent for as long as its lease");
    assert!(two.get_realm(&realm).expect("read").is_none());
    let lost = one.renew_realm_restore(&realm, restore.run);
    assert!(lost.is_err(), "{lost:?}");
}

#[test]
fn a_realm_is_deleted_at_once_when_its_restore_stopped() {
    let nodes = Nodes::new();
    let one = nodes.start(1);
    let restore = restore_of("a");
    let realm = begin(&one, &restore);
    archive_realm(&one, &realm);

    one.stop_realm_restore(&realm, restore.run).expect("stop");

    one.delete_realm(&realm).expect("delete");
    assert!(one.get_realm(&realm).expect("read").is_none());
}

#[test]
fn an_operator_opens_a_realm_whose_restore_stopped() {
    let nodes = Nodes::new();
    let one = nodes.start(1);
    let restore = restore_of("a");
    let realm = begin(&one, &restore);
    one.stop_realm_restore(&realm, restore.run).expect("stop");

    one.set_realm_suspended(&realm, false, &system())
        .expect("open");

    assert_eq!(status(&one, &realm), RealmStatus::Active);
}

fn stopped_restore(node: &EmbeddedIdentityEngine, status: RealmStatus) -> RealmId {
    let restore = RealmRestoreStart {
        status,
        ..restore_of("a")
    };
    let realm = begin(node, &restore);
    node.stop_realm_restore(&realm, restore.run).expect("stop");
    realm
}

fn finish_with_the_same_archive(
    node: &EmbeddedIdentityEngine,
    realm: &RealmId,
    from_backup: RealmStatus,
) {
    let again = RealmRestoreStart {
        status: from_backup,
        ..restore_of("a")
    };
    node.continue_realm_restore(realm, &again)
        .expect("continue");
    node.finish_realm_restore(realm, again.run).expect("finish");
}

fn back_in_the_file(node: &EmbeddedIdentityEngine, realm: &RealmId) -> RealmStatus {
    let back = UpdateRealmRequest {
        status: Some(RealmStatus::Active),
        only_from_status: Some(RealmStatus::Archived),
        ..UpdateRealmRequest::default()
    };
    let updated = node.update_realm(realm, &back).expect("back");
    updated.status()
}

#[test]
fn an_archived_realm_that_was_backed_up_suspended_does_not_open_after_a_stopped_restore() {
    for from_backup in [RealmStatus::Suspended, RealmStatus::Active] {
        let nodes = Nodes::new();
        let crashed = nodes.start(1);
        let restore = RealmRestoreStart {
            status: from_backup,
            ..restore_of("a")
        };
        let realm = begin(&crashed, &restore);
        drop(crashed);
        nodes.clock.advance(RESTORE_LEASE_MICROS);
        let node = nodes.start(2);
        archive_realm(&node, &realm);

        assert_eq!(back_in_the_file(&node, &realm), from_backup);
    }
}

#[test]
fn a_realm_archived_after_its_restore_stopped_stays_archived_when_the_restore_is_finished() {
    for from_backup in [RealmStatus::Suspended, RealmStatus::Active] {
        let nodes = Nodes::new();
        let node = nodes.start(1);
        let realm = stopped_restore(&node, from_backup);
        archive_realm(&node, &realm);

        let interrupted = RealmRestoreStart {
            status: from_backup,
            ..restore_of("a")
        };
        node.continue_realm_restore(&realm, &interrupted)
            .expect("continue");
        node.stop_realm_restore(&realm, interrupted.run)
            .expect("stop");
        finish_with_the_same_archive(&node, &realm, from_backup);

        assert_eq!(status(&node, &realm), RealmStatus::Archived);
        assert_eq!(back_in_the_file(&node, &realm), from_backup);
    }
}

#[test]
fn a_realm_archived_after_its_restore_stopped_stays_archived_when_another_archive_is_restored() {
    for from_backup in [RealmStatus::Suspended, RealmStatus::Active] {
        let nodes = Nodes::new();
        let node = nodes.start(1);
        let realm = stopped_restore(&node, RealmStatus::Active);
        archive_realm(&node, &realm);
        let other = RealmRestoreStart {
            status: from_backup,
            ..restore_of("b")
        };

        node.restart_realm_restore(&realm, &request(), None, &other)
            .expect("start over");
        node.finish_realm_restore(&realm, other.run)
            .expect("finish");

        assert_eq!(status(&node, &realm), RealmStatus::Archived);
        assert_eq!(back_in_the_file(&node, &realm), from_backup);
    }
}
