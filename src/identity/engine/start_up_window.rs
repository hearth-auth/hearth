//! The start-up windows: where `serve` waits, in cluster mode, before the
//! identity engine runs its start-up write set.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::{keys, EmbeddedIdentityEngine, IdentityError};
use crate::storage::{ClusterUnavailableCause, StorageEngine, StorageError};

/// How often a window polls this node's state.
const POLL_EVERY: Duration = Duration::from_millis(200);

/// The shortest time between two lines a window logs while it waits.
const LOG_EVERY: Duration = Duration::from_secs(30);

/// What a start-up window sees on this node now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartUpView {
    /// The system-realm row, the last write of the start-up set, reads back:
    /// the set is complete here, and the constructor only reads it.
    Replicated,
    /// This node leads and its reads are served, but the row is absent. On a
    /// cold cluster this node runs the start-up write set.
    LeadsWithoutSet,
    /// This node leads, but its reads are fenced (replication lag): it still
    /// applies a log backlog. The constructor's first read would fail, and
    /// the process would exit (#983).
    LeadsBehind,
    /// This node leads, and the read failed for another reason. The
    /// constructor reads again and reports the error, which stops start-up.
    LeadsReadFailed,
    /// This node does not lead, and the row has not been applied here, or
    /// its reads are fenced.
    Follows,
}

impl EmbeddedIdentityEngine {
    /// Blocks until this node may run the engine's start-up write set, or the
    /// set is already present because another node ran it (task 26.46).
    ///
    /// [`Self::with_rbac`] and [`Self::new`] write on a cold data directory:
    /// the KEK-enrolment marker, the global signing key, and the system-realm
    /// row. In cluster mode each is a Raft proposal, so a node that is not the
    /// leader cannot perform any of them — and on a cold three-node cluster no
    /// node is the leader at the moment `serve` reaches this point, so every
    /// node died with `raft: not the leader; redirect to unknown` before
    /// `POST /admin/cluster/bootstrap` could ever be called.
    ///
    /// Follower write forwarding does not make the wait unnecessary: a
    /// follower could now forward the set, but the set is read-then-write
    /// (each node would generate its own signing key), so it must still run
    /// on exactly one node — the leader.
    ///
    /// Two outcomes end the wait, and between them they cover every node:
    ///
    /// * [`StorageEngine::accepts_writes`] is true — this node is the Raft
    ///   leader (or storage is local), so the write set will succeed — and
    ///   its reads are not fenced by replication lag. A restarted voter can
    ///   win an election while it still applies entries it had not seen
    ///   committed. Its reads stay fenced until it has applied them, and the
    ///   constructor's first read would fail and stop the process (#983).
    /// * The system-realm row is readable — some other node has already
    ///   completed the whole set and it has replicated here, so the
    ///   constructor will read every value and write nothing. The system-realm
    ///   row is the *last* of the three writes, so its presence implies the
    ///   other two.
    ///
    /// Exactly one node in a cluster is the leader and it waits only for its
    /// own apply, so this cannot deadlock. On a follower a read error is
    /// treated as "not ready yet" rather than fatal: a follower's reads are
    /// fenced while replication lag exceeds `cluster.read_lag_threshold_ms`,
    /// which is precisely the state this is waiting out. A leader waits out
    /// only the replication-lag fence: on any other read error the wait ends,
    /// and the constructor reports the error.
    ///
    /// While it waits it logs at most one line per 30 s.
    ///
    /// Returns an error if neither condition holds before `timeout`.
    pub async fn await_cold_start_window(
        storage: &Arc<dyn StorageEngine>,
        timeout: Duration,
    ) -> Result<(), IdentityError> {
        let deadline = Instant::now() + timeout;
        let mut next_log = Instant::now();
        let mut announced = false;
        loop {
            let view = Self::start_up_view(storage);
            if matches!(
                view,
                StartUpView::Replicated
                    | StartUpView::LeadsWithoutSet
                    | StartUpView::LeadsReadFailed
            ) {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Self::storage_err(StorageError::Io(std::io::Error::other(
                    if view == StartUpView::LeadsBehind {
                        "this node was elected leader but did not apply its log backlog within \
                         the start-up window: its reads stayed fenced (replication lag)"
                    } else {
                        "cluster did not become writable within the start-up window: no Raft \
                         leader was elected and no peer completed the start-up write set. \
                         Check that every node lists the same membership under \
                         `cluster.peers`, that the peer addresses are reachable, and that the \
                         mTLS material is signed by the same CA"
                    },
                ))));
            }
            if now >= next_log {
                if view == StartUpView::LeadsBehind {
                    log_backlog_wait();
                    next_log = now + LOG_EVERY;
                } else if !announced {
                    tracing::info!(
                        "waiting for the cluster to elect a leader before start-up writes; \
                         this node is not the leader and the system realm has not replicated yet"
                    );
                    announced = true;
                    next_log = now + LOG_EVERY;
                }
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// [`Self::await_cold_start_window`] for a node that joins a running
    /// cluster (`cluster.join_existing`, `cluster-membership-changes` design
    /// decision 4). There is no deadline: the node waits until `joined`
    /// says an operator has added it, and the system realm has replicated
    /// to it. Until it is added it logs `add_command`, the command that adds
    /// it, at once and then every 30 s. Once added it logs why it still
    /// waits, at most every 30 s.
    ///
    /// The system realm alone does not end the wait: a node started on a
    /// copy of the seeded store the members started from holds it before it
    /// is added, and no leader takes its start-up writes until then.
    ///
    /// Leadership does not end the wait either. A learner never leads, but a
    /// replace or a promote makes the node a voter, and it can then win an
    /// election while it still applies its log backlog (#983). Until it has
    /// applied the backlog its reads are fenced, and the constructor's first
    /// read would fail. The cluster it joins ran the start-up write set, so
    /// the node never runs it: the system-realm row, read back once the node
    /// has applied it, opens the window. A leader whose read fails for a
    /// reason other than the replication-lag fence goes on, and the
    /// constructor reports the error.
    pub async fn await_join_window(
        storage: &Arc<dyn StorageEngine>,
        add_command: &str,
        joined: &dyn Fn() -> bool,
    ) {
        let mut next_log = Instant::now();
        loop {
            let view = joined().then(|| Self::start_up_view(storage));
            if matches!(
                view,
                Some(StartUpView::Replicated | StartUpView::LeadsReadFailed)
            ) {
                return;
            }
            let now = Instant::now();
            if now >= next_log {
                match view {
                    None => tracing::info!(
                        add_command,
                        "this node joins a running cluster (cluster.join_existing) and waits to \
                         be added; on a member of the cluster, run the add command"
                    ),
                    Some(StartUpView::LeadsBehind) => log_backlog_wait(),
                    Some(_) => tracing::info!(
                        "this node was added to the cluster and waits until the system realm \
                         has been applied here"
                    ),
                }
                next_log = now + LOG_EVERY;
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// What a start-up window sees on this node now: one read of the
    /// system-realm row, and whether this node leads.
    fn start_up_view(storage: &Arc<dyn StorageEngine>) -> StartUpView {
        let sys_realm = keys::system_realm_id();
        let row = storage.get(&sys_realm, &keys::encode_realm_id(&sys_realm));
        if matches!(row, Ok(Some(_))) {
            return StartUpView::Replicated;
        }
        if !storage.accepts_writes() {
            return StartUpView::Follows;
        }
        match row {
            Ok(_) => StartUpView::LeadsWithoutSet,
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::ReplicationLag,
                ..
            }) => StartUpView::LeadsBehind,
            Err(_) => StartUpView::LeadsReadFailed,
        }
    }
}

/// The line a window logs while this node leads but still applies its log
/// backlog.
fn log_backlog_wait() {
    tracing::info!(
        "this node leads the cluster but still applies its log backlog, so its reads are \
         fenced (replication lag); start-up waits until they are served"
    );
}
