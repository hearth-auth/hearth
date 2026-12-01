//! The start-up windows: where `serve` waits, in cluster mode, before the
//! identity engine runs its start-up write set, and before each start-up
//! step that reads the store ([`StartUpWindow`], #991).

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
    /// This node does not lead, and its reads are fenced (replication lag):
    /// it still applies a log backlog, as a learner that catches up does.
    FollowsBehind,
    /// This node does not lead, and the row has not been applied here, or
    /// the read failed for another reason.
    Follows,
}

/// When a start-up wait may log its next line. The waits of one start-up
/// share it, so a node that waits again logs at most one line per 30 s in
/// all.
struct WaitLog {
    /// The earliest time of the next line.
    next: Instant,
    /// Whether the cold-start window said that it waits for a leader.
    announced: bool,
}

impl WaitLog {
    fn new() -> Self {
        Self {
            next: Instant::now(),
            announced: false,
        }
    }

    /// Whether a line may be logged at `now`. When it may, the next one may
    /// follow 30 s later.
    fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + LOG_EVERY;
        true
    }
}

/// Which window a [`StartUpWindow`] waits in.
enum WindowKind<'a> {
    /// A single node: its reads are never fenced, so a step runs at once.
    Local,
    /// A cluster node that starts cold or restarts
    /// ([`EmbeddedIdentityEngine::await_cold_start_window`]). The deadline
    /// holds for every wait of the start-up.
    ColdStart { deadline: Instant },
    /// A node that joins a running cluster
    /// ([`EmbeddedIdentityEngine::await_join_window`]), with no deadline.
    Join {
        add_command: &'a str,
        joined: &'a dyn Fn() -> bool,
    },
}

/// Where `serve` waits before each start-up step that reads the store: the
/// identity engine's load and the start-up reads after it (#991).
///
/// A node that still applies a log backlog has its reads fenced while the
/// backlog exceeds `cluster.read_lag_threshold_ms`. The backlog grows and
/// shrinks as entries arrive, so the one read that opens a window can be
/// served and the next read fenced. [`Self::run`] does not let that read end
/// start-up: it waits in the window again and runs the step again.
pub struct StartUpWindow<'a> {
    kind: WindowKind<'a>,
    log: WaitLog,
}

impl<'a> StartUpWindow<'a> {
    /// The window of a single node: none. Its reads are never fenced, so
    /// [`Self::run`] runs a step once, at once.
    #[must_use]
    pub fn local() -> Self {
        Self::with_kind(WindowKind::Local)
    }

    /// The window of a cluster node that starts cold or restarts:
    /// [`EmbeddedIdentityEngine::await_cold_start_window`]. `timeout` bounds
    /// the whole start-up from now: every wait in the window, and every wait
    /// after a fenced step.
    #[must_use]
    pub fn cold_start(timeout: Duration) -> Self {
        Self::with_kind(WindowKind::ColdStart {
            deadline: Instant::now() + timeout,
        })
    }

    /// The window of a node that joins a running cluster:
    /// [`EmbeddedIdentityEngine::await_join_window`], with no deadline.
    #[must_use]
    pub fn join(add_command: &'a str, joined: &'a dyn Fn() -> bool) -> Self {
        Self::with_kind(WindowKind::Join {
            add_command,
            joined,
        })
    }

    fn with_kind(kind: WindowKind<'a>) -> Self {
        Self {
            kind,
            log: WaitLog::new(),
        }
    }

    /// Waits until the window is open, then runs `step`, a start-up step
    /// that reads the store over `storage`. While the replication-lag fence
    /// refuses a read of `step`, it waits in the window again and runs
    /// `step` again. It logs at most one line per 30 s, for this and every
    /// other wait of the start-up.
    ///
    /// `step` must be safe to run again after it failed part-way. The
    /// identity engine's load is: each write of its start-up set is made
    /// only when a read finds the row absent, and the window lets only the
    /// leader run the set. The window is waited in again, not only the
    /// fence, because the leadership can move during the wait: a node that
    /// lost it waits until the new leader's set has been applied here, and
    /// then writes nothing.
    ///
    /// # Errors
    ///
    /// The window's own error: the cold-start deadline passed, also while
    /// the reads of `step` were fenced. Any other error of `step`, at once.
    pub async fn run<T>(
        &mut self,
        storage: &Arc<dyn StorageEngine>,
        mut step: impl FnMut() -> Result<T, IdentityError>,
    ) -> Result<T, IdentityError> {
        loop {
            match &self.kind {
                WindowKind::Local => return step(),
                WindowKind::ColdStart { deadline } => {
                    EmbeddedIdentityEngine::cold_start_window(storage, *deadline, &mut self.log)
                        .await?;
                }
                WindowKind::Join {
                    add_command,
                    joined,
                } => {
                    EmbeddedIdentityEngine::join_window(
                        storage,
                        add_command,
                        *joined,
                        &mut self.log,
                    )
                    .await;
                }
            }
            match step() {
                Err(e) if is_lag_fence(&e) => {}
                outcome => return outcome,
            }
            let now = Instant::now();
            let leads = storage.accepts_writes();
            if let WindowKind::ColdStart { deadline } = self.kind {
                if now >= deadline {
                    return Err(backlog_deadline_err(leads));
                }
            }
            if self.log.due(now) {
                log_backlog_wait(leads);
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }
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
    /// The window opens on one served read, and the next read can be fenced
    /// again: `serve` waits through [`StartUpWindow::run`], which waits here
    /// again when a step's read is fenced (#991).
    ///
    /// Returns an error if neither condition holds before `timeout`.
    pub async fn await_cold_start_window(
        storage: &Arc<dyn StorageEngine>,
        timeout: Duration,
    ) -> Result<(), IdentityError> {
        Self::cold_start_window(storage, Instant::now() + timeout, &mut WaitLog::new()).await
    }

    /// [`Self::await_cold_start_window`] until `deadline`, logging through
    /// `log`.
    async fn cold_start_window(
        storage: &Arc<dyn StorageEngine>,
        deadline: Instant,
        log: &mut WaitLog,
    ) -> Result<(), IdentityError> {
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
                return Err(match view {
                    StartUpView::LeadsBehind => backlog_deadline_err(true),
                    StartUpView::FollowsBehind => backlog_deadline_err(false),
                    _ => Self::storage_err(StorageError::Io(std::io::Error::other(
                        "cluster did not become writable within the start-up window: no Raft \
                         leader was elected and no peer completed the start-up write set. \
                         Check that every node lists the same membership under \
                         `cluster.peers`, that the peer addresses are reachable, and that the \
                         mTLS material is signed by the same CA",
                    ))),
                });
            }
            let behind = matches!(view, StartUpView::LeadsBehind | StartUpView::FollowsBehind);
            if (behind || !log.announced) && log.due(now) {
                if behind {
                    log_backlog_wait(view == StartUpView::LeadsBehind);
                } else {
                    tracing::info!(
                        "waiting for the cluster to elect a leader before start-up writes; this \
                         node is not the leader and the system realm has not replicated yet"
                    );
                    log.announced = true;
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
    ///
    /// A learner that catches up can have its next read fenced again:
    /// `serve` waits through [`StartUpWindow::run`] (#991).
    pub async fn await_join_window(
        storage: &Arc<dyn StorageEngine>,
        add_command: &str,
        joined: &dyn Fn() -> bool,
    ) {
        Self::join_window(storage, add_command, joined, &mut WaitLog::new()).await;
    }

    /// [`Self::await_join_window`], logging through `log`.
    async fn join_window(
        storage: &Arc<dyn StorageEngine>,
        add_command: &str,
        joined: &dyn Fn() -> bool,
        log: &mut WaitLog,
    ) {
        loop {
            let view = joined().then(|| Self::start_up_view(storage));
            if matches!(
                view,
                Some(StartUpView::Replicated | StartUpView::LeadsReadFailed)
            ) {
                return;
            }
            if log.due(Instant::now()) {
                match view {
                    None => tracing::info!(
                        add_command,
                        "this node joins a running cluster (cluster.join_existing) and waits to \
                         be added; on a member of the cluster, run the add command"
                    ),
                    Some(StartUpView::LeadsBehind) => log_backlog_wait(true),
                    Some(StartUpView::FollowsBehind) => log_backlog_wait(false),
                    Some(_) => tracing::info!(
                        "this node was added to the cluster and waits until the system realm \
                         has been applied here"
                    ),
                }
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// What a start-up window sees on this node now: one read of the
    /// system-realm row, and whether this node leads.
    fn start_up_view(storage: &Arc<dyn StorageEngine>) -> StartUpView {
        let sys_realm = keys::system_realm_id();
        let row = storage.get(&sys_realm, &keys::encode_realm_id(&sys_realm));
        let lag_fenced = matches!(
            row,
            Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::ReplicationLag,
                ..
            })
        );
        match (row, storage.accepts_writes()) {
            (Ok(Some(_)), _) => StartUpView::Replicated,
            (_, false) if lag_fenced => StartUpView::FollowsBehind,
            (_, false) => StartUpView::Follows,
            (Ok(None), true) => StartUpView::LeadsWithoutSet,
            (Err(_), true) if lag_fenced => StartUpView::LeadsBehind,
            (Err(_), true) => StartUpView::LeadsReadFailed,
        }
    }
}

/// The line a window logs while this node still applies its log backlog.
/// `leads` says whether it leads the cluster.
fn log_backlog_wait(leads: bool) {
    if leads {
        tracing::info!(
            "this node leads the cluster but still applies its log backlog, so its reads are \
             fenced (replication lag); start-up waits until they are served"
        );
    } else {
        tracing::info!(
            "this node still applies its log backlog, so its reads are fenced (replication \
             lag); start-up waits until they are served"
        );
    }
}

/// Whether `err` is the replication-lag fence refusing a read: this node
/// still applies a log backlog.
fn is_lag_fence(err: &IdentityError) -> bool {
    let IdentityError::Storage(source) = err else {
        return false;
    };
    matches!(
        source.downcast_ref::<StorageError>(),
        Some(StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::ReplicationLag,
            ..
        })
    )
}

/// The error of a cold start whose reads were still fenced (replication lag)
/// at the deadline. `leads` says whether this node leads the cluster.
fn backlog_deadline_err(leads: bool) -> IdentityError {
    EmbeddedIdentityEngine::storage_err(StorageError::Io(std::io::Error::other(if leads {
        "this node was elected leader but did not apply its log backlog within the start-up \
         window: its reads stayed fenced (replication lag)"
    } else {
        "this node did not apply its log backlog within the start-up window: its reads stayed \
         fenced (replication lag)"
    })))
}
