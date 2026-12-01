//! The start-up windows: where `serve` waits, in cluster mode, before the
//! identity engine runs its start-up write set.

use std::sync::Arc;

use super::{keys, EmbeddedIdentityEngine, IdentityError};
use crate::storage::StorageEngine;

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
    ///   leader (or storage is local), so the write set will succeed.
    /// * The system-realm row is readable — some other node has already
    ///   completed the whole set and it has replicated here, so the
    ///   constructor will read every value and write nothing. The system-realm
    ///   row is the *last* of the three writes, so its presence implies the
    ///   other two.
    ///
    /// Exactly one node in a cluster is the leader and it never waits, so this
    /// cannot deadlock. A read error is treated as "not ready yet" rather than
    /// fatal: a follower's reads are fenced while replication lag exceeds
    /// `cluster.read_lag_threshold_ms`, which is precisely the state this is
    /// waiting out.
    ///
    /// Returns an error if neither condition holds before `timeout`.
    pub async fn await_cold_start_window(
        storage: &Arc<dyn StorageEngine>,
        timeout: std::time::Duration,
    ) -> Result<(), IdentityError> {
        let deadline = std::time::Instant::now() + timeout;
        let mut announced = false;
        loop {
            if Self::start_up_window_open(storage) {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                return Err(Self::storage_err(crate::storage::StorageError::Io(
                    std::io::Error::other(
                        "cluster did not become writable within the start-up window: no Raft \
                         leader was elected and no peer completed the start-up write set. \
                         Check that every node lists the same membership under `cluster.peers`, \
                         that the peer addresses are reachable, and that the mTLS material is \
                         signed by the same CA",
                    ),
                )));
            }
            if !announced {
                tracing::info!(
                    "waiting for the cluster to elect a leader before start-up writes; \
                     this node is not the leader and the system realm has not replicated yet"
                );
                announced = true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    /// [`Self::await_cold_start_window`] for a node that joins a running
    /// cluster (`cluster.join_existing`, `cluster-membership-changes` design
    /// decision 4). There is no deadline: the node waits until `joined`
    /// says an operator has added it, and the system realm has replicated
    /// to it. Until it is added it logs `add_command`, the command that adds
    /// it, at once and then every 30 s.
    ///
    /// The system realm alone does not end the wait: a node started on a
    /// copy of the seeded store the members started from holds it before it
    /// is added, and no leader takes its start-up writes until then. A learner never leads, so the
    /// replicated system-realm row, not leadership, opens the window.
    pub async fn await_join_window(
        storage: &Arc<dyn StorageEngine>,
        add_command: &str,
        joined: &dyn Fn() -> bool,
    ) {
        const LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
        let mut next_log = tokio::time::Instant::now();
        loop {
            let added = joined();
            if added && Self::start_up_window_open(storage) {
                return;
            }
            let now = tokio::time::Instant::now();
            if !added && now >= next_log {
                tracing::info!(
                    add_command,
                    "this node joins a running cluster (cluster.join_existing) and waits to be \
                     added; on a member of the cluster, run the add command"
                );
                next_log = now + LOG_EVERY;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }

    /// Whether this node may run the start-up write set now: it proposes
    /// writes itself, or the system-realm row, the last of the set, has
    /// replicated here. A read error counts as "not yet": a follower's reads
    /// are fenced while it lags, which is what the caller waits out.
    fn start_up_window_open(storage: &Arc<dyn StorageEngine>) -> bool {
        let sys_realm = keys::system_realm_id();
        storage.accepts_writes()
            || matches!(
                storage.get(&sys_realm, &keys::encode_realm_id(&sys_realm)),
                Ok(Some(_))
            )
    }
}
