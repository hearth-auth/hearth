use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::{keys, EmbeddedIdentityEngine, IdentityError};
use crate::storage::{ClusterUnavailableCause, StorageEngine, StorageError};

const POLL_EVERY: Duration = Duration::from_millis(200);

const LOG_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartUpView {
    Replicated,
    LeadsWithoutSet,
    LeadsBehind,
    LeadsReadFailed,
    FollowsBehind,
    Follows,
}

struct WaitLog {
    next: Instant,
    announced: bool,
}

impl WaitLog {
    fn new() -> Self {
        Self {
            next: Instant::now(),
            announced: false,
        }
    }

    fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + LOG_EVERY;
        true
    }
}

enum WindowKind<'a> {
    Local,
    ColdStart {
        deadline: Instant,
    },
    Join {
        add_command: &'a str,
        joined: &'a dyn Fn() -> bool,
    },
}

pub struct StartUpWindow<'a> {
    kind: WindowKind<'a>,
    log: WaitLog,
}

impl<'a> StartUpWindow<'a> {
    #[must_use]
    pub fn local() -> Self {
        Self::with_kind(WindowKind::Local)
    }

    #[must_use]
    pub fn cold_start(timeout: Duration) -> Self {
        Self::with_kind(WindowKind::ColdStart {
            deadline: Instant::now() + timeout,
        })
    }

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
    pub async fn await_cold_start_window(
        storage: &Arc<dyn StorageEngine>,
        timeout: Duration,
    ) -> Result<(), IdentityError> {
        Self::cold_start_window(storage, Instant::now() + timeout, &mut WaitLog::new()).await
    }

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

    pub async fn await_join_window(
        storage: &Arc<dyn StorageEngine>,
        add_command: &str,
        joined: &dyn Fn() -> bool,
    ) {
        Self::join_window(storage, add_command, joined, &mut WaitLog::new()).await;
    }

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

fn backlog_deadline_err(leads: bool) -> IdentityError {
    EmbeddedIdentityEngine::storage_err(StorageError::Io(std::io::Error::other(if leads {
        "this node was elected leader but did not apply its log backlog within the start-up \
         window: its reads stayed fenced (replication lag)"
    } else {
        "this node did not apply its log backlog within the start-up window: its reads stayed \
         fenced (replication lag)"
    })))
}
