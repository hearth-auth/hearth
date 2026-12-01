//! The start-up windows of a cluster node.
//!
//! A node that joins a running cluster (`cluster.join_existing`) waits in
//! its start-up window with no deadline, and logs the command that adds it
//! every 30 s (`cluster-membership-changes` design decision 4). A node that
//! leads while it still applies its log backlog has its reads fenced, so it
//! waits in either window until they are served (#983).

use super::*;

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::storage::{ClusterUnavailableCause, ScanEntry, StorageDurabilityHandle, StorageError};

/// Reads are served.
const SERVED: u8 = 0;
/// Reads are fenced: the node applies a log backlog (replication lag).
const LAG_FENCED: u8 = 1;
/// Reads fail with an I/O error.
const FAILING: u8 = 2;

/// A cluster node's storage. `leads` says whether it proposes writes
/// itself (the Raft leader); `reads` says how it answers a read. Writes
/// always pass through.
struct NodeStorage {
    inner: Arc<dyn StorageEngine>,
    leads: AtomicBool,
    reads: AtomicU8,
}

impl NodeStorage {
    fn set_leads(&self, leads: bool) {
        self.leads.store(leads, Ordering::SeqCst);
    }

    fn set_reads(&self, reads: u8) {
        self.reads.store(reads, Ordering::SeqCst);
    }

    /// The error a read returns now, if any.
    fn read_error(&self) -> Option<StorageError> {
        match self.reads.load(Ordering::SeqCst) {
            LAG_FENCED => Some(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::ReplicationLag,
                reason: "raft: reads fenced (replication lag)".to_string(),
            }),
            FAILING => Some(StorageError::Io(std::io::Error::other("test read failure"))),
            _ => None,
        }
    }
}

impl StorageEngine for NodeStorage {
    fn accepts_writes(&self) -> bool {
        self.leads.load(Ordering::SeqCst)
    }

    fn serves_reads(&self) -> Result<(), StorageError> {
        match self.reads.load(Ordering::SeqCst) {
            LAG_FENCED => self.read_error().map_or(Ok(()), Err),
            _ => Ok(()),
        }
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_error()
            .map_or_else(|| self.inner.get(realm_id, key), Err)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        self.read_error()
            .map_or_else(|| self.inner.scan(realm_id, start, end), Err)
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.inner.put_batch(realm_id, entries)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.inner.write_batch(realm_id, puts, deletes)
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        self.inner.put_if_absent(realm_id, key, value)
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(realm_id, key)
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.inner.enqueue_batch(realm_id, entries)
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.read_error()
            .map_or_else(|| self.inner.list_realms(), Err)
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

/// Collects what the subscriber writes, for the test to read.
#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("capture mutex")).into_owned()
    }

    /// The number of lines the start-up windows logged so far.
    fn lines(&self) -> usize {
        self.text()
            .lines()
            .filter(|line| line.contains("start_up_window"))
            .count()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("capture mutex").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The command the window logs in this test.
const ADD_COMMAND: &str = "hearth cluster members add --node-id 4 --address 10.0.0.4:8421";

/// What [`node`] returns: the log capture and its subscriber guard, the
/// store's directory, the store itself, and the node's storage over it.
struct Node {
    capture: Capture,
    _guard: tracing::subscriber::DefaultGuard,
    _dir: tempfile::TempDir,
    inner: Arc<dyn StorageEngine>,
    stub: Arc<NodeStorage>,
}

impl Node {
    /// The node's storage, as the windows take it.
    fn storage(&self) -> Arc<dyn StorageEngine> {
        Arc::clone(&self.stub) as Arc<dyn StorageEngine>
    }
}

/// A tracing subscriber that writes into a [`Capture`] at `INFO`, and an
/// empty store behind a [`NodeStorage`] that does not lead and serves
/// reads, as on a learner.
fn node() -> Node {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let dir = tempfile::tempdir().expect("tempdir");
    let inner = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let stub = Arc::new(NodeStorage {
        inner: Arc::clone(&inner),
        leads: AtomicBool::new(false),
        reads: AtomicU8::new(SERVED),
    });
    Node {
        capture,
        _guard: guard,
        _dir: dir,
        inner,
        stub,
    }
}

/// Writes the system-realm row into `store`, as replication or a copied
/// store would.
fn hold_the_system_realm(store: &Arc<dyn StorageEngine>) {
    let system = keys::system_realm_id();
    store
        .put(&system, &keys::encode_realm_id(&system), b"replicated")
        .expect("put");
}

/// The identity engine's start-up over `storage`, as `serve` runs it once
/// the window opens: it reads the start-up write set, and writes it when it
/// is absent.
fn start_identity(
    storage: &Arc<dyn StorageEngine>,
) -> Result<EmbeddedIdentityEngine, IdentityError> {
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(storage),
        Arc::clone(&clock),
    ));
    EmbeddedIdentityEngine::new(
        Arc::clone(storage),
        clock,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
}

/// Runs the whole start-up write set into `store`, as the cluster's first
/// leader did; the system-realm row is its last write.
fn run_the_start_up_set(store: &Arc<dyn StorageEngine>) {
    drop(start_identity(store).expect("start-up write set"));
}

/// Design decision 4: a joining node waits past the 120 s start-up deadline
/// of a cold cluster, logging the command that adds it at once and then
/// every 30 s until it is added. Once added it stops logging the command,
/// and goes on once the system realm has replicated to it.
#[tokio::test(start_paused = true)]
async fn a_joining_node_waits_with_no_deadline_and_logs_the_add_command() {
    let n = node();
    let storage = n.storage();
    let added = AtomicBool::new(false);

    let joined = || added.load(Ordering::Acquire);
    let window = EmbeddedIdentityEngine::await_join_window(&storage, ADD_COMMAND, &joined);
    tokio::pin!(window);
    assert!(
        tokio::time::timeout(Duration::from_secs(140), &mut window)
            .await
            .is_err(),
        "the window has no deadline and stays closed until the node is added"
    );
    assert_eq!(
        n.capture.text().matches(ADD_COMMAND).count(),
        5,
        "logged at 0, 30, 60, 90 and 120 s: {}",
        n.capture.text()
    );

    added.store(true, Ordering::Release);
    assert!(
        tokio::time::timeout(Duration::from_secs(60), &mut window)
            .await
            .is_err(),
        "added, the node still waits for the system realm"
    );
    assert_eq!(
        n.capture.text().matches(ADD_COMMAND).count(),
        5,
        "an added node no longer logs the add command: {}",
        n.capture.text()
    );

    hold_the_system_realm(&n.inner);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the system realm has replicated");
}

/// A joining node started on a copy of the seeded store the members started
/// from holds the system realm before it is added. No leader takes its start-up writes until it
/// is, so the window stays closed until then.
#[tokio::test(start_paused = true)]
async fn a_joining_node_on_a_copied_store_waits_until_it_is_added() {
    let n = node();
    let storage = n.storage();
    hold_the_system_realm(&n.inner);
    let added = AtomicBool::new(false);

    let joined = || added.load(Ordering::Acquire);
    let window = EmbeddedIdentityEngine::await_join_window(&storage, ADD_COMMAND, &joined);
    tokio::pin!(window);
    assert!(
        tokio::time::timeout(Duration::from_secs(140), &mut window)
            .await
            .is_err(),
        "the system realm alone does not open the window of a node not yet added"
    );
    assert_eq!(n.capture.text().matches(ADD_COMMAND).count(), 5);

    added.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the node is added");
}

/// #983: a replace makes the joining node a voter, and it wins an election
/// while it still applies its log backlog. It leads, so it accepts writes,
/// but its reads are fenced (replication lag): the identity engine's first
/// read failed and the process exited with code 1. The window stays closed
/// until its reads are served, and logs at most one line per 30 s.
#[tokio::test(start_paused = true)]
async fn a_joining_node_that_leads_while_it_applies_its_backlog_waits_for_its_reads() {
    let n = node();
    let storage = n.storage();
    // The installed snapshot holds the start-up write set; the backlog after
    // it is not applied yet.
    run_the_start_up_set(&n.inner);
    n.stub.set_leads(true);
    n.stub.set_reads(LAG_FENCED);
    assert!(
        start_identity(&storage).is_err(),
        "the exit of #983: start-up fails on a fenced read"
    );

    let joined = || true;
    let window = EmbeddedIdentityEngine::await_join_window(&storage, ADD_COMMAND, &joined);
    tokio::pin!(window);
    assert!(
        tokio::time::timeout(Duration::from_secs(95), &mut window)
            .await
            .is_err(),
        "a leader whose reads are fenced must not run the start-up reads"
    );
    let lines = n.capture.lines();
    assert!(
        (1..=4).contains(&lines),
        "one line at once, then at most one per 30 s (0, 30, 60, 90 s): {}",
        n.capture.text()
    );
    assert!(
        n.capture.text().contains("replication lag"),
        "the line says why the node waits: {}",
        n.capture.text()
    );

    n.stub.set_reads(SERVED);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the leader's reads are served");
    start_identity(&storage).expect("start-up completes");
}

/// A joining node never runs the start-up write set: the cluster it joins
/// ran it. One that leads before the system realm has been applied here
/// waits for it, rather than writing a second set (a new global signing
/// key) over the cluster's.
#[tokio::test(start_paused = true)]
async fn a_joining_node_that_leads_waits_for_the_system_realm() {
    let n = node();
    let storage = n.storage();
    n.stub.set_leads(true);

    let joined = || true;
    let window = EmbeddedIdentityEngine::await_join_window(&storage, ADD_COMMAND, &joined);
    tokio::pin!(window);
    assert!(
        tokio::time::timeout(Duration::from_secs(95), &mut window)
            .await
            .is_err(),
        "leadership alone does not open the window of a joining node"
    );
    assert!(n.capture.lines() <= 4, "{}", n.capture.text());

    hold_the_system_realm(&n.inner);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the system realm has been applied here");
}

/// A read error other than the replication-lag fence is not waited out: a
/// leading node goes on, and the identity engine's start-up reads report
/// the error, which stops start-up.
#[tokio::test(start_paused = true)]
async fn a_joining_leader_whose_reads_fail_goes_on_and_start_up_reports_it() {
    let n = node();
    let storage = n.storage();
    hold_the_system_realm(&n.inner);
    n.stub.set_leads(true);
    n.stub.set_reads(FAILING);

    let joined = || true;
    tokio::time::timeout(
        Duration::from_secs(1),
        EmbeddedIdentityEngine::await_join_window(&storage, ADD_COMMAND, &joined),
    )
    .await
    .expect("a read failure is not waited out");
    assert!(
        matches!(start_identity(&storage), Err(IdentityError::Storage(_))),
        "start-up stops on the error"
    );
}

/// #983, the cold-start window: a restarted voter that wins an election
/// while it still applies entries it had not seen committed leads, but its
/// reads are fenced. The window stays closed until they are served, and
/// logs at most one line per 30 s.
#[tokio::test(start_paused = true)]
async fn a_cold_start_leader_that_applies_its_backlog_waits_for_its_reads() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub.set_leads(true);
    n.stub.set_reads(LAG_FENCED);

    let window =
        EmbeddedIdentityEngine::await_cold_start_window(&storage, Duration::from_secs(120));
    tokio::pin!(window);
    assert!(
        tokio::time::timeout(Duration::from_secs(95), &mut window)
            .await
            .is_err(),
        "a leader whose reads are fenced must not run the start-up reads"
    );
    let lines = n.capture.lines();
    assert!(
        (1..=4).contains(&lines),
        "one line at once, then at most one per 30 s: {}",
        n.capture.text()
    );
    assert!(
        n.capture.text().contains("replication lag"),
        "{}",
        n.capture.text()
    );

    n.stub.set_reads(SERVED);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the leader's reads are served")
        .expect("within the deadline");
    start_identity(&storage).expect("start-up completes");
}

/// The cold-start window keeps its deadline. A leader still fenced at the
/// deadline fails start-up with an error that names the backlog, not a
/// missing leader.
#[tokio::test(start_paused = true)]
async fn a_cold_start_leader_still_fenced_at_the_deadline_names_its_backlog() {
    let n = node();
    let storage = n.storage();
    n.stub.set_leads(true);
    n.stub.set_reads(LAG_FENCED);

    let err = tokio::time::timeout(
        Duration::from_secs(130),
        EmbeddedIdentityEngine::await_cold_start_window(&storage, Duration::from_secs(120)),
    )
    .await
    .expect("the window ends at its deadline")
    .expect_err("a leader fenced throughout does not start");
    let text = err.to_string();
    assert!(
        text.contains("replication lag") && !text.contains("no Raft leader was elected"),
        "{text}"
    );
}

/// The cold-start window, a read error other than the replication-lag
/// fence: a leader goes on, and start-up reports the error.
#[tokio::test(start_paused = true)]
async fn a_cold_start_leader_whose_reads_fail_goes_on_and_start_up_reports_it() {
    let n = node();
    let storage = n.storage();
    n.stub.set_leads(true);
    n.stub.set_reads(FAILING);

    tokio::time::timeout(
        Duration::from_secs(1),
        EmbeddedIdentityEngine::await_cold_start_window(&storage, Duration::from_secs(120)),
    )
    .await
    .expect("a read failure is not waited out")
    .expect("the window opens");
    assert!(
        matches!(start_identity(&storage), Err(IdentityError::Storage(_))),
        "start-up stops on the error"
    );
}
