//! The start-up windows of a cluster node.
//!
//! A node that joins a running cluster (`cluster.join_existing`) waits in
//! its start-up window with no deadline, and logs the command that adds it
//! every 30 s (`cluster-membership-changes` design decision 4). A node that
//! leads while it still applies its log backlog has its reads fenced, so it
//! waits in either window until they are served (#983). A start-up read
//! fenced after the window opened does not end start-up either: the node
//! waits in the window again and reads again (#991).

use super::*;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::identity::StartUpWindow;

use crate::storage::{ClusterUnavailableCause, ScanEntry, StorageDurabilityHandle, StorageError};

/// Reads are served.
const SERVED: u8 = 0;
/// Reads are fenced: the node applies a log backlog (replication lag).
const LAG_FENCED: u8 = 1;
/// Reads fail with an I/O error.
const FAILING: u8 = 2;

/// A cluster node's storage. `leads` says whether it proposes writes
/// itself (the Raft leader); `reads` says how it answers a read, and
/// `row_reads` how the next reads of the system-realm row answer, one entry
/// per read, before `reads` applies to them again. Writes always pass
/// through; `written` records the system-realm keys written through it.
struct NodeStorage {
    inner: Arc<dyn StorageEngine>,
    leads: AtomicBool,
    reads: AtomicU8,
    row_reads: Mutex<VecDeque<u8>>,
    written: Mutex<Vec<Vec<u8>>>,
}

impl NodeStorage {
    fn set_leads(&self, leads: bool) {
        self.leads.store(leads, Ordering::SeqCst);
    }

    fn set_reads(&self, reads: u8) {
        self.reads.store(reads, Ordering::SeqCst);
    }

    /// Queues how the next reads of the system-realm row answer.
    fn script_row_reads(&self, reads: &[u8]) {
        self.row_reads
            .lock()
            .expect("row reads mutex")
            .extend(reads);
    }

    /// How many writes through this node wrote `key` in the system realm.
    fn writes_of(&self, key: &[u8]) -> usize {
        self.written
            .lock()
            .expect("written mutex")
            .iter()
            .filter(|written| written.as_slice() == key)
            .count()
    }

    /// Records the keys of a write, when it writes the system realm.
    fn record<'k>(&self, realm_id: &RealmId, keys: impl IntoIterator<Item = &'k [u8]>) {
        if keys::is_system_realm(realm_id) {
            self.written
                .lock()
                .expect("written mutex")
                .extend(keys.into_iter().map(<[u8]>::to_vec));
        }
    }

    /// The error a read returns now, if any.
    fn read_error(&self) -> Option<StorageError> {
        Self::error_of(self.reads.load(Ordering::SeqCst))
    }

    /// The error a read answered as `reads` returns, if any.
    fn error_of(reads: u8) -> Option<StorageError> {
        match reads {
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
        let system = keys::system_realm_id();
        let scripted = (realm_id == &system && key == keys::encode_realm_id(&system).as_slice())
            .then(|| self.row_reads.lock().expect("row reads mutex").pop_front())
            .flatten();
        scripted
            .map_or_else(|| self.read_error(), Self::error_of)
            .map_or_else(|| self.inner.get(realm_id, key), Err)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.record(realm_id, [key]);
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
        self.record(realm_id, entries.iter().map(|(key, _)| key.as_slice()));
        self.inner.put_batch(realm_id, entries)
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.record(realm_id, puts.iter().map(|(key, _)| key.as_slice()));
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
        row_reads: Mutex::new(VecDeque::new()),
        written: Mutex::new(Vec::new()),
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

/// Whether `err` is the replication-lag fence refusing a read.
fn is_lag_fence(err: &IdentityError) -> bool {
    matches!(
        err,
        IdentityError::Storage(source) if matches!(
            source.downcast_ref::<StorageError>(),
            Some(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::ReplicationLag,
                ..
            })
        )
    )
}

/// #991, as Jepsen found it: a learner that catches up holds the installed
/// start-up set. Its window opens on one served read of the system-realm
/// row, and the identity engine's next read is fenced (replication lag):
/// the backlog grows and shrinks as entries arrive. Start-up exited with
/// code 1. It now waits in the window again and loads once its reads are
/// served. A start-up read after the load waits the same way.
#[tokio::test(start_paused = true)]
async fn a_learner_whose_read_is_fenced_after_its_window_opened_waits_and_loads() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub
        .script_row_reads(&[SERVED, LAG_FENCED, LAG_FENCED, LAG_FENCED]);

    let joined = || true;
    let mut window = StartUpWindow::join(ADD_COMMAND, &joined);
    let engine = tokio::time::timeout(
        Duration::from_secs(10),
        window.run(&storage, || start_identity(&storage)),
    )
    .await
    .expect("start-up loads once the learner's reads are served")
    .expect("a fenced read does not end start-up");
    assert!(
        n.stub.row_reads.lock().expect("row reads mutex").is_empty(),
        "the window and the load read the row through every fenced read"
    );
    assert!(
        n.capture.text().contains("replication lag"),
        "the node says why it waits: {}",
        n.capture.text()
    );

    // The start-up reads after the load (`serve` checks the system realm's
    // MFA policy and `server.default_realm`) wait the same way.
    n.stub.script_row_reads(&[SERVED, LAG_FENCED, LAG_FENCED]);
    let system = keys::system_realm_id();
    let realm = tokio::time::timeout(
        Duration::from_secs(10),
        window.run(&storage, || engine.get_realm(&system)),
    )
    .await
    .expect("the read is served once the fence lifts")
    .expect("a fenced read does not end start-up");
    assert!(realm.is_some(), "the system realm reads back");
    assert!(n.capture.lines() <= 1, "{}", n.capture.text());
}

/// #991, the cold-start window: a restarted follower that is far behind
/// holds the system realm, so its window opens on the first served read,
/// and the identity engine's next read can be fenced. It waits and loads
/// within the start-up window.
#[tokio::test(start_paused = true)]
async fn a_restarted_follower_whose_read_is_fenced_after_its_window_opened_waits_and_loads() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub
        .script_row_reads(&[SERVED, LAG_FENCED, LAG_FENCED, LAG_FENCED]);

    let mut window = StartUpWindow::cold_start(Duration::from_secs(120));
    tokio::time::timeout(
        Duration::from_secs(10),
        window.run(&storage, || start_identity(&storage)),
    )
    .await
    .expect("start-up loads once the follower's reads are served")
    .expect("a fenced read does not end start-up");
}

/// A learner whose reads stay fenced after its window opened waits with no
/// deadline, and logs at most one line per 30 s in all, however often it
/// waits in the window again.
#[tokio::test(start_paused = true)]
async fn a_learner_fenced_for_long_after_its_window_opened_logs_at_most_every_30_s() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub.script_row_reads(&[SERVED]);
    n.stub.set_reads(LAG_FENCED);

    let joined = || true;
    let mut window = StartUpWindow::join(ADD_COMMAND, &joined);
    let start_up = window.run(&storage, || start_identity(&storage));
    tokio::pin!(start_up);
    assert!(
        tokio::time::timeout(Duration::from_secs(95), &mut start_up)
            .await
            .is_err(),
        "a learner whose reads are fenced waits, with no deadline"
    );
    let lines = n.capture.lines();
    assert!(
        (1..=4).contains(&lines),
        "one line at once, then at most one per 30 s (0, 30, 60, 90 s): {}",
        n.capture.text()
    );
    assert!(
        n.capture.text().contains("replication lag"),
        "{}",
        n.capture.text()
    );

    n.stub.set_reads(SERVED);
    tokio::time::timeout(Duration::from_secs(1), &mut start_up)
        .await
        .expect("start-up loads once the reads are served")
        .expect("the engine loads");
}

/// The cold start keeps its deadline: a follower whose reads stay fenced
/// after its window opened waits until 120 s after start-up began, then
/// fails with an error that names its backlog, not a missing leader.
#[tokio::test(start_paused = true)]
async fn a_restarted_follower_fenced_until_the_deadline_names_its_backlog() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub.script_row_reads(&[SERVED]);
    n.stub.set_reads(LAG_FENCED);

    let mut window = StartUpWindow::cold_start(Duration::from_secs(120));
    let start_up = window.run(&storage, || start_identity(&storage));
    tokio::pin!(start_up);
    assert!(
        tokio::time::timeout(Duration::from_secs(110), &mut start_up)
            .await
            .is_err(),
        "the follower waits within the deadline"
    );
    let Err(err) = tokio::time::timeout(Duration::from_secs(20), &mut start_up)
        .await
        .expect("the wait ends at the deadline")
    else {
        panic!("a follower fenced throughout does not start");
    };
    let text = err.to_string();
    assert!(
        text.contains("within the start-up window")
            && text.contains("replication lag")
            && !text.contains("no Raft leader was elected"),
        "{text}"
    );
}

/// Only the replication-lag fence is waited out: another read error after
/// the window opened ends start-up at once.
#[tokio::test(start_paused = true)]
async fn a_read_that_fails_for_another_reason_after_the_window_opened_ends_start_up() {
    let n = node();
    let storage = n.storage();
    run_the_start_up_set(&n.inner);
    n.stub.script_row_reads(&[SERVED, FAILING]);

    let joined = || true;
    let mut window = StartUpWindow::join(ADD_COMMAND, &joined);
    let Err(err) = tokio::time::timeout(
        Duration::from_secs(1),
        window.run(&storage, || start_identity(&storage)),
    )
    .await
    .expect("a read failure is not waited out") else {
        panic!("start-up stops on the error");
    };
    assert!(
        matches!(err, IdentityError::Storage(_)) && !is_lag_fence(&err),
        "{err}"
    );
}

/// A cold-start leader runs the start-up write set. When the fence cuts the
/// set after the global signing key was written, the leader waits in the
/// window and runs the set again: it reads the key back and writes no
/// second one, then writes the system realm once.
#[tokio::test(start_paused = true)]
async fn a_leader_whose_start_up_set_is_cut_by_the_fence_writes_each_row_once() {
    let n = node();
    let storage = n.storage();
    n.stub.set_leads(true);
    // The window reads no set; the constructor's read of the row is fenced.
    n.stub.script_row_reads(&[SERVED, LAG_FENCED, LAG_FENCED]);
    let mut attempts = 0;

    let mut window = StartUpWindow::cold_start(Duration::from_secs(120));
    let engine = tokio::time::timeout(
        Duration::from_secs(10),
        window.run(&storage, || {
            attempts += 1;
            start_identity(&storage)
        }),
    )
    .await
    .expect("the leader loads once its reads are served")
    .expect("a fenced read does not end start-up");
    assert_eq!(attempts, 2, "the fence cut the first run");
    assert_eq!(n.stub.writes_of(&keys::encode_global_signing_key()), 1);
    let system = keys::system_realm_id();
    assert_eq!(n.stub.writes_of(&keys::encode_realm_id(&system)), 1);
    let stored = n
        .inner
        .get(&system, &keys::encode_global_signing_key())
        .expect("read")
        .expect("the global signing key is stored");
    let stored = crate::identity::key_encryption::unwrap_key_strict(&stored, None).expect("plain");
    assert_eq!(
        SigningKey::from_pkcs8(&stored)
            .expect("key")
            .public_key_bytes(),
        engine.signing_key().public_key_bytes(),
        "the engine signs with the stored key"
    );
}

/// The start-up write set runs on the leader only. When the fence cuts it
/// and the node loses the leadership while it waits, the new leader
/// completes the set. The node waits in the window again until the system
/// realm has been applied here, and then writes nothing.
#[tokio::test(start_paused = true)]
async fn a_leader_that_loses_the_leadership_while_it_waits_writes_no_more_of_the_set() {
    let n = node();
    let storage = n.storage();
    n.stub.set_leads(true);
    n.stub.script_row_reads(&[SERVED, LAG_FENCED]);
    let mut attempts = 0;

    let mut window = StartUpWindow::cold_start(Duration::from_secs(120));
    tokio::time::timeout(
        Duration::from_secs(10),
        window.run(&storage, || {
            attempts += 1;
            let outcome = start_identity(&storage);
            if attempts == 1 {
                assert!(
                    outcome.as_ref().err().is_some_and(is_lag_fence),
                    "the fence cut the first run"
                );
                // Another node wins the election and completes the set,
                // which replicates here.
                n.stub.set_leads(false);
                run_the_start_up_set(&n.inner);
            }
            outcome
        }),
    )
    .await
    .expect("the node loads once the set has been applied here")
    .expect("a fenced read does not end start-up");
    assert_eq!(attempts, 2);
    let system = keys::system_realm_id();
    assert_eq!(
        n.stub.writes_of(&keys::encode_realm_id(&system)),
        0,
        "the system realm is the new leader's"
    );
    assert_eq!(
        n.stub.writes_of(&keys::encode_global_signing_key()),
        1,
        "the first run's key, which the new leader read back"
    );
}
