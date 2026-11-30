//! A node that joins a running cluster (`cluster.join_existing`) waits in
//! its start-up window with no deadline, and logs the command that adds it
//! every 30 s (`cluster-membership-changes` design decision 4).

use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::storage::{ScanEntry, StorageDurabilityHandle, StorageError};

/// Storage that proposes no write, as on a learner: the window opens only
/// once the system-realm row has replicated here. Every call passes
/// through.
struct LearnerStorage {
    inner: Arc<dyn StorageEngine>,
}

impl StorageEngine for LearnerStorage {
    fn accepts_writes(&self) -> bool {
        false
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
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
        self.inner.scan(realm_id, start, end)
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
        self.inner.list_realms()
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

/// A tracing subscriber that writes into a [`Capture`], and an empty
/// store behind [`LearnerStorage`].
fn learner() -> (
    Capture,
    tracing::subscriber::DefaultGuard,
    tempfile::TempDir,
    Arc<dyn StorageEngine>,
    Arc<dyn StorageEngine>,
) {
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
    let storage = Arc::new(LearnerStorage {
        inner: Arc::clone(&inner),
    }) as Arc<dyn StorageEngine>;
    (capture, guard, dir, inner, storage)
}

/// Writes the system-realm row into `store`, as replication or a copied
/// store would.
fn hold_the_system_realm(store: &Arc<dyn StorageEngine>) {
    let system = keys::system_realm_id();
    store
        .put(&system, &keys::encode_realm_id(&system), b"replicated")
        .expect("put");
}

/// Design decision 4: a joining node waits past the 120 s start-up deadline
/// of a cold cluster, logging the command that adds it at once and then
/// every 30 s until it is added. Once added it stops logging the command,
/// and goes on once the system realm has replicated to it.
#[tokio::test(start_paused = true)]
async fn a_joining_node_waits_with_no_deadline_and_logs_the_add_command() {
    let (capture, _guard, _dir, inner, storage) = learner();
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
        capture.text().matches(ADD_COMMAND).count(),
        5,
        "logged at 0, 30, 60, 90 and 120 s: {}",
        capture.text()
    );

    added.store(true, Ordering::Release);
    assert!(
        tokio::time::timeout(Duration::from_secs(60), &mut window)
            .await
            .is_err(),
        "added, the node still waits for the system realm"
    );
    assert_eq!(
        capture.text().matches(ADD_COMMAND).count(),
        5,
        "an added node no longer logs the add command: {}",
        capture.text()
    );

    hold_the_system_realm(&inner);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the system realm has replicated");
}

/// A joining node started on a copy of the seeded store the members started
/// from holds the system realm before it is added. No leader takes its start-up writes until it
/// is, so the window stays closed until then.
#[tokio::test(start_paused = true)]
async fn a_joining_node_on_a_copied_store_waits_until_it_is_added() {
    let (capture, _guard, _dir, inner, storage) = learner();
    hold_the_system_realm(&inner);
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
    assert_eq!(capture.text().matches(ADD_COMMAND).count(), 5);

    added.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(1), &mut window)
        .await
        .expect("the window opens once the node is added");
}
