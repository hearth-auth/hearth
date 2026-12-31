use super::*;
use crate::core::{encode_realm_id, OWED_AUDIT_KEY_PREFIX};

#[tokio::test]
async fn an_owed_audit_event_stays_on_its_node_through_a_snapshot() {
    let dir = tempdir().unwrap();
    let system = RealmId::system();
    let owed = |node: &str| [OWED_AUDIT_KEY_PREFIX, node.as_bytes()].concat();
    let mut sm = open_sm(&dir.path().join("a"));
    let mut sm_b = open_sm(&dir.path().join("b"));
    for (node, sm) in [("a", &sm), ("b", &sm_b)] {
        sm.engine.put(&system, &owed(node), b"event").unwrap();
        sm.engine.put(&system, b"stale", b"1").unwrap();
    }
    sm.engine.delete(&system, b"stale").unwrap();
    sm.apply([make_put_entry(
        1,
        system.clone(),
        b"zz".to_vec(),
        b"v".to_vec(),
    )])
    .await
    .unwrap();
    let mut builder = sm.get_snapshot_builder().await;
    let snap = builder.build_snapshot().await.unwrap();

    install(&mut sm_b, snap).await.unwrap();
    assert_eq!(keys_of(&sm_b, &system), [owed("b"), b"zz".to_vec()]);
}

const FAILED_LOGINS: &[u8] = b"rl:user:u1";
const PROMPT_NONE: &[u8] = b"rl:prompt_none:u1";

async fn snapshot_of_a_leader_that_counted(
    dir: &std::path::Path,
    count: &[u8],
    realms: &[&RealmId],
) -> Snapshot<HearthRaftConfig> {
    let mut sm = open_sm(dir);
    let mut entries = Vec::new();
    for realm in realms {
        sm.engine.put(realm, FAILED_LOGINS, count).unwrap();
        for (realm, key) in [
            (RealmId::system(), encode_realm_id(realm)),
            ((*realm).clone(), PROMPT_NONE.to_vec()),
        ] {
            let index = entries.len() as u64 + 1;
            entries.push(make_put_entry(index, realm, key, b"replicated".to_vec()));
        }
    }
    sm.apply(entries).await.unwrap();
    let mut builder = sm.get_snapshot_builder().await;
    builder.build_snapshot().await.unwrap()
}

#[tokio::test]
async fn an_install_keeps_the_failed_logins_this_node_counted() {
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let snap =
        snapshot_of_a_leader_that_counted(&dir.path().join("a"), b"leader: 5", &[&realm]).await;
    let mut follower = open_sm(&dir.path().join("b"));
    let own = b"follower: 3".to_vec();
    follower.engine.put(&realm, FAILED_LOGINS, &own).unwrap();
    follower.engine.put(&realm, PROMPT_NONE, b"old").unwrap();

    install(&mut follower, snap).await.unwrap();

    let read = |key| follower.engine.get(&realm, key).unwrap();
    assert_eq!(read(FAILED_LOGINS), Some(own));
    assert_eq!(read(PROMPT_NONE), Some(b"replicated".to_vec()));
}

#[tokio::test]
async fn an_install_does_not_bring_the_failed_logins_of_the_leader() {
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let snap =
        snapshot_of_a_leader_that_counted(&dir.path().join("a"), b"leader: 5", &[&realm]).await;
    let mut follower = open_sm(&dir.path().join("b"));
    install(&mut follower, snap).await.unwrap();
    assert_eq!(follower.engine.get(&realm, FAILED_LOGINS).unwrap(), None);
}

#[tokio::test]
async fn an_install_removes_the_failed_logins_of_a_deleted_realm() {
    let dir = tempdir().unwrap();
    let (kept, deleted) = (make_realm(), make_realm());
    let snap =
        snapshot_of_a_leader_that_counted(&dir.path().join("a"), b"leader: 5", &[&kept]).await;
    let mut follower = open_sm(&dir.path().join("b"));
    for key in [FAILED_LOGINS, b"usr:id:u1"] {
        follower.engine.put(&deleted, key, b"1").unwrap();
    }
    install(&mut follower, snap).await.unwrap();
    assert_eq!(keys_of(&follower, &deleted), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn a_snapshot_holds_no_row_of_one_node_and_an_install_takes_none() {
    use tokio::io::AsyncWriteExt;
    let dir = tempdir().unwrap();
    let realm = make_realm();
    let mut snap =
        snapshot_of_a_leader_that_counted(&dir.path().join("a"), b"leader: 5", &[&realm]).await;
    let rows = snapshot_rows(&mut snap.snapshot).await;
    assert!(rows.iter().any(|(_, key, _)| key == PROMPT_NONE));
    assert!(rows.iter().all(|(_, key, _)| key != FAILED_LOGINS));

    let mut with_a_local_row = StreamWriter::new(Vec::new(), &snap.meta).unwrap();
    with_a_local_row.begin_realm(&realm).unwrap();
    for key in [PROMPT_NONE, FAILED_LOGINS] {
        with_a_local_row.row(key, b"of the leader").unwrap();
    }
    let mut follower = open_sm(&dir.path().join("b"));
    let mut received = follower.begin_receiving_snapshot().await.unwrap();
    let bytes = with_a_local_row.finish().unwrap();
    received.write_all(&bytes).await.unwrap();
    received.shutdown().await.unwrap();
    follower
        .install_snapshot(&snap.meta, received)
        .await
        .unwrap();
    assert_eq!(keys_of(&follower, &realm), [PROMPT_NONE.to_vec()]);
}
