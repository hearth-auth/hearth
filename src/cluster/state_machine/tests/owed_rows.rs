use super::*;
use crate::core::OWED_AUDIT_KEY_PREFIX;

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
