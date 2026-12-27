use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{AuditAction, AuditEngine, AuditQuery, EmbeddedAuditEngine, OwedPayment};
use hearth::cluster::AuditChainWriter;
use hearth::core::{Clock, RealmId, SystemClock, UserId};
use hearth::identity::{
    CleartextPassword, CreateOrganizationRequest, CreateRealmRequest, CreateUserRequest,
    CredentialConfig, EmbeddedIdentityEngine, IdentityConfig, IdentityError, IdentityFacade,
    UpdateUserRequest, UserStatus,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{RetryClass, StorageEngine, StorageError};
use hearth_test_support::cluster_fixture::{blocking, Node, ThreeNodes};
use hearth_test_support::hooked_storage::HookedStorage;
use hearth_test_support::poll;

fn facade_over(node: &Node, storage: &Arc<HookedStorage>) -> IdentityFacade {
    let storage = Arc::clone(storage) as Arc<dyn StorageEngine>;
    let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn RbacEngine>;
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
    )) as Arc<dyn AuditEngine>;
    let config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let engine = Arc::new(
        EmbeddedIdentityEngine::with_rbac(storage, clock, config, rbac, audit).expect("engine"),
    );
    node.cluster.set_replicated_write_observer(
        &(Arc::clone(&engine) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>),
    );
    IdentityFacade::from(engine)
}

fn cut_off_after_the_next_write(cluster: &ThreeNodes, node: &Node, storage: &HookedStorage) {
    let peers: Vec<_> = cluster
        .nodes
        .iter()
        .filter(|n| n.id != node.id)
        .map(|n| (n.id, Arc::clone(&n.faults)))
        .collect();
    let (id, faults, reads) = (node.id, Arc::clone(&node.faults), Arc::clone(&node.storage));
    storage.after_next_write("", move || {
        for (peer, peer_faults) in peers {
            faults.isolate(peer);
            peer_faults.isolate(id);
        }
        poll::blocking::eventually(Duration::from_secs(20), || match reads.serves_reads() {
            Err(_) => Ok(()),
            Ok(()) => Err("the node still serves reads"),
        });
    });
}

async fn new_user(identity: &IdentityFacade, realm: &RealmId, email: &str) -> UserId {
    let user = CreateUserRequest {
        email: email.to_string(),
        display_name: "User".to_string(),
        ..CreateUserRequest::default()
    };
    let user = identity.create_user(realm, &user).await.expect("user");
    let password = CleartextPassword::from_string("correct horse battery".to_string());
    identity
        .set_password(realm, user.id(), password)
        .await
        .expect("password");
    let generation = identity.access_generation(realm, user.id());
    identity
        .start_session(
            realm,
            user.id(),
            generation.expect("access generation"),
            &hearth::identity::SessionContext::default(),
        )
        .await
        .expect("session");
    user.id().clone()
}

async fn call(
    name: &str,
    identity: &IdentityFacade,
    realm: &RealmId,
    user: &UserId,
) -> Result<(), IdentityError> {
    let update = UpdateUserRequest::default();
    match name {
        "change the address" => {
            let update = UpdateUserRequest {
                email: Some("changed@example.com".to_string()),
                ..update
            };
            identity.update_user(realm, user, &update).await.map(drop)
        }
        "disable the user" => {
            let update = UpdateUserRequest {
                status: Some(UserStatus::Disabled),
                ..update
            };
            identity.update_user(realm, user, &update).await.map(drop)
        }
        "delete the user" => identity.delete_user(realm, user).await,
        "create an organization" => {
            let org = CreateOrganizationRequest {
                name: "Org".to_string(),
                slug: "org".to_string(),
                ..CreateOrganizationRequest::default()
            };
            identity.create_organization(realm, &org).await.map(drop)
        }
        "revoke all sessions" => identity
            .revoke_all_user_sessions(realm, user, None)
            .await
            .map(drop),
        other => panic!("no call {other}"),
    }
}

fn class(answer: &Result<(), IdentityError>) -> Option<RetryClass> {
    match answer {
        Err(IdentityError::Storage(e)) => StorageError::retry_class_of(&**e),
        _ => None,
    }
}

struct CutOff {
    cluster: ThreeNodes,
    storage: Arc<HookedStorage>,
    identity: IdentityFacade,
    realm: RealmId,
}

impl CutOff {
    async fn start() -> Self {
        let cluster = ThreeNodes::start_with_read_lag_threshold(1_500).await;
        let node = cluster.leader();
        let storage = Arc::new(HookedStorage::new(Arc::clone(&node.storage)));
        let identity = facade_over(node, &storage);
        let realm = CreateRealmRequest {
            name: "honest".to_string(),
            config: None,
        };
        let realm = identity.create_realm(&realm).await.expect("realm");
        Self {
            realm: realm.id().clone(),
            cluster,
            storage,
            identity,
        }
    }

    async fn class_of_answers(&self, calls: &[&str]) -> Vec<Option<RetryClass>> {
        let node = self.cluster.leader();
        let mut classes = Vec::new();
        for (i, name) in calls.iter().enumerate() {
            let email = format!("u{i}@example.com");
            let user = new_user(&self.identity, &self.realm, &email).await;
            cut_off_after_the_next_write(&self.cluster, node, &self.storage);
            let answer = call(name, &self.identity, &self.realm, &user).await;
            self.storage.assert_hook_ran();
            self.cluster.heal();
            poll::eventually(Duration::from_secs(20), async || {
                node.storage.serves_reads().map_err(|e| e.to_string())
            })
            .await;
            classes.push(class(&answer));
        }
        classes
    }

    async fn assert_the_owed_event_arrives(&self, action: &AuditAction) {
        let on_every_node = self.cluster.nodes.iter().map(|node| {
            let audit = Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&node.storage),
                Arc::new(SystemClock),
            ));
            node.cluster
                .set_audit_chain_writer(&(Arc::clone(&audit) as Arc<dyn AuditChainWriter>));
            (node.id, audit)
        });
        let audits: BTreeMap<_, _> = on_every_node.collect();
        let audit = Arc::clone(&audits[&self.cluster.leader_id]);
        let count = async || {
            let (audit, realm) = (Arc::clone(&audit), self.realm.clone());
            let events = blocking(move || audit.query(&AuditQuery::for_realm(realm))).await;
            let events = events.expect("the events of the realm");
            events.iter().filter(|e| e.action == *action).count()
        };
        assert_eq!(
            count().await,
            0,
            "the event was not written with the change"
        );
        poll::eventually(Duration::from_secs(20), async || {
            let audit = Arc::clone(&audit);
            let payment = blocking(move || audit.pay_owed(&|| false, &mut |_| ())).await;
            match payment {
                Ok(OwedPayment { paid: 1, left: 0 }) => Ok(()),
                other => Err(format!("{other:?}")),
            }
        })
        .await;
        assert_eq!(count().await, 1);
    }

    async fn assert_only_a_later_change_arrives(&self, refused: &UserId, control: &UserId) {
        poll::eventually(Duration::from_secs(20), async || {
            call("disable the user", &self.identity, &self.realm, control).await
        })
        .await;
        for node in &self.cluster.nodes {
            let storage = Arc::new(HookedStorage::new(Arc::clone(&node.storage)));
            let identity = facade_over(node, &storage);
            let status = |user| {
                let user = identity.get_user(&self.realm, user)?;
                Ok::<_, IdentityError>(user.map(|user| user.status()))
            };
            poll::eventually(Duration::from_secs(20), async || match status(control) {
                Ok(Some(UserStatus::Disabled)) => Ok(()),
                other => Err(format!(
                    "the later change is not on node {}: {other:?}",
                    node.id
                )),
            })
            .await;
            assert_eq!(
                status(refused).expect("read"),
                Some(UserStatus::Active),
                "node {} has the change that was answered \"nothing was written\"",
                node.id
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_user_change_cut_off_after_its_first_write_has_an_unknown_outcome() {
    let test = CutOff::start().await;
    let classes = test
        .class_of_answers(&["change the address", "disable the user"])
        .await;
    assert_eq!(classes, [Some(RetryClass::OutcomeUnknown); 2]);
    test.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_removal_cut_off_after_its_first_write_has_an_unknown_outcome() {
    let test = CutOff::start().await;
    let classes = test
        .class_of_answers(&["delete the user", "revoke all sessions"])
        .await;
    assert_eq!(classes, [Some(RetryClass::OutcomeUnknown); 2]);
    test.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_call_that_wrote_nothing_is_unavailable_and_one_that_is_done_succeeds() {
    let test = CutOff::start().await;
    assert_eq!(
        test.class_of_answers(&["create an organization"]).await,
        [None],
        "only the audit event is late"
    );
    test.assert_the_owed_event_arrives(&AuditAction::OrgCreated)
        .await;
    let user = new_user(&test.identity, &test.realm, "last@example.com").await;
    let control = new_user(&test.identity, &test.realm, "control@example.com").await;
    cut_off_after_the_next_write(&test.cluster, test.cluster.leader(), &test.storage);
    test.storage
        .put(&test.realm, b"row", b"v")
        .expect("the write that cuts the node off");
    let answer = call("disable the user", &test.identity, &test.realm, &user).await;
    assert_eq!(class(&answer), Some(RetryClass::Unavailable), "{answer:?}");

    test.cluster.heal();
    test.assert_only_a_later_change_arrives(&user, &control)
        .await;
    test.cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_write_that_a_new_leader_cut_off_has_an_unknown_outcome() {
    let cluster = ThreeNodes::start().await;
    let old = cluster.leader();
    let others: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();
    let realm = RealmId::generate();
    cluster.partition(&[old.id], &others);

    let storage = Arc::clone(&old.storage);
    let write = tokio::task::spawn_blocking(move || storage.put(&realm, b"row", b"old"));
    let successor = cluster.node(others[0]);
    poll::eventually(Duration::from_secs(8), async || {
        let leader = successor
            .cluster
            .raft_metrics()
            .and_then(|m| m.current_leader);
        match leader {
            Some(leader) if leader != old.id => Ok(()),
            other => Err(format!("no new leader yet: {other:?}")),
        }
    })
    .await;
    cluster.heal();

    let answer = write.await.expect("join");
    assert_eq!(
        answer.as_ref().err().and_then(StorageError::retry_class),
        Some(RetryClass::OutcomeUnknown),
        "the old leader had the write in its log: {answer:?}"
    );
    cluster.shutdown();
}
