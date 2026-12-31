use hearth_test_support::cluster_fixture;
use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cluster_fixture::{
    blocking, counter, realm, wait_converged, wait_for_leader, Node, ThreeNodes,
};
use hearth::audit::{AuditAction, AuditEngine, AuditQuery, CreateAuditEvent, EmbeddedAuditEngine};
use hearth::cluster::peer_identity::{FirstStart, PeerStanding};
use hearth::cluster::{
    AuditChainWriter, ClusterEngine, ClusterId, EntryPiece, FollowerStamp, ForwardDeadline,
    IncomingRpcDispatch, LeaderRpcAnswer, NodeInfo, StoreDigest,
};
use hearth::core::{Clock, FakeClock, RealmId, Timestamp, UserId};
use hearth::identity::prelude::*;
use hearth::identity::{
    CleartextPassword, CreateRealmRequest, CreateUserRequest, CredentialConfig,
    EmbeddedIdentityEngine, IdentityConfig, RealmConfig, SessionContext,
};
use hearth::metrics::ForwardedWriteOutcomeLabel;
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::Precondition;

fn forwarded(outcome: ForwardedWriteOutcomeLabel) -> u64 {
    hearth::metrics::metrics().forwarded_writes(outcome)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn conditional_batches_from_every_node_lose_no_update() {
    const PER_NODE: u64 = 20;
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let writers: Vec<_> = cluster
        .nodes
        .iter()
        .map(|node| {
            let (storage, realm) = (Arc::clone(&node.storage), realm.clone());
            tokio::task::spawn_blocking(move || {
                let mut written = 0;
                while written < PER_NODE {
                    let seen = storage.get(&realm, b"row").expect("get");
                    let next = seen.as_ref().map_or(0, |v| counter(Some(v.clone()))) + 1;
                    let won = storage
                        .write_batch_if(
                            &realm,
                            &[Precondition {
                                key: b"row".to_vec(),
                                expected: seen,
                            }],
                            &[
                                (b"row".to_vec(), next.to_le_bytes().to_vec()),
                                (format!("won:{next:04}").into_bytes(), Vec::new()),
                            ],
                            &[format!("won:{:04}", next - 1).into_bytes()],
                        )
                        .expect("write_batch_if");
                    written += u64::from(won);
                }
            })
        })
        .collect();
    for writer in writers {
        writer.await.expect("writer");
    }

    let engines: Vec<_> = cluster
        .nodes
        .iter()
        .map(|node| Arc::clone(&node.cluster))
        .collect();
    wait_converged(&engines, Duration::from_secs(30)).await;
    let total = PER_NODE * cluster.nodes.len() as u64;
    for node in &cluster.nodes {
        let (storage, r) = (Arc::clone(&node.storage), realm.clone());
        let (row, marks) = blocking(move || {
            (
                storage.get(&r, b"row").expect("get"),
                storage.scan_keys(&r, b"won:", b"won;").expect("scan"),
            )
        })
        .await;
        assert_eq!(counter(row), total, "node {} lost an update", node.id);
        assert_eq!(
            marks,
            vec![format!("won:{total:04}").into_bytes()],
            "node {}: the puts and deletes of one batch apply together",
            node.id
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_write_primitive_sent_to_a_follower_succeeds_and_reads_back_there() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let followers = cluster.followers();
    let (a, b) = (followers[0], followers[1]);

    let committed_before = forwarded(ForwardedWriteOutcomeLabel::Committed);
    for (n, follower) in [a, b].into_iter().enumerate() {
        let storage = Arc::clone(&follower.storage);
        let r = realm.clone();
        let key = format!("put:{n}").into_bytes();
        let (put, read) = blocking(move || {
            let put = storage.put(&r, &key, b"v");
            (put, storage.get(&r, &key))
        })
        .await;
        put.unwrap_or_else(|e| panic!("node {} (a follower) refused a put: {e}", follower.id));
        assert_eq!(
            read.unwrap(),
            Some(b"v".to_vec()),
            "node {} acknowledged a put it cannot read back",
            follower.id
        );
    }

    let (sa, sb) = (Arc::clone(&a.storage), Arc::clone(&b.storage));
    let r = realm.clone();
    let (first, read, second) = blocking(move || {
        let first = sa.put_if_absent(&r, b"claim", b"a");
        let read = sa.get(&r, b"claim");
        let second = sb.put_if_absent(&r, b"claim", b"b");
        (first, read, second)
    })
    .await;
    assert!(first.unwrap(), "the first claim of an absent key must win");
    assert_eq!(read.unwrap(), Some(b"a".to_vec()));
    assert!(
        !second.unwrap(),
        "a claim of a key another follower holds must lose, not overwrite it"
    );

    let (sa, sb) = (Arc::clone(&a.storage), Arc::clone(&b.storage));
    let r = realm.clone();
    let (one, two, read_b) = blocking(move || {
        let one = sa.increment_u64(&r, b"ctr").unwrap();
        let two = sb.increment_u64(&r, b"ctr").unwrap();
        (one, two, sb.get(&r, b"ctr").unwrap())
    })
    .await;
    assert_eq!((one, two), (1, 2));
    assert_eq!(
        counter(read_b),
        2,
        "the incrementing follower reads its own increment"
    );

    let sa = Arc::clone(&a.storage);
    let r = realm.clone();
    let (batch, gone) = blocking(move || {
        sa.put_batch(
            &r,
            &[
                (b"b1".to_vec(), b"1".to_vec()),
                (b"b2".to_vec(), b"2".to_vec()),
            ],
        )
        .unwrap();
        sa.write_batch(&r, &[(b"b3".to_vec(), b"3".to_vec())], &[b"b1".to_vec()])
            .unwrap();
        sa.delete(&r, b"put:0").unwrap();
        (
            [b"b1".as_slice(), b"b2", b"b3"].map(|k| sa.get(&r, k).unwrap()),
            sa.get(&r, b"put:0").unwrap(),
        )
    })
    .await;
    assert_eq!(batch, [None, Some(b"2".to_vec()), Some(b"3".to_vec())]);
    assert_eq!(
        gone, None,
        "a forwarded delete must be visible on the follower at once"
    );
    assert_eq!(
        forwarded(ForwardedWriteOutcomeLabel::Committed) - committed_before,
        9,
        "hearth_cluster_forwarded_writes_total{{outcome=\"committed\"}} must count each \
         forwarded write once"
    );

    assert_replicated_everywhere(&cluster, &realm).await;

    cluster.shutdown();
}

async fn assert_replicated_everywhere(cluster: &ThreeNodes, realm: &RealmId) {
    cluster.converge().await;
    for node in &cluster.nodes {
        let s = Arc::clone(&node.storage);
        let r = realm.clone();
        let got = blocking(move || {
            (
                s.get(&r, b"put:1").unwrap(),
                s.get(&r, b"claim").unwrap(),
                s.get(&r, b"ctr").unwrap(),
                s.get(&r, b"b3").unwrap(),
                s.get(&r, b"put:0").unwrap(),
            )
        })
        .await;
        assert_eq!(got.0, Some(b"v".to_vec()), "node {}", node.id);
        assert_eq!(got.1, Some(b"a".to_vec()), "node {}", node.id);
        assert_eq!(counter(got.2), 2, "node {}", node.id);
        assert_eq!(got.3, Some(b"3".to_vec()), "node {}", node.id);
        assert_eq!(got.4, None, "node {}", node.id);
    }
}

fn identity_over(node: &Node, clock: &Arc<FakeClock>) -> Arc<EmbeddedIdentityEngine> {
    let clock_dyn = Arc::clone(clock) as Arc<dyn Clock>;
    let rbac = Arc::new(EmbeddedRbacEngine::new(
        Arc::clone(&node.storage),
        Arc::clone(&clock_dyn),
    ));
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&node.storage),
        Arc::clone(&clock_dyn),
    )) as Arc<dyn AuditEngine>;
    let identity = Arc::new(
        EmbeddedIdentityEngine::with_rbac(
            Arc::clone(&node.storage),
            clock_dyn,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            rbac as Arc<dyn RbacEngine>,
            audit,
        )
        .unwrap(),
    );
    node.cluster.set_replicated_write_observer(
        &(Arc::clone(&identity) as Arc<dyn hearth::cluster::ReplicatedWriteObserver>),
    );
    identity
}

const REDIRECT: &str = "https://app.example.com/cb";

fn pkce_challenge() -> String {
    use base64::Engine as _;
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        b"forwarding-verifier-0123456789abcdefghijklmn",
    );
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

fn push_par_on(identity: &EmbeddedIdentityEngine, realm_id: &RealmId, node_id: u64) -> String {
    let client = identity
        .register_client(
            realm_id,
            &hearth::identity::RegisterClientRequest {
                client_name: "forwarded".to_string(),
                redirect_uris: vec![REDIRECT.to_string()],
                grant_types: vec!["authorization_code".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .unwrap()
        .client_id()
        .clone();
    let pushed = identity
        .push_authorization_request(
            realm_id,
            &hearth::identity::PushedAuthorizationRequest {
                dpop_jkt: None,
                organization: None,
                client_id: client,
                redirect_uri: REDIRECT.to_string(),
                scope: "openid".to_string(),
                state: "st".to_string(),
                resource: None,
                response_type: "code".to_string(),
                code_challenge: Some(pkce_challenge()),
                code_challenge_method: Some(hearth::identity::CodeChallengeMethod::S256),
                nonce: None,
                request: None,
                response_mode: None,
                prompt: None,
                max_age: None,
                id_token_hint: None,
                login_hint: None,
            },
        )
        .unwrap_or_else(|e| panic!("node {node_id} refused a PAR push: {e:?}"));
    pushed.request_uri
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_login_and_a_single_use_claim_served_by_a_follower_succeed() {
    let cluster = ThreeNodes::start().await;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    )));

    let leader = identity_over(cluster.leader(), &clock);
    cluster.converge().await;
    let followers = cluster.followers();
    let (fa, fb) = (followers[0], followers[1]);
    let on_a = identity_over(fa, &clock);
    let on_b = identity_over(fb, &clock);

    let realm = leader
        .create_realm(&CreateRealmRequest {
            name: "forwarding".to_string(),
            config: Some(RealmConfig::default()),
        })
        .unwrap();
    let realm_id = realm.id().clone();
    cluster.converge().await;

    let user = on_a
        .create_user(
            &realm_id,
            &CreateUserRequest {
                email: "login@forwarding.test".to_string(),
                display_name: "Login".to_string(),
                first_name: String::new(),
                last_name: String::new(),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("node {} (a follower) refused create_user: {e:?}", fa.id));
    let user_id: UserId = user.id().clone();
    let password = CleartextPassword::new(b"correct-horse-battery-staple".to_vec());
    on_a.set_password(&realm_id, &user_id, &password)
        .unwrap_or_else(|e| panic!("node {} refused set_password: {e:?}", fa.id));

    assert!(on_a
        .verify_password(&realm_id, &user_id, &password)
        .unwrap());
    let session = on_a
        .create_session(&realm_id, &user_id, &SessionContext::default())
        .unwrap_or_else(|e| panic!("node {} refused the login's session write: {e:?}", fa.id));
    let pair = on_a
        .issue_tokens(&realm_id, &user_id, session.id())
        .unwrap_or_else(|e| panic!("node {} refused token issuance: {e:?}", fa.id));
    let claims = on_a
        .validate_token(&realm_id, pair.access_token())
        .unwrap_or_else(|e| {
            panic!(
                "node {} issued a token it cannot validate at once: {e:?}",
                fa.id
            )
        });
    assert!(
        claims.sub.ends_with(&user_id.as_uuid().to_string()),
        "the token names {} instead of the user who logged in",
        claims.sub
    );

    cluster.converge().await;
    on_b.validate_token(&realm_id, pair.access_token())
        .unwrap_or_else(|e| panic!("node {} rejected the follower's token: {e:?}", fb.id));
    leader
        .validate_token(&realm_id, pair.access_token())
        .unwrap_or_else(|e| panic!("the leader rejected the follower's token: {e:?}"));

    let request_uri = push_par_on(&on_a, &realm_id, fa.id);
    on_a.consume_par(&realm_id, &request_uri)
        .unwrap_or_else(|e| {
            panic!(
                "node {} could not spend a request_uri it just issued: {e:?}",
                fa.id
            )
        });
    cluster.converge().await;
    assert!(
        on_b.consume_par(&realm_id, &request_uri).is_err(),
        "a spent request_uri was redeemed again on node {}",
        fb.id
    );
    assert!(
        leader.consume_par(&realm_id, &request_uri).is_err(),
        "a spent request_uri was redeemed again on the leader"
    );

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_enqueued_batch_is_a_raft_proposal_on_the_leader_and_on_a_follower() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader_id = cluster.leader_id;
    let follower = cluster.followers()[0];
    let committed_before = forwarded(ForwardedWriteOutcomeLabel::Committed);

    let s = Arc::clone(&follower.storage);
    let r = realm.clone();
    let (read_before_wait, durable) = blocking(move || {
        let handle = s
            .enqueue_batch(
                &r,
                &[
                    (b"f1".to_vec(), b"1".to_vec()),
                    (b"f2".to_vec(), b"2".to_vec()),
                ],
            )
            .expect("a follower's enqueue_batch is forwarded and committed");
        let read = [b"f1".as_slice(), b"f2"].map(|k| s.get(&r, k).unwrap());
        (read, s.await_batch_durable(handle))
    })
    .await;
    durable.expect("a cluster-mode durability handle has nothing left to wait for");
    assert_eq!(
        read_before_wait,
        [Some(b"1".to_vec()), Some(b"2".to_vec())],
        "node {}: a committed batch must be readable on the follower before the durability \
         wait",
        follower.id
    );
    assert_eq!(
        follower.faults.forwards_sent(leader_id),
        1,
        "node {}: a follower's enqueue_batch must be forwarded to the leader exactly once",
        follower.id
    );
    assert_eq!(
        forwarded(ForwardedWriteOutcomeLabel::Committed) - committed_before,
        1,
        "the forwarded batch must commit as one Raft entry"
    );

    let s = Arc::clone(&cluster.leader().storage);
    let r = realm.clone();
    blocking(move || {
        let handle = s
            .enqueue_batch(&r, &[(b"l1".to_vec(), b"3".to_vec())])
            .expect("the leader's enqueue_batch is proposed");
        s.await_batch_durable(handle)
    })
    .await
    .expect("durable");

    cluster.converge().await;
    for node in &cluster.nodes {
        let s = Arc::clone(&node.storage);
        let r = realm.clone();
        let got =
            blocking(move || [b"f1".as_slice(), b"f2", b"l1"].map(|k| s.get(&r, k).unwrap())).await;
        assert_eq!(
            got,
            [
                Some(b"1".to_vec()),
                Some(b"2".to_vec()),
                Some(b"3".to_vec())
            ],
            "node {}: an enqueued batch did not replicate",
            node.id
        );
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_audit_event_appended_on_a_follower_replicates_and_verifies_everywhere() {
    let cluster = ThreeNodes::start().await;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(
        1_700_000_000_000_000,
    ))) as Arc<dyn Clock>;
    let audit_on = |node: &Node| {
        Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&node.storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>
    };
    let realm = realm();
    let follower = cluster.followers()[0];
    let on_leader: Arc<dyn AuditChainWriter> = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&cluster.leader().storage),
        Arc::clone(&clock),
    ));
    cluster.leader().cluster.set_audit_chain_writer(&on_leader);

    let audit = audit_on(follower);
    let request = CreateAuditEvent {
        realm_id: realm.clone(),
        actor: "issue-451".to_string(),
        action: AuditAction::UserCreated,
        resource_type: "user".to_string(),
        resource_id: "u-451".to_string(),
        metadata: None,
    };
    let appended = blocking(move || audit.append(&request))
        .await
        .unwrap_or_else(|e| {
            panic!(
                "node {} (a follower) refused an audit append: {e}",
                follower.id
            )
        });

    cluster.converge().await;
    for node in &cluster.nodes {
        let audit = audit_on(node);
        let r = realm.clone();
        let (events, verified) = blocking(move || {
            let events = audit
                .query(&AuditQuery {
                    realm_id: r.clone(),
                    start_time: None,
                    end_time: None,
                    actor: None,
                    action: None,
                    limit: None,
                    agent_id: None,
                    tool: None,
                })
                .unwrap();
            (events, audit.verify_integrity(&r, None, None).unwrap())
        })
        .await;
        assert_eq!(
            events.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
            vec![appended.id.clone()],
            "node {}: the follower's audit event did not replicate",
            node.id
        );
        assert!(
            verified,
            "node {}: the realm's audit chain does not verify",
            node.id
        );
    }

    cluster.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_forwarded_write_whose_reply_is_lost_is_applied_once_and_never_retried() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let leader_id = cluster.leader_id;
    let follower = cluster.followers()[0];
    follower.faults.lose_forward_replies(leader_id);
    let unknown_before = forwarded(ForwardedWriteOutcomeLabel::OutcomeUnknown);

    let s = Arc::clone(&follower.storage);
    let r = realm.clone();
    let (inc, claim) = blocking(move || {
        (
            s.increment_u64(&r, b"ctr"),
            s.put_if_absent(&r, b"claim", b"mine"),
        )
    })
    .await;
    let inc = inc.expect_err("the reply was lost: the increment's outcome is unknown");
    assert_eq!(
        forwarded(ForwardedWriteOutcomeLabel::OutcomeUnknown) - unknown_before,
        2,
        "both lost replies must be counted as outcome_unknown"
    );
    let claim = claim.expect_err("the reply was lost: the claim's outcome is unknown");
    for err in [&inc, &claim] {
        assert_eq!(
            err.retry_class(),
            Some(hearth::storage::RetryClass::OutcomeUnknown),
            "a lost reply must surface as a structured outcome-unknown error: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("outcome is unknown") && !hearth::cluster::is_not_leader(err),
            "a lost reply must read as an unknown outcome, not a refusal: {msg}"
        );
    }
    assert_eq!(
        follower.faults.forwards_sent(leader_id),
        2,
        "each write was forwarded more than once: a retry after an unknown outcome can apply \
         a conditional write twice"
    );

    follower.faults.heal_all();
    cluster.converge().await;
    for node in &cluster.nodes {
        let s = Arc::clone(&node.storage);
        let r = realm.clone();
        let (ctr, claim) =
            blocking(move || (s.get(&r, b"ctr").unwrap(), s.get(&r, b"claim").unwrap())).await;
        assert_eq!(
            counter(ctr),
            1,
            "node {}: the increment applied twice",
            node.id
        );
        assert_eq!(claim, Some(b"mine".to_vec()), "node {}", node.id);
    }

    cluster.shutdown();
}

type Claims = Vec<(Vec<u8>, Result<bool, String>)>;
type Incs = Vec<Result<u64, String>>;

async fn assert_applied_at_most_once(
    cluster: &ThreeNodes,
    survivor_ids: &[u64],
    realm: &RealmId,
    claims: &Claims,
    incs: &Incs,
) {
    let lost_claims: Vec<_> = claims.iter().filter(|(_, r)| *r == Ok(false)).collect();
    assert!(
        lost_claims.is_empty(),
        "a claim of a key nobody else writes answered `false` — the write was applied twice: \
         {lost_claims:?}"
    );
    let won: BTreeSet<Vec<u8>> = claims
        .iter()
        .filter(|(_, r)| *r == Ok(true))
        .map(|(k, _)| k.clone())
        .collect();
    let values: Vec<u64> = incs
        .iter()
        .filter_map(|r| r.as_ref().ok().copied())
        .collect();
    let distinct: BTreeSet<u64> = values.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        values.len(),
        "two increments returned the same value"
    );
    let failed_incs = incs.iter().filter(|r| r.is_err()).count() as u64;

    for id in survivor_ids {
        let s = Arc::clone(&cluster.node(*id).storage);
        let r = realm.clone();
        let keys: Vec<Vec<u8>> = won.iter().cloned().collect();
        let (present, ctr) = blocking(move || {
            let present = keys
                .iter()
                .filter(|k| s.get(&r, k).unwrap().is_some())
                .count();
            (present, s.get(&r, b"ctr").unwrap())
        })
        .await;
        assert_eq!(
            present,
            won.len(),
            "node {id} lost a claim it reported as won"
        );
        let ctr = counter(ctr);
        assert!(
            ctr >= values.iter().copied().max().unwrap_or(0),
            "node {id}: the counter ({ctr}) is behind an acknowledged increment"
        );
        assert!(
            ctr <= values.len() as u64 + failed_incs,
            "node {id}: the counter ({ctr}) moved further than the {} acknowledged plus {} \
             failed increments could — an increment applied twice",
            values.len(),
            failed_incs
        );
    }
}

struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn killing_the_leader_mid_forwarding_never_applies_a_conditional_write_twice() {
    let cluster = ThreeNodes::start().await;
    let realm = realm();
    let dead = cluster.leader_id;
    let follower = cluster.followers()[0];
    let survivor_ids: Vec<u64> = cluster.followers().iter().map(|n| n.id).collect();

    let claims: Arc<Mutex<Claims>> = Arc::default();
    let incs: Arc<Mutex<Incs>> = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));
    let _stop_on_exit = StopOnDrop(Arc::clone(&stop));
    let killed = Arc::new(AtomicBool::new(false));
    let wins_after_kill = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut workers = Vec::new();
    for w in 0..4 {
        let (s, r) = (Arc::clone(&follower.storage), realm.clone());
        let (claims, incs, stop) = (Arc::clone(&claims), Arc::clone(&incs), Arc::clone(&stop));
        let (killed, wins_after_kill) = (Arc::clone(&killed), Arc::clone(&wins_after_kill));
        workers.push(tokio::task::spawn_blocking(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::SeqCst) {
                let key = format!("claim:{w}:{i}").into_bytes();
                let won = s.put_if_absent(&r, &key, b"x").map_err(|e| e.to_string());
                if won == Ok(true) && killed.load(Ordering::SeqCst) {
                    wins_after_kill.fetch_add(1, Ordering::SeqCst);
                }
                claims.lock().unwrap().push((key, won));
                let inc = s.increment_u64(&r, b"ctr").map_err(|e| e.to_string());
                incs.lock().unwrap().push(inc);
                i += 1;
            }
        }));
    }

    poll::eventually(Duration::from_secs(20), async || {
        let won = claims
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, r)| *r == Ok(true))
            .count();
        if won >= 20 {
            Ok(())
        } else {
            Err(format!(
                "forwarded writes never got going: {won} claims won"
            ))
        }
    })
    .await;
    let leader = cluster.leader();
    leader.server.abort();
    leader.cluster.shutdown().await;
    killed.store(true, Ordering::SeqCst);
    for id in &survivor_ids {
        cluster.node(*id).faults.isolate(dead);
    }

    let survivors: Vec<Arc<ClusterEngine>> = survivor_ids
        .iter()
        .map(|id| Arc::clone(&cluster.node(*id).cluster))
        .collect();
    let new_leader = wait_for_leader(&survivors, &[dead], Duration::from_secs(30)).await;
    assert_ne!(new_leader, dead);
    poll::eventually(Duration::from_secs(30), async || {
        let wins = wins_after_kill.load(Ordering::SeqCst);
        if wins >= 5 {
            Ok(())
        } else {
            Err(format!(
                "forwarded writes never resumed on the new leader (node {new_leader}): {wins} wins"
            ))
        }
    })
    .await;
    stop.store(true, Ordering::SeqCst);
    for w in workers {
        w.await.unwrap();
    }
    wait_converged(&survivors, Duration::from_secs(20)).await;

    let claims = std::mem::take(&mut *claims.lock().unwrap());
    let incs = std::mem::take(&mut *incs.lock().unwrap());
    assert_applied_at_most_once(&cluster, &survivor_ids, &realm, &claims, &incs).await;

    cluster.shutdown();
}

struct HeldAdoption {
    engine: Arc<ClusterEngine>,
    release: tokio::sync::watch::Receiver<bool>,
    fail_first: AtomicBool,
}

impl IncomingRpcDispatch for HeldAdoption {
    fn cluster_id(&self) -> Option<ClusterId> {
        IncomingRpcDispatch::cluster_id(&*self.engine)
    }

    fn peer_standing(&self, node: u64) -> PeerStanding {
        IncomingRpcDispatch::peer_standing(&*self.engine, node)
    }

    fn expect_cluster_id(&self) {
        IncomingRpcDispatch::expect_cluster_id(&*self.engine);
    }

    fn unshared_data(&self) -> Option<StoreDigest> {
        IncomingRpcDispatch::unshared_data(&*self.engine)
    }

    fn first_start(&self) -> FirstStart {
        IncomingRpcDispatch::first_start(&*self.engine)
    }

    fn lost_its_store(&self, peer: u64) {
        IncomingRpcDispatch::lost_its_store(&*self.engine, peer);
    }

    async fn adopt_cluster_id(
        &self,
        id: ClusterId,
        formed_from: Option<StoreDigest>,
    ) -> Result<ClusterId, String> {
        if self.fail_first.swap(false, Ordering::SeqCst) {
            return Err("injected: the cluster ID write to raft.db failed".to_string());
        }
        let mut release = self.release.clone();
        release
            .wait_for(|released| *released)
            .await
            .map_err(|e| e.to_string())?;
        IncomingRpcDispatch::adopt_cluster_id(&*self.engine, id, formed_from).await
    }

    async fn append_entries(
        &self,
        payload: &[u8],
        leader_quorum_ack_age_ms: Option<u64>,
        follower_stamp_echo: Option<FollowerStamp>,
        leader_stamp: Option<FollowerStamp>,
        arrived: std::time::Instant,
        piece: Option<EntryPiece>,
    ) -> Result<LeaderRpcAnswer, String> {
        IncomingRpcDispatch::append_entries(
            &*self.engine,
            payload,
            leader_quorum_ack_age_ms,
            follower_stamp_echo,
            leader_stamp,
            arrived,
            piece,
        )
        .await
    }

    async fn vote(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        IncomingRpcDispatch::vote(&*self.engine, payload).await
    }

    async fn install_snapshot(&self, payload: &[u8]) -> Result<LeaderRpcAnswer, String> {
        IncomingRpcDispatch::install_snapshot(&*self.engine, payload).await
    }

    async fn forward_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        IncomingRpcDispatch::forward_write(&*self.engine, payload, deadline).await
    }

    async fn forward_audited_write(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        IncomingRpcDispatch::forward_audited_write(&*self.engine, payload, deadline).await
    }

    async fn node_info(&self) -> Result<NodeInfo, String> {
        IncomingRpcDispatch::node_info(&*self.engine).await
    }

    fn has_leader(&self) -> bool {
        IncomingRpcDispatch::has_leader(&*self.engine)
    }

    async fn take_leadership(&self, leader: u64) -> Result<(), String> {
        IncomingRpcDispatch::take_leadership(&*self.engine, leader).await
    }

    async fn forward_membership_change(
        &self,
        payload: &[u8],
        deadline: Option<ForwardDeadline>,
    ) -> Result<Vec<u8>, String> {
        IncomingRpcDispatch::forward_membership_change(&*self.engine, payload, deadline).await
    }
}

struct HeldNewFollower {
    leader: Arc<ClusterEngine>,
    follower: Arc<ClusterEngine>,
    follower_dispatch: Arc<HeldAdoption>,
    follower_faults: Arc<hearth::cluster::PeerFaults>,
    release: tokio::sync::watch::Sender<bool>,
    _tempdir: tempfile::TempDir,
}

async fn held_new_follower(fail_first: bool) -> HeldNewFollower {
    use hearth::cluster::{HearthNode, PeerFaults, PeerServer};
    use hearth::config::ClusterConfig;
    use hearth::storage::{EmbeddedStorageEngine, StorageConfig};
    use std::collections::BTreeMap;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tempdir = tempfile::tempdir().unwrap();
    let (ca_path, leafs) = cluster_fixture::generate_cluster_certs(tempdir.path(), 2);
    let ports = [free_port(), free_port()];
    let (release, held) = tokio::sync::watch::channel(false);

    hearth_test_support::cluster_threads::end_before_this_test();
    let mut nodes = Vec::new();
    let mut members = BTreeMap::new();
    let mut follower_dispatch = None;
    for (i, (cert_path, key_path)) in leafs.into_iter().enumerate() {
        let id = i as u64 + 1;
        let data_dir = tempdir.path().join(format!("node-{id}-data"));
        std::fs::create_dir_all(&data_dir).unwrap();
        let storage_cfg = StorageConfig::dev(data_dir);
        let inner = Arc::new(EmbeddedStorageEngine::open(storage_cfg.clone()).unwrap());
        let cfg = ClusterConfig {
            node_id: id,
            peer_address: format!("127.0.0.1:{}", ports[i]),
            peers: vec![],
            tls_cert_path: cert_path,
            tls_key_path: key_path,
            tls_ca_cert_path: ca_path.clone(),
            read_lag_threshold_ms: Some(30_000),
            write_timeout_ms: None,
            experimental_opt_in: true,
            join_existing: false,
        };
        let faults = PeerFaults::new();
        let engine = Arc::new(
            ClusterEngine::build_clustered_with_peer_faults(
                inner,
                &cfg,
                &storage_cfg,
                Arc::clone(&faults),
            )
            .await
            .unwrap(),
        );
        let server = PeerServer::bind(&cfg).await.unwrap();
        let pending = std::future::pending::<()>();
        if id == 2 {
            let dispatch = Arc::new(HeldAdoption {
                engine: Arc::clone(&engine),
                release: held.clone(),
                fail_first: AtomicBool::new(fail_first),
            });
            follower_dispatch = Some(Arc::clone(&dispatch));
            tokio::spawn(server.serve_with_shutdown(dispatch, pending));
        } else {
            tokio::spawn(server.serve_with_shutdown(Arc::clone(&engine), pending));
        }
        members.insert(
            id,
            HearthNode {
                addr: cfg.peer_address.clone(),
            },
        );
        nodes.push((engine, faults));
    }
    let (follower, follower_faults) = nodes.pop().unwrap();
    let (leader, _) = nodes.pop().unwrap();
    leader.initialize_cluster(members).await.unwrap();

    poll::eventually(Duration::from_secs(20), async || {
        let m = follower.raft_metrics().unwrap();
        if m.current_leader == Some(1) && m.membership_config.membership().get_node(&1).is_some() {
            Ok(())
        } else {
            Err(format!("node 2 never learnt its leader: {m:?}"))
        }
    })
    .await;
    assert_eq!(follower.cluster_id(), None, "node 2 adopted the cluster ID");
    HeldNewFollower {
        leader,
        follower,
        follower_dispatch: follower_dispatch.unwrap(),
        follower_faults,
        release,
        _tempdir: tempdir,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_new_follower_forwards_no_write_before_it_holds_the_cluster_id() {
    let nodes = held_new_follower(false).await;
    let cluster_id = nodes
        .leader
        .cluster_id()
        .expect("the initialiser holds a cluster ID");

    let engine = Arc::clone(&nodes.follower);
    let r = realm();
    let mut put = tokio::spawn(async move { engine.put(&r, b"k", b"v").await });
    if let Ok(done) = tokio::time::timeout(Duration::from_secs(2), &mut put).await {
        panic!(
            "node 2 forwarded a write before it held the cluster ID, and it ended: {:?}",
            done.unwrap()
        );
    }
    assert_eq!(
        nodes.follower_faults.forwards_sent(1),
        0,
        "node 2 sent the leader a forward that carries no cluster ID"
    );

    nodes.release.send(true).unwrap();
    let done = tokio::time::timeout(Duration::from_secs(20), put)
        .await
        .expect("the write never ended once node 2 held the cluster ID");
    done.unwrap()
        .expect("the write failed once node 2 held the cluster ID");
    assert_eq!(nodes.follower.cluster_id(), Some(cluster_id));
    assert_eq!(
        nodes.follower_faults.forwards_sent(1),
        1,
        "the write was forwarded once, with the cluster ID"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_new_follower_whose_first_adoption_fails_adopts_the_cluster_id_later() {
    let nodes = held_new_follower(true).await;
    let cluster_id = nodes
        .leader
        .cluster_id()
        .expect("the initialiser holds a cluster ID");

    poll::eventually(Duration::from_secs(10), async || {
        if nodes.follower_dispatch.fail_first.load(Ordering::SeqCst) {
            Err("node 2 never tried to adopt the cluster ID")
        } else {
            Ok(())
        }
    })
    .await;
    assert_eq!(nodes.follower.cluster_id(), None);

    nodes.release.send(true).unwrap();
    poll::eventually(Duration::from_secs(10), async || {
        if nodes.follower.cluster_id().is_some() {
            Ok(())
        } else {
            Err(
                "node 2 holds a membership but never adopted the cluster ID after its first \
                 adoption failed",
            )
        }
    })
    .await;
    assert_eq!(nodes.follower.cluster_id(), Some(cluster_id));

    let engine = Arc::clone(&nodes.follower);
    let r = realm();
    tokio::time::timeout(Duration::from_secs(20), engine.put(&r, b"k", b"v"))
        .await
        .expect("the write never ended once node 2 held the cluster ID")
        .expect("the write failed once node 2 held the cluster ID");
    assert_eq!(
        nodes.follower_faults.forwards_sent(1),
        1,
        "the write was forwarded once, with the cluster ID"
    );
}
