use super::*;

use hearth_test_support::poll;
use hearth_test_support::ports::free_port;

use crate::cluster::engine::step_down::caught_up;
use crate::cluster::peer_identity::test_pki::TestCa;

#[tokio::test(flavor = "multi_thread")]
async fn a_leader_asks_no_node_to_take_over_while_a_write_is_under_way() {
    let ca = TestCa::new();
    let ports = [free_port(), free_port()];
    let nodes = [
        super::forming::start(&ca, 1, ports, &[]).await,
        super::forming::start(&ca, 2, ports, &[]).await,
    ];
    let engines = [0, 1].map(|n| Arc::clone(&nodes[n].engine));
    let leader = poll::eventually(Duration::from_secs(20), async || {
        let reports = [0, 1].map(|n| engines[n].raft_metrics().unwrap());
        let leader = reports.iter().position(|m| m.state == ServerState::Leader);
        let caught_up = leader.is_some_and(|n| {
            let (last, copies) = (reports[n].last_log_index, &reports[n].replication);
            let mut held = copies.iter().flat_map(|nodes| nodes.values());
            held.all(|copy| copy.map(|log| log.index) == last)
        });
        let served = engines.iter().all(|engine| engine.reads_ok());
        leader
            .filter(|_| caught_up && served)
            .ok_or(format!("{reports:?}"))
    })
    .await;
    let (leads, follows) = (&engines[leader], &engines[1 - leader]);
    let term = follows.raft_metrics().unwrap().current_term;

    let forwarding = leads.forwarding.as_ref().unwrap();
    let place = forwarding.proposals.acquire().await.unwrap();
    let step_down = tokio::spawn({
        let engine = Arc::clone(leads);
        async move { engine.transfer_leadership().await }
    });
    poll::throughout(Duration::from_millis(300), async || {
        let now = follows.raft_metrics().unwrap().current_term;
        (now == term).then_some(()).ok_or((term, now))
    })
    .await;

    drop(place);
    let taken = step_down.await.unwrap().expect("the other node takes over");
    assert_eq!(Some(taken), follows.self_node_id);
    for node in nodes {
        node.stop().await;
    }
}

#[test]
fn a_voter_without_the_last_committed_write_does_not_hold_the_whole_log() {
    let log = |index| Some(LogId::new(CommittedLeaderId::new(1, 1), index));
    let report = RaftMetrics {
        replication: Some([(2, log(4)), (3, log(5))].into()),
        ..make_metrics(Some(4), Some(4))
    };
    let voters = [2, 3].map(|voter| (voter, format!("node{voter}")));
    let able = |committed| {
        let able = caught_up(&report, &voters, committed);
        able.into_iter().map(|(voter, _)| voter).collect::<Vec<_>>()
    };
    assert_eq!(able(Some(4)), [2, 3]);
    assert_eq!(
        able(Some(5)),
        [3],
        "the report is older than the last write"
    );
}
