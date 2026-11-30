//! The drift check (`cluster-membership-changes` design decision 9).
//!
//! `cluster.peers` seeds a new cluster's first membership only. After that a
//! node takes its membership and every peer address from Raft, so a restart
//! works whatever its file says. A cold re-bootstrap from a backup would
//! read the file, though, so a node compares its `cluster.peers` with its
//! Raft membership at start and after each membership change it applies.
//! On a difference it logs a `WARN` naming both sets, and
//! `/admin/cluster/status` reports `peers_drift: true`.
//!
//! Only the voter IDs of a uniform configuration are compared: a joint
//! configuration lasts one change, and a learner counts towards no quorum.
//! A node that is not a voter itself (a learner, or a node still to be
//! added) has nothing to compare yet and reports no drift.
//!
//! Addresses are named in the warning but not compared. A member keeps its
//! address for life (a repeated add at another address is refused, and a
//! removed ID is retired), so every membership change changes the voter
//! IDs. An address can differ only in how it is written: the initialiser
//! records its own `cluster.peer_address`, the address it binds, while the
//! other nodes' files may name it by host name.
//!
//! Not on the hot path: once per membership change.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use openraft::Membership;
use tracing::warn;

use crate::cluster::types::{HearthNode, HearthRaftConfig};
use crate::config::ClusterConfig;

/// What the check finds in one membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// A joint configuration: the change is still running. The previous
    /// verdict stands.
    Joint,
    /// This node is not a voter of the membership: nothing to compare.
    NotAVoter,
    /// `cluster.peers` and this node name the membership's voters.
    InStep,
    /// `cluster.peers` and this node name other voters.
    Drift,
}

/// Compares the voters that node `id` and its `cluster.peers` (`peers`, ID
/// to address) name with the voters of `membership`.
pub(crate) fn judge(
    id: u64,
    peers: &BTreeMap<u64, String>,
    membership: &Membership<u64, HearthNode>,
) -> Verdict {
    if membership.get_joint_config().len() > 1 {
        return Verdict::Joint;
    }
    let voters: BTreeSet<u64> = membership.voter_ids().collect();
    if !voters.contains(&id) {
        return Verdict::NotAVoter;
    }
    let configured: BTreeSet<u64> = std::iter::once(id).chain(peers.keys().copied()).collect();
    if configured == voters {
        Verdict::InStep
    } else {
        Verdict::Drift
    }
}

/// Node `id` and `entries` (ID to address) as the warning names a set:
/// `{1: this node, 2: 10.0.0.2:8421}`.
fn describe<'a>(id: u64, entries: impl Iterator<Item = (u64, &'a str)>) -> String {
    let mut set = BTreeMap::new();
    set.insert(id, "this node");
    for (peer, addr) in entries {
        if peer != id {
            set.insert(peer, addr);
        }
    }
    let mut out = String::from("{");
    for (i, (peer, addr)) in set.iter().enumerate() {
        let sep = if i == 0 { "" } else { ", " };
        let _ = write!(out, "{sep}{peer}: {addr}");
    }
    out.push('}');
    out
}

/// Spawns the check for the node `config` configures, and returns the flag
/// it keeps: whether the last membership it judged drifted.
pub(crate) fn start(
    raft: &openraft::Raft<HearthRaftConfig>,
    config: &ClusterConfig,
) -> Arc<AtomicBool> {
    let peers = config
        .peers
        .iter()
        .map(|p| (p.id, p.address.clone()))
        .collect();
    let drift = Arc::new(AtomicBool::new(false));
    tokio::spawn(watch(
        raft.clone(),
        config.node_id,
        peers,
        Arc::clone(&drift),
    ));
    drift
}

/// Judges each membership once this node has applied it: the one it starts
/// with, then each change. Exits when the Raft instance shuts down.
async fn watch(
    raft: openraft::Raft<HearthRaftConfig>,
    id: u64,
    peers: BTreeMap<u64, String>,
    drift: Arc<AtomicBool>,
) {
    let mut reports = raft.metrics();
    let mut judged = None;
    loop {
        let found = {
            let m = reports.borrow_and_update();
            let at = *m.membership_config.log_id();
            if at.is_some() && m.last_applied >= at && judged != at {
                judged = at;
                let membership = m.membership_config.membership();
                let verdict = judge(id, &peers, membership);
                let voters = membership
                    .voter_ids()
                    .filter_map(|v| membership.get_node(&v).map(|n| (v, n.addr.clone())))
                    .collect::<Vec<_>>();
                Some((verdict, voters))
            } else {
                None
            }
        };
        match found {
            Some((Verdict::Drift, voters)) => {
                drift.store(true, Ordering::Release);
                warn!(
                    node_id = id,
                    configured = %describe(id, peers.iter().map(|(p, a)| (*p, a.as_str()))),
                    voters = %describe(id, voters.iter().map(|(v, a)| (*v, a.as_str()))),
                    "cluster.peers differs from the cluster's voters. Restarts use the membership \
                     in raft.db, but a cold re-bootstrap from a backup reads cluster.peers: update \
                     it on this node to name the voters"
                );
            }
            Some((Verdict::InStep | Verdict::NotAVoter, _)) => {
                drift.store(false, Ordering::Release);
            }
            Some((Verdict::Joint, _)) | None => {}
        }
        if reports.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membership(
        voters: &[&[u64]],
        learners: &[u64],
        addr: impl Fn(u64) -> String,
    ) -> Membership<u64, HearthNode> {
        let nodes = voters
            .iter()
            .flat_map(|set| set.iter())
            .chain(learners)
            .map(|id| (*id, HearthNode { addr: addr(*id) }))
            .collect::<BTreeMap<_, _>>();
        let configs = voters
            .iter()
            .map(|set| set.iter().copied().collect::<BTreeSet<_>>())
            .collect();
        Membership::new(configs, nodes)
    }

    fn at(id: u64) -> String {
        format!("10.0.0.{id}:8421")
    }

    fn peers(ids: &[u64], addr: impl Fn(u64) -> String) -> BTreeMap<u64, String> {
        ids.iter().map(|id| (*id, addr(*id))).collect()
    }

    /// Design decision 9: `cluster.peers` is in step when it and this node
    /// name the voters; naming a voter the cluster has replaced, or missing
    /// one, is drift. Addresses are not compared: the initialiser records its
    /// bind address, which other files may write as a host name.
    #[test]
    fn peers_naming_other_voters_drift() {
        let current = membership(&[&[1, 2, 4]], &[], at);
        assert_eq!(judge(1, &peers(&[2, 4], at), &current), Verdict::InStep);
        assert_eq!(
            judge(
                1,
                &peers(&[2, 4], |id| format!("hearth-{id}.internal:8421")),
                &current
            ),
            Verdict::InStep,
            "the same voters, named by host name"
        );
        assert_eq!(
            judge(1, &peers(&[2, 3], at), &current),
            Verdict::Drift,
            "names the replaced voter 3"
        );
        assert_eq!(
            judge(1, &peers(&[2], at), &current),
            Verdict::Drift,
            "misses voter 4"
        );
        assert_eq!(
            judge(1, &peers(&[2, 3, 4], at), &current),
            Verdict::Drift,
            "names a voter too many"
        );
        assert_eq!(judge(1, &BTreeMap::new(), &current), Verdict::Drift);
    }

    /// A joint configuration is not judged, nor a membership in which this
    /// node is no voter; learners are not compared.
    #[test]
    fn only_a_voter_of_a_uniform_configuration_is_judged() {
        assert_eq!(
            judge(
                1,
                &peers(&[2, 3], at),
                &membership(&[&[1, 2, 3], &[1, 2, 4]], &[], at)
            ),
            Verdict::Joint
        );
        assert_eq!(
            judge(
                4,
                &peers(&[1, 2, 3], at),
                &membership(&[&[1, 2, 3]], &[4], at)
            ),
            Verdict::NotAVoter,
            "a learner"
        );
        assert_eq!(
            judge(4, &BTreeMap::new(), &membership(&[&[]], &[], at)),
            Verdict::NotAVoter,
            "no membership yet"
        );
        assert_eq!(
            judge(1, &peers(&[2, 3], at), &membership(&[&[1, 2, 3]], &[4], at)),
            Verdict::InStep,
            "a learner is not a voter to name"
        );
    }

    /// The warning names each set by ID and address, this node first by
    /// name.
    #[test]
    fn the_warning_names_both_sets() {
        assert_eq!(
            describe(1, [(3, "10.0.0.3:8421"), (2, "10.0.0.2:8421")].into_iter()),
            "{1: this node, 2: 10.0.0.2:8421, 3: 10.0.0.3:8421}"
        );
        assert_eq!(describe(1, std::iter::empty()), "{1: this node}");
    }
}
