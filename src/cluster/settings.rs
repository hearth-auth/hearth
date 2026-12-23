use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use tracing::{info, warn};

use crate::cluster::network::NodeInfoFailure;
use crate::cluster::rpc;
use crate::cluster::types::ClusterId;
use crate::cluster::ClusterEngine;
use crate::core::LockUnpoisoned as _;

pub const SETTINGS_DIFFER_WAY_OUT: &str =
    "give every node the same value of the settings that are named, then restart the nodes that \
     had another one, without waiting for a node to become ready";

const PEPPER: &str = "security.password.pepper";

const COMPARE_EVERY: Duration = Duration::from_secs(10);
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(1);
const LOOK_FOR_A_LEADER_EVERY: Duration = Duration::from_millis(250);

type Digest = [u8; 32];

#[derive(Clone, Default)]
pub struct NodeSettings {
    pub must_match: BTreeMap<String, Digest>,
    pub pepper_written: Digest,
    pub pepper_read: Vec<Digest>,
    pub others: BTreeMap<String, Digest>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct KeyedSettings {
    must_match: BTreeMap<String, Vec<u8>>,
    pepper_written: Vec<u8>,
    pepper_read: Vec<Vec<u8>>,
    others: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for KeyedSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyedSettings(..)")
    }
}

impl NodeSettings {
    pub(crate) fn keyed(&self, cluster: ClusterId) -> KeyedSettings {
        let keyed = |name: &str, value: &Digest| {
            Hmac::<Sha256>::new_from_slice(cluster.as_uuid().as_bytes())
                .map(|mac| mac.chain_update(name).chain_update(value))
                .map(|mac| mac.finalize().into_bytes().to_vec())
                .unwrap_or_default()
        };
        let each = |map: &BTreeMap<String, Digest>| {
            map.iter()
                .map(|(name, value)| (name.clone(), keyed(name, value)))
                .collect()
        };
        KeyedSettings {
            must_match: each(&self.must_match),
            pepper_written: keyed(PEPPER, &self.pepper_written),
            pepper_read: self.pepper_read.iter().map(|p| keyed(PEPPER, p)).collect(),
            others: each(&self.others),
        }
    }
}

impl KeyedSettings {
    pub(crate) fn to_wire(&self) -> rpc::NodeSettings {
        rpc::NodeSettings {
            must_match: self.must_match.clone().into_iter().collect(),
            pepper_written: self.pepper_written.clone(),
            pepper_read: self.pepper_read.clone(),
            others: self.others.clone().into_iter().collect(),
        }
    }

    pub(crate) fn from_wire(wire: rpc::NodeSettings) -> Self {
        Self {
            must_match: wire.must_match.into_iter().collect(),
            pepper_written: wire.pepper_written,
            pepper_read: wire.pepper_read,
            others: wire.others.into_iter().collect(),
        }
    }

    fn reads_what_is_written_by(&self, other: &Self) -> bool {
        self.pepper_read.contains(&other.pepper_written)
    }

    fn agrees(&self, other: &Self, setting: &str) -> bool {
        if setting == PEPPER {
            self.reads_what_is_written_by(other) && other.reads_what_is_written_by(self)
        } else {
            self.must_match.get(setting) == other.must_match.get(setting)
        }
    }
}

struct Voters {
    ids: BTreeSet<u64>,
    leader: Option<u64>,
}

impl Voters {
    fn enough_answered(&self, answered: &BTreeSet<u64>) -> bool {
        let majority = self.ids.len() / 2 + 1;
        self.leader.is_some_and(|leader| answered.contains(&leader))
            || self.ids.intersection(answered).count() >= majority
    }
}

fn must_change(
    me: u64,
    known: &BTreeMap<u64, KeyedSettings>,
    voters: &Voters,
    setting: &str,
) -> bool {
    let Some(mine) = known.get(&me) else {
        return false;
    };
    let majority = voters.ids.len() / 2 + 1;
    let others = || {
        known
            .iter()
            .filter(|(id, _)| **id != me && voters.ids.contains(id))
            .map(|(_, settings)| settings)
    };
    let with_me = others().filter(|o| mine.agrees(o, setting)).count();
    if with_me + usize::from(voters.ids.contains(&me)) >= majority {
        return false;
    }
    let against_me = |candidate: &KeyedSettings| {
        others()
            .filter(|o| !mine.agrees(o, setting) && candidate.agrees(o, setting))
            .count()
    };
    if others().any(|candidate| against_me(candidate) >= majority) {
        return true;
    }
    voters
        .leader
        .and_then(|leader| known.get(&leader))
        .is_some_and(|leader| !mine.agrees(leader, setting))
}

fn strict_differences(
    me: u64,
    known: &BTreeMap<u64, KeyedSettings>,
    voters: &Voters,
) -> BTreeSet<String> {
    let names = known
        .values()
        .flat_map(|settings| settings.must_match.keys().map(String::as_str))
        .chain([PEPPER])
        .collect::<BTreeSet<_>>();
    names
        .into_iter()
        .filter(|name| must_change(me, known, voters, name))
        .map(str::to_string)
        .collect()
}

fn other_differences(mine: &KeyedSettings, leader: &KeyedSettings) -> BTreeSet<String> {
    mine.others
        .keys()
        .chain(leader.others.keys())
        .filter(|name| mine.others.get(*name) != leader.others.get(*name))
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Differences {
    pub not_ready: BTreeSet<String>,
    pub named: BTreeSet<String>,
}

#[derive(Default)]
pub(crate) struct Comparison {
    mine: OnceLock<NodeSettings>,
    found: Mutex<Option<Differences>>,
}

impl Comparison {
    pub(crate) fn keyed(&self, cluster: Option<ClusterId>) -> Option<KeyedSettings> {
        Some(self.mine.get()?.keyed(cluster?))
    }

    pub(crate) fn found(&self) -> Differences {
        self.found.lock_unpoisoned().clone().unwrap_or_default()
    }

    pub(crate) fn not_ready_reason(&self) -> Option<&'static str> {
        self.mine.get()?;
        match self.found.lock_unpoisoned().as_ref() {
            None => Some("config_not_compared"),
            Some(found) => (!found.not_ready.is_empty()).then_some("config_differs"),
        }
    }

    fn set(&self, now: Differences) {
        let mut found = self.found.lock_unpoisoned();
        let before = found.take().unwrap_or_default();
        if before.not_ready != now.not_ready {
            if now.not_ready.is_empty() {
                info!("the settings that must be the same on every node are the same again");
            } else {
                warn!(
                    settings = %list(&now.not_ready),
                    "this node is not ready, because it has another value than the cluster: \
                     {SETTINGS_DIFFER_WAY_OUT}"
                );
            }
        }
        if before.named != now.named && !now.named.is_empty() {
            warn!(
                settings = %list(&now.named),
                "hearth.yaml of this node and of the leader differ in settings that should be \
                 the same on every node"
            );
        }
        let count = now.not_ready.len() + now.named.len();
        crate::metrics::metrics().set_cluster_settings_differ(count);
        *found = Some(now);
    }
}

fn list(names: &BTreeSet<String>) -> String {
    names.iter().cloned().collect::<Vec<_>>().join(", ")
}

impl ClusterEngine {
    pub fn compare_settings(self: &Arc<Self>, mine: NodeSettings) {
        if self.settings.mine.set(mine).is_err() {
            warn!("the settings of this node are already set; ignoring the second ones");
            return;
        }
        let engine = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut compared_with = None;
            let mut next = tokio::time::Instant::now();
            while let Some(engine) = engine.upgrade() {
                let leader = engine.leader_id();
                let due = tokio::time::Instant::now() >= next || leader != compared_with;
                if leader.is_some() && due {
                    let pause = if engine.compare_once().await {
                        COMPARE_EVERY
                    } else {
                        ASK_AGAIN_AFTER
                    };
                    compared_with = leader;
                    next = tokio::time::Instant::now() + pause;
                }
                drop(engine);
                tokio::time::sleep(LOOK_FOR_A_LEADER_EVERY).await;
            }
        });
    }

    async fn compare_once(&self) -> bool {
        let Ok(own) = self.local_node_info().await else {
            return false;
        };
        let (me, Some(mine)) = (own.node_id, own.settings) else {
            return false;
        };
        let (voters, mut answered, mut known) = self.settings_of_the_others().await;
        answered.insert(me);
        if !voters.enough_answered(&answered) {
            return false;
        }
        known.insert(me, mine.clone());
        let found = Differences {
            not_ready: strict_differences(me, &known, &voters),
            named: voters
                .leader
                .and_then(|leader| known.get(&leader))
                .map(|leader| other_differences(&mine, leader))
                .unwrap_or_default(),
        };
        self.settings.set(found);
        true
    }

    async fn settings_of_the_others(
        &self,
    ) -> (Voters, BTreeSet<u64>, BTreeMap<u64, KeyedSettings>) {
        let Some(metrics) = self.raft.as_ref().map(|r| r.metrics().borrow().clone()) else {
            let ids = BTreeSet::new();
            return (
                Voters { ids, leader: None },
                BTreeSet::new(),
                BTreeMap::new(),
            );
        };
        let membership = metrics.membership_config.membership();
        let voters = Voters {
            ids: membership.voter_ids().collect(),
            leader: metrics.current_leader,
        };
        let (mut answered, mut known) = (BTreeSet::new(), BTreeMap::new());
        for (id, node) in membership.nodes() {
            if *id == metrics.id || !voters.ids.contains(id) {
                continue;
            }
            match self.info_of(*id, &node.addr).await {
                Ok(info) => known.extend(info.settings.map(|settings| (*id, settings))),
                Err(NodeInfoFailure::Unsupported) => {}
                Err(NodeInfoFailure::Refused(_) | NodeInfoFailure::NoAnswer(_)) => continue,
            }
            answered.insert(*id);
        }
        (voters, answered, known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: ClusterId = ClusterId::new(uuid::Uuid::from_u128(7));

    fn issuer(value: u8) -> NodeSettings {
        NodeSettings {
            must_match: BTreeMap::from([("oidc.issuer".to_string(), [value; 32])]),
            ..pepper(0, &[0])
        }
    }

    fn pepper(written: u8, read: &[u8]) -> NodeSettings {
        NodeSettings {
            pepper_written: [written; 32],
            pepper_read: read.iter().map(|r| [*r; 32]).collect(),
            ..NodeSettings::default()
        }
    }

    fn not_ready(nodes: &[(u64, NodeSettings)], voters: &[u64], leader: Option<u64>) -> Vec<u64> {
        let known: BTreeMap<_, _> = nodes
            .iter()
            .map(|(id, s)| (*id, s.keyed(CLUSTER)))
            .collect();
        let voters = Voters {
            ids: voters.iter().copied().collect(),
            leader,
        };
        let differs = |id: &u64| !strict_differences(*id, &known, &voters).is_empty();
        known.keys().copied().filter(differs).collect()
    }

    #[test]
    fn the_node_that_the_majority_does_not_agree_with_is_the_one_that_is_not_ready() {
        for leader in [Some(1), Some(2), Some(3), None] {
            let one_changed = [(1, issuer(2)), (2, issuer(1)), (3, issuer(1))];
            assert_eq!(
                not_ready(&one_changed, &[1, 2, 3], leader),
                [1],
                "{leader:?}"
            );
            let two_changed = [(1, issuer(2)), (2, issuer(2)), (3, issuer(1))];
            assert_eq!(
                not_ready(&two_changed, &[1, 2, 3], leader),
                [3],
                "{leader:?}"
            );
            let all_changed = [(1, issuer(2)), (2, issuer(2)), (3, issuer(2))];
            assert_eq!(not_ready(&all_changed, &[1, 2, 3], leader), [] as [u64; 0]);
        }
    }

    #[test]
    fn without_a_majority_the_leader_is_right() {
        let two_up = [(1, issuer(2)), (3, issuer(1))];
        assert_eq!(not_ready(&two_up, &[1, 2, 3], Some(3)), [1]);
        assert_eq!(not_ready(&two_up, &[1, 2, 3], Some(1)), [3]);
        let all_differ = [(1, issuer(1)), (2, issuer(2)), (3, issuer(3))];
        assert_eq!(not_ready(&all_differ, &[1, 2, 3], Some(2)), [1, 3]);
    }

    #[test]
    fn a_learner_is_judged_and_has_no_vote() {
        let nodes = [
            (1, issuer(1)),
            (2, issuer(1)),
            (3, issuer(1)),
            (4, issuer(2)),
        ];
        assert_eq!(not_ready(&nodes, &[1, 2, 3], Some(1)), [4]);
        let one_voter = [(1, issuer(1)), (4, issuer(2)), (5, issuer(2))];
        assert_eq!(not_ready(&one_voter, &[1], Some(1)), [4, 5]);
    }

    #[test]
    fn a_node_of_an_older_version_says_nothing_and_changes_nothing() {
        let nodes = [(1, issuer(1))];
        assert_eq!(not_ready(&nodes, &[1, 2, 3], Some(2)), [] as [u64; 0]);
    }

    #[test]
    fn a_pepper_rotation_in_three_steps_keeps_every_node_ready() {
        let steps = [
            pepper(1, &[0, 1]),
            pepper(1, &[0, 1, 2]),
            pepper(2, &[0, 2, 1]),
            pepper(2, &[0, 2]),
        ];
        for step in steps.windows(2) {
            let (before, after) = (&step[0], &step[1]);
            for changed in 0..=3 {
                let node = |id| if id <= changed { after } else { before };
                let nodes = [1, 2, 3].map(|id| (id, node(id).clone()));
                assert_eq!(not_ready(&nodes, &[1, 2, 3], Some(3)), [] as [u64; 0]);
            }
        }
    }

    #[test]
    fn a_new_pepper_that_the_others_cannot_read_makes_its_node_not_ready() {
        let old = pepper(1, &[0, 1]);
        let nodes = [(1, pepper(2, &[0, 2, 1])), (2, old.clone()), (3, old)];
        assert_eq!(not_ready(&nodes, &[1, 2, 3], Some(1)), [1]);
        let none = pepper(0, &[0]);
        let nodes = [(1, pepper(1, &[0, 1])), (2, none.clone()), (3, none)];
        assert_eq!(not_ready(&nodes, &[1, 2, 3], Some(2)), [1]);
    }

    #[test]
    fn silence_is_no_agreement() {
        let voters = |leader| Voters {
            ids: BTreeSet::from([1, 2, 3]),
            leader,
        };
        for (leader, answered, enough) in [
            (Some(2), vec![1], false),
            (Some(2), vec![1, 4], false),
            (None, vec![1], false),
            (Some(2), vec![1, 2], true),
            (Some(2), vec![1, 3], true),
            (Some(1), vec![1], true),
        ] {
            let answers = answered.iter().copied().collect();
            let found = voters(leader).enough_answered(&answers);
            assert_eq!(found, enough, "{leader:?} {answered:?}");
        }
    }

    #[test]
    fn a_node_info_in_the_log_shows_no_digest() {
        let info = crate::cluster::NodeInfo {
            node_id: 1,
            cluster_id: Some(CLUSTER),
            build_version: String::new(),
            signing_key: crate::cluster::SigningKeyCheck::Unwrapped,
            store_digest: None,
            settings: Some(pepper(1, &[1]).keyed(CLUSTER)),
        };
        let shown = format!("{info:?}");
        assert!(shown.contains("KeyedSettings(..)"), "{shown}");
    }

    #[test]
    fn what_goes_to_other_nodes_is_bound_to_the_cluster_and_survives_the_wire() {
        let settings = NodeSettings {
            others: BTreeMap::from([("email.from".to_string(), [5; 32])]),
            ..pepper(1, &[1, 2])
        };
        let keyed = settings.keyed(CLUSTER);
        let wire = keyed.to_wire();
        assert!(!wire.pepper_read.contains(&vec![1; 32]));
        assert_ne!(wire.others["email.from"], vec![5; 32]);
        assert_eq!(KeyedSettings::from_wire(wire), keyed);
        let elsewhere = settings.keyed(ClusterId::new(uuid::Uuid::from_u128(8)));
        assert_ne!(elsewhere.pepper_written, keyed.pepper_written);
        assert_ne!(elsewhere.others, keyed.others);
    }

    #[test]
    fn a_setting_that_only_one_of_two_files_has_is_named() {
        let with = |name: &str| NodeSettings {
            others: BTreeMap::from([(name.to_string(), [1; 32])]),
            ..NodeSettings::default()
        };
        let (mine, leader) = (with("a").keyed(CLUSTER), with("b").keyed(CLUSTER));
        let named: Vec<_> = other_differences(&mine, &leader).into_iter().collect();
        assert_eq!(named, ["a", "b"]);
        assert!(other_differences(&mine, &mine).is_empty());
    }
}
