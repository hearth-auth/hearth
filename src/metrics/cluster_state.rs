use std::sync::OnceLock;

use prometheus::IntGauge;

use super::{gauge_value, Metrics};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterState {
    pub leads: bool,
    pub has_leader: bool,
    pub term: u64,
    pub last_log_index: u64,
    pub applied_index: u64,
    pub voters: usize,
    pub silent_voters: usize,
}

struct ClusterStateGauges {
    leads: IntGauge,
    has_leader: IntGauge,
    term: IntGauge,
    last_log_index: IntGauge,
    applied_index: IntGauge,
    voters: IntGauge,
    silent_voters: IntGauge,
}

static GAUGES: OnceLock<ClusterStateGauges> = OnceLock::new();

impl ClusterStateGauges {
    fn registered(metrics: &Metrics) -> Self {
        let gauge = |name: &str, help: &str| {
            let gauge = IntGauge::new(name, help).expect("metric descriptor is valid");
            if let Err(e) = metrics.register(Box::new(gauge.clone())) {
                tracing::error!(name, error = %e, "a cluster gauge is not on /metrics");
            }
            gauge
        };
        Self {
            leads: gauge(
                "hearth_cluster_is_leader",
                "1 while this node leads the cluster and a quorum acknowledges it, else 0",
            ),
            has_leader: gauge(
                "hearth_cluster_has_leader",
                "1 while this node leads, or heard from the leader in the last 3 s, else 0",
            ),
            term: gauge("hearth_cluster_term", "The Raft term of this node"),
            last_log_index: gauge(
                "hearth_cluster_last_log_index",
                "Index of the newest entry in this node's Raft log",
            ),
            applied_index: gauge(
                "hearth_cluster_applied_index",
                "Index of the newest Raft entry that this node applied to its store",
            ),
            voters: gauge(
                "hearth_cluster_voters",
                "Voters in the cluster membership this node knows",
            ),
            silent_voters: gauge(
                "hearth_cluster_silent_voters",
                "On the leader: voters that did not answer it in the last 3 s. 0 on other nodes",
            ),
        }
    }
}

impl Metrics {
    pub(crate) fn set_cluster_state(&self, state: &ClusterState) {
        let gauges = GAUGES.get_or_init(|| ClusterStateGauges::registered(self));
        gauges.leads.set(state.leads.into());
        gauges.has_leader.set(state.has_leader.into());
        gauges.term.set(gauge_value(state.term));
        gauges.last_log_index.set(gauge_value(state.last_log_index));
        gauges.applied_index.set(gauge_value(state.applied_index));
        gauges.voters.set(gauge_value(state.voters));
        gauges.silent_voters.set(gauge_value(state.silent_voters));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_gauge_shows_its_own_part_of_the_state() {
        crate::metrics::metrics().set_cluster_state(&ClusterState {
            leads: false,
            has_leader: true,
            term: 11,
            last_log_index: 12,
            applied_index: 13,
            voters: 14,
            silent_voters: 15,
        });
        let page = crate::metrics::metrics().render();
        for (gauge, value) in [
            ("is_leader", 0),
            ("has_leader", 1),
            ("term", 11),
            ("last_log_index", 12),
            ("applied_index", 13),
            ("voters", 14),
            ("silent_voters", 15),
        ] {
            let line = format!("\nhearth_cluster_{gauge} {value}\n");
            assert!(page.contains(&line), "{line} in {page}");
        }
    }
}
