use std::sync::OnceLock;

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{
    Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramVec, IntCounter, IntCounterVec,
    IntGauge, IntGaugeVec, Registry,
};

mod cluster_state;
mod groups;
mod kdf_pressure;

pub use cluster_state::ClusterState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionKindLabel {
    Full,
    Partial,
}

impl CompactionKindLabel {
    pub const ALL: [Self; 2] = [Self::Full, Self::Partial];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
        }
    }
}

const WAL_FSYNC_BUCKETS: &[f64] = &[
    0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0,
];

const COMPACTION_BUCKETS: &[f64] = &[
    0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0,
];

const HTTP_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5];

const STORAGE_BUCKETS: &[f64] = &[
    0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1,
];

const GET_BUCKETS: &[f64] = &[
    0.000_000_5,
    0.000_001,
    0.000_002_5,
    0.000_005,
    0.000_01,
    0.000_025,
    0.000_05,
    0.000_1,
    0.000_25,
    0.000_5,
    0.001,
    0.002_5,
    0.005,
    0.01,
];

const SST_PROBE_BUCKETS: &[f64] = &[0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0];

const KDF_QUEUE_WAIT_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

const KDF_COMPUTE_BUCKETS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0];

pub struct Metrics {
    registry: Registry,

    pub http_request_duration_seconds: HistogramVec,

    pub auth_attempts_total: CounterVec,

    pub tokens_issued_total: CounterVec,

    pub active_sessions: IntGauge,

    pub storage_operation_duration_seconds: HistogramVec,

    pub audit_integrity_failures_total: Counter,

    pub agent_delegation_total: CounterVec,

    pub agent_approval_total: CounterVec,

    pub agent_aat_issued_total: CounterVec,

    pub agent_aat_revoked_total: CounterVec,

    pub agent_txn_token_total: CounterVec,

    pub rate_limiters_disabled: GaugeVec,

    pub wal_write_fenced: GaugeVec,

    config_not_applied: IntGauge,

    cluster_settings_differ: IntGauge,

    pub passkey_prompt_total: CounterVec,
    pub storage_get_total: CounterVec,

    storage_get_hot_hit: Counter,

    pub storage_get_duration_seconds: HistogramVec,

    pub storage_get_ssts_probed: Histogram,

    pub storage_hot_tier_evictions_total: Counter,

    pub storage_hot_tier_promotions_total: IntCounter,

    pub storage_hot_tier_evictions_by_realm_total: CounterVec,

    pub storage_hot_tier_promotions_by_realm_total: CounterVec,

    pub storage_hot_tier_stale_fills_discarded_total: Counter,

    pub storage_sst_files: IntGauge,

    pub storage_sst_reader_bytes: IntGauge,
    pub storage_disk_full: IntGauge,

    pub storage_old_keys: IntGauge,

    pub storage_wal_fsync_duration_seconds: Histogram,

    pub storage_compactions_total: CounterVec,

    pub storage_compaction_duration_seconds: HistogramVec,

    pub storage_compaction_last_success_timestamp_seconds: Gauge,

    pub storage_memtable_entries: IntGaugeVec,

    pub storage_memtable_bytes: IntGaugeVec,

    memtable_entries_by_state: [IntGauge; 2],

    memtable_bytes_by_state: [IntGauge; 2],

    pub storage_hot_tier_entries: IntGauge,

    pub storage_hot_tier_bytes: IntGauge,

    pub storage_block_cache_bytes: IntGauge,

    pub kdf_in_flight: Gauge,

    pub kdf_admin_in_flight: Gauge,

    pub kdf_permits: IntGauge,

    pub kdf_admin_permits: IntGauge,

    pub kdf_queue_wait_seconds: Histogram,

    pub kdf_compute_seconds: Histogram,

    pub kdf_shed_total: Counter,

    pub kdf_admin_shed_total: Counter,

    pub kdf_trusted_admitted_total: Counter,

    pub user_create_in_flight: Gauge,

    pub user_create_permits: IntGauge,

    pub user_create_queue_wait_seconds: Histogram,

    pub user_create_shed_total: Counter,

    pub storage_writes_in_flight: Gauge,

    pub storage_write_permits: IntGauge,

    pub storage_writes_shed_total: Counter,

    pub connections_refused_per_ip_total: Counter,

    pub control_epoch_bump_failures_total: Counter,
    pub control_epoch_bumps_owed: IntGauge,
    pub raft_log_unencrypted: IntGauge,

    pub cluster_forwarded_writes_total: IntCounterVec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedWriteOutcomeLabel {
    Committed,
    NotAppliedLocally,
    NotLeader,
    TooLate,
    Unreachable,
    Busy,
    Rejected,
    OutcomeUnknown,
}

impl ForwardedWriteOutcomeLabel {
    pub const ALL: [Self; 8] = [
        Self::Committed,
        Self::NotAppliedLocally,
        Self::NotLeader,
        Self::TooLate,
        Self::Unreachable,
        Self::Busy,
        Self::Rejected,
        Self::OutcomeUnknown,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NotAppliedLocally => "not_applied_locally",
            Self::NotLeader => "not_leader",
            Self::TooLate => "too_late",
            Self::Unreachable => "unreachable",
            Self::Busy => "busy",
            Self::Rejected => "rejected",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemtableStateLabel {
    Active,
    Flushing,
}

impl MemtableStateLabel {
    pub const ALL: [Self; 2] = [Self::Active, Self::Flushing];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Flushing => "flushing",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Active => 0,
            Self::Flushing => 1,
        }
    }
}

impl Metrics {
    fn new() -> Self {
        let registry = Registry::new();
        let request = groups::request_metrics(&registry);
        let agent_and_flags = groups::agent_and_flag_metrics(&registry);
        let passkey_prompt_total = groups::passkey_prompt_total(&registry);
        let storage_read = groups::storage_read_metrics(&registry);
        let storage_files = groups::storage_file_metrics(&registry);
        let storage_memory = groups::storage_memory_metrics(&registry);
        let kdf = groups::kdf_metrics(&registry);
        let write_admission = groups::write_admission_metrics(&registry);
        let cluster = groups::cluster_metrics(&registry);

        Self {
            registry,
            http_request_duration_seconds: request.http_request_duration_seconds,
            auth_attempts_total: request.auth_attempts_total,
            tokens_issued_total: request.tokens_issued_total,
            active_sessions: request.active_sessions,
            storage_operation_duration_seconds: request.storage_operation_duration_seconds,
            audit_integrity_failures_total: request.audit_integrity_failures_total,
            agent_delegation_total: agent_and_flags.agent_delegation_total,
            agent_approval_total: agent_and_flags.agent_approval_total,
            agent_aat_issued_total: agent_and_flags.agent_aat_issued_total,
            agent_aat_revoked_total: agent_and_flags.agent_aat_revoked_total,
            agent_txn_token_total: agent_and_flags.agent_txn_token_total,
            rate_limiters_disabled: agent_and_flags.rate_limiters_disabled,
            wal_write_fenced: agent_and_flags.wal_write_fenced,
            config_not_applied: agent_and_flags.config_not_applied,
            cluster_settings_differ: agent_and_flags.cluster_settings_differ,
            passkey_prompt_total,
            storage_get_total: storage_read.get_total,
            storage_get_hot_hit: storage_read.get_hot_hit,
            storage_get_duration_seconds: storage_read.get_duration_seconds,
            storage_get_ssts_probed: storage_read.get_ssts_probed,
            storage_hot_tier_evictions_total: storage_read.hot_tier_evictions_total,
            storage_hot_tier_promotions_total: storage_read.hot_tier_promotions_total,
            storage_hot_tier_evictions_by_realm_total: storage_read
                .hot_tier_evictions_by_realm_total,
            storage_hot_tier_promotions_by_realm_total: storage_read
                .hot_tier_promotions_by_realm_total,
            storage_hot_tier_stale_fills_discarded_total: storage_read
                .hot_tier_stale_fills_discarded_total,
            storage_sst_files: storage_files.sst_files,
            storage_sst_reader_bytes: storage_files.sst_reader_bytes,
            storage_disk_full: storage_files.disk_full,
            storage_old_keys: storage_files.old_keys,
            storage_wal_fsync_duration_seconds: storage_files.wal_fsync_duration_seconds,
            storage_compactions_total: storage_files.compactions_total,
            storage_compaction_duration_seconds: storage_files.compaction_duration_seconds,
            storage_compaction_last_success_timestamp_seconds: storage_files
                .compaction_last_success_timestamp_seconds,
            storage_memtable_entries: storage_memory.storage_memtable_entries,
            storage_memtable_bytes: storage_memory.storage_memtable_bytes,
            memtable_entries_by_state: storage_memory.memtable_entries_by_state,
            memtable_bytes_by_state: storage_memory.memtable_bytes_by_state,
            storage_hot_tier_entries: storage_memory.storage_hot_tier_entries,
            storage_hot_tier_bytes: storage_memory.storage_hot_tier_bytes,
            storage_block_cache_bytes: storage_memory.storage_block_cache_bytes,
            kdf_in_flight: kdf.in_flight,
            kdf_admin_in_flight: kdf.admin_in_flight,
            kdf_permits: kdf.permits,
            kdf_admin_permits: kdf.admin_permits,
            kdf_queue_wait_seconds: kdf.queue_wait_seconds,
            kdf_compute_seconds: kdf.compute_seconds,
            kdf_shed_total: kdf.shed_total,
            kdf_admin_shed_total: kdf.admin_shed_total,
            kdf_trusted_admitted_total: kdf.trusted_admitted_total,
            user_create_in_flight: write_admission.user_create_in_flight,
            user_create_permits: write_admission.user_create_permits,
            user_create_queue_wait_seconds: write_admission.user_create_queue_wait_seconds,
            user_create_shed_total: write_admission.user_create_shed_total,
            storage_writes_in_flight: write_admission.storage_writes_in_flight,
            storage_write_permits: write_admission.storage_write_permits,
            storage_writes_shed_total: write_admission.storage_writes_shed_total,
            connections_refused_per_ip_total: request.connections_refused_per_ip_total,
            control_epoch_bump_failures_total: cluster.control_epoch_bump_failures_total,
            control_epoch_bumps_owed: cluster.control_epoch_bumps_owed,
            raft_log_unencrypted: cluster.raft_log_unencrypted,
            cluster_forwarded_writes_total: cluster.cluster_forwarded_writes_total,
        }
    }

    pub fn record_forwarded_write(&self, outcome: ForwardedWriteOutcomeLabel) {
        self.cluster_forwarded_writes_total
            .with_label_values(&[outcome.as_str()])
            .inc();
    }

    #[must_use]
    pub fn forwarded_writes(&self, outcome: ForwardedWriteOutcomeLabel) -> u64 {
        self.cluster_forwarded_writes_total
            .with_label_values(&[outcome.as_str()])
            .get()
    }

    #[inline]
    pub fn inc_get_hot_hit(&self) {
        self.storage_get_hot_hit.inc();
    }

    pub fn adjust_memtable_size(&self, state: MemtableStateLabel, entries: i64, bytes: i64) {
        let i = state.index();
        if entries != 0 {
            self.memtable_entries_by_state[i].add(entries);
        }
        if bytes != 0 {
            self.memtable_bytes_by_state[i].add(bytes);
        }
    }

    #[must_use]
    pub fn memtable_entries(&self, state: MemtableStateLabel) -> i64 {
        self.memtable_entries_by_state[state.index()].get()
    }

    #[must_use]
    pub fn memtable_bytes(&self, state: MemtableStateLabel) -> i64 {
        self.memtable_bytes_by_state[state.index()].get()
    }

    pub fn record_get_fallthrough(
        &self,
        outcome: &str,
        elapsed: std::time::Duration,
        ssts_probed: u32,
    ) {
        self.storage_get_total.with_label_values(&[outcome]).inc();
        self.storage_get_duration_seconds
            .with_label_values(&[outcome])
            .observe(elapsed.as_secs_f64());
        self.storage_get_ssts_probed.observe(f64::from(ssts_probed));
    }

    pub fn mark_rate_limiters_disabled(&self, reason: &str) {
        self.rate_limiters_disabled
            .with_label_values(&[reason])
            .set(1.0);
    }

    pub fn mark_wal_write_fenced(&self, reason: &str) {
        self.wal_write_fenced.with_label_values(&[reason]).set(1.0);
    }

    pub fn set_config_not_applied(&self, not_applied: bool) {
        self.config_not_applied.set(i64::from(not_applied));
    }

    pub fn set_cluster_settings_differ(&self, count: usize) {
        self.cluster_settings_differ
            .set(i64::try_from(count).unwrap_or(i64::MAX));
    }

    pub fn render(&self) -> String {
        use prometheus::Encoder as _;
        let encoder = prometheus::TextEncoder::new();
        let families = self.registry.gather();
        let mut buf = Vec::new();
        if let Err(e) = encoder.encode(&families, &mut buf) {
            tracing::error!(error = %e, "failed to encode Prometheus metrics");
            return String::new();
        }
        String::from_utf8(buf).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocatorStats {
    pub allocated: u64,
    pub active: u64,
    pub resident: u64,
    pub metadata: u64,
    pub retained: u64,
    pub tcache: u64,
}

impl Metrics {
    pub fn export_allocator_stats(
        &self,
        source: fn() -> Option<AllocatorStats>,
    ) -> prometheus::Result<()> {
        self.registry
            .register(Box::new(AllocatorCollector::new(source)))
    }
}

impl Metrics {
    pub(crate) fn count_sign_in(&self, realm_id: &crate::core::RealmId, outcome: &str) {
        self.auth_attempts_total
            .with_label_values(&[realm_id.as_uuid().to_string().as_str(), outcome])
            .inc();
    }

    pub(crate) fn set_active_sessions(&self, sessions: u64) {
        self.active_sessions.set(gauge_value(sessions));
    }

    pub fn record_compaction(
        &self,
        kind: CompactionKindLabel,
        merged: Result<usize, ()>,
        elapsed: std::time::Duration,
        now: crate::core::Timestamp,
    ) {
        match merged {
            Ok(0) => {}
            Ok(_) => {
                self.storage_compactions_total
                    .with_label_values(&[kind.as_str(), "ok"])
                    .inc();
                self.storage_compaction_duration_seconds
                    .with_label_values(&[kind.as_str()])
                    .observe(elapsed.as_secs_f64());
                self.storage_compaction_last_success_timestamp_seconds.set(
                    std::time::Duration::from_micros(
                        u64::try_from(now.as_micros()).unwrap_or_default(),
                    )
                    .as_secs_f64(),
                );
            }
            Err(()) => self
                .storage_compactions_total
                .with_label_values(&[kind.as_str(), "error"])
                .inc(),
        }
    }

    pub fn export_data_dir_space(&self, data_dir: std::path::PathBuf) -> prometheus::Result<()> {
        self.registry
            .register(Box::new(DataDirSpaceCollector::new(data_dir)))
    }
}

impl Metrics {
    pub fn register(&self, collector: Box<dyn Collector>) -> prometheus::Result<()> {
        self.registry.register(collector)
    }
}

struct DataDirSpaceCollector {
    data_dir: std::path::PathBuf,
    available: IntGauge,
    total: IntGauge,
}

impl DataDirSpaceCollector {
    fn new(data_dir: std::path::PathBuf) -> Self {
        let gauge =
            |name: &str, help: &str| IntGauge::new(name, help).expect("metric descriptor is valid");
        Self {
            data_dir,
            available: gauge(
                "hearth_storage_data_dir_available_bytes",
                "Bytes free for Hearth on the file system that holds the data directory",
            ),
            total: gauge(
                "hearth_storage_data_dir_total_bytes",
                "Size in bytes of the file system that holds the data directory",
            ),
        }
    }
}

impl Collector for DataDirSpaceCollector {
    fn desc(&self) -> Vec<&Desc> {
        [&self.available, &self.total]
            .into_iter()
            .flat_map(Collector::desc)
            .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let (Ok(available), Ok(total)) = (
            fs2::available_space(&self.data_dir),
            fs2::total_space(&self.data_dir),
        ) else {
            return Vec::new();
        };
        self.available.set(gauge_value(available));
        self.total.set(gauge_value(total));
        [&self.available, &self.total]
            .into_iter()
            .flat_map(Collector::collect)
            .collect()
    }
}

struct AllocatorCollector {
    source: fn() -> Option<AllocatorStats>,
    allocated: IntGauge,
    active: IntGauge,
    resident: IntGauge,
    metadata: IntGauge,
    retained: IntGauge,
    tcache: IntGauge,
}

impl AllocatorCollector {
    fn new(source: fn() -> Option<AllocatorStats>) -> Self {
        let gauge =
            |name: &str, help: &str| IntGauge::new(name, help).expect("metric descriptor is valid");
        Self {
            source,
            allocated: gauge(
                "hearth_allocator_allocated_bytes",
                "Bytes in the allocations the process holds, as its allocator reports",
            ),
            active: gauge(
                "hearth_allocator_active_bytes",
                "Bytes in the allocator's pages that hold live allocations",
            ),
            resident: gauge(
                "hearth_allocator_resident_bytes",
                "Bytes of the allocator's pages in physical memory, freed pages not yet \
                 returned to the system included",
            ),
            metadata: gauge(
                "hearth_allocator_metadata_bytes",
                "Bytes of the allocator's own bookkeeping",
            ),
            retained: gauge(
                "hearth_allocator_retained_bytes",
                "Bytes of address space the allocator returned to the system and keeps \
                 mapped for reuse",
            ),
            tcache: gauge(
                "hearth_allocator_tcache_bytes",
                "Bytes of freed allocations that the allocator's thread caches keep for \
                 reuse, counted in hearth_allocator_allocated_bytes",
            ),
        }
    }

    fn gauges(&self) -> [&IntGauge; 6] {
        [
            &self.allocated,
            &self.active,
            &self.resident,
            &self.metadata,
            &self.retained,
            &self.tcache,
        ]
    }
}

impl Collector for AllocatorCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.gauges()
            .into_iter()
            .flat_map(Collector::desc)
            .collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let Some(stats) = (self.source)() else {
            return Vec::new();
        };
        let values = [
            stats.allocated,
            stats.active,
            stats.resident,
            stats.metadata,
            stats.retained,
            stats.tcache,
        ];
        for (gauge, bytes) in self.gauges().into_iter().zip(values) {
            gauge.set(gauge_value(bytes));
        }
        self.gauges()
            .into_iter()
            .flat_map(Collector::collect)
            .collect()
    }
}

#[must_use]
pub fn gauge_value<T: TryInto<i64>>(n: T) -> i64 {
    n.try_into().unwrap_or(i64::MAX)
}

static INSTANCE: OnceLock<Metrics> = OnceLock::new();

pub fn metrics() -> &'static Metrics {
    INSTANCE.get_or_init(Metrics::new)
}

#[cfg(test)]
mod tests {
    use super::{AllocatorStats, ForwardedWriteOutcomeLabel, MemtableStateLabel, Metrics};

    #[test]
    fn forwarded_write_outcomes_are_a_closed_pre_created_set() {
        let metrics = Metrics::new();
        let rendered = metrics.render();
        for label in ForwardedWriteOutcomeLabel::ALL {
            let series = format!(
                "hearth_cluster_forwarded_writes_total{{outcome=\"{}\"}} 0",
                label.as_str()
            );
            assert!(
                rendered.contains(&series),
                "missing {series} in:\n{rendered}"
            );
        }
        metrics.record_forwarded_write(ForwardedWriteOutcomeLabel::OutcomeUnknown);
        metrics.record_forwarded_write(ForwardedWriteOutcomeLabel::OutcomeUnknown);
        assert_eq!(
            metrics.forwarded_writes(ForwardedWriteOutcomeLabel::OutcomeUnknown),
            2
        );
        assert_eq!(
            metrics.forwarded_writes(ForwardedWriteOutcomeLabel::Committed),
            0
        );
    }

    #[test]
    fn storage_size_gauges_are_pre_created_and_move_per_state() {
        let metrics = Metrics::new();
        let rendered = metrics.render();
        for state in MemtableStateLabel::ALL {
            for family in [
                "hearth_storage_memtable_entries",
                "hearth_storage_memtable_bytes",
            ] {
                let series = format!("{family}{{state=\"{}\"}} 0", state.as_str());
                assert!(
                    rendered.contains(&series),
                    "missing {series} in:\n{rendered}"
                );
            }
        }
        for gauge in [
            "hearth_storage_hot_tier_entries",
            "hearth_storage_hot_tier_bytes",
            "hearth_storage_block_cache_bytes",
        ] {
            assert!(
                rendered.contains(&format!("\n{gauge} 0")),
                "missing {gauge} in:\n{rendered}"
            );
        }

        metrics.adjust_memtable_size(MemtableStateLabel::Flushing, 3, 120);
        metrics.adjust_memtable_size(MemtableStateLabel::Flushing, -1, -40);
        assert_eq!(
            (
                metrics.memtable_entries(MemtableStateLabel::Flushing),
                metrics.memtable_bytes(MemtableStateLabel::Flushing),
            ),
            (2, 80)
        );
        assert_eq!(
            (
                metrics.memtable_entries(MemtableStateLabel::Active),
                metrics.memtable_bytes(MemtableStateLabel::Active),
            ),
            (0, 0)
        );
    }

    #[test]
    fn allocator_gauges_report_the_installed_reader() {
        const GAUGES: [&str; 6] = [
            "hearth_allocator_allocated_bytes",
            "hearth_allocator_active_bytes",
            "hearth_allocator_resident_bytes",
            "hearth_allocator_metadata_bytes",
            "hearth_allocator_retained_bytes",
            "hearth_allocator_tcache_bytes",
        ];
        let metrics = Metrics::new();
        let before = metrics.render();
        assert!(
            !before.contains("hearth_allocator_"),
            "allocator gauges before a reader is installed:\n{before}"
        );

        metrics
            .export_allocator_stats(|| {
                Some(AllocatorStats {
                    allocated: 11,
                    active: 22,
                    resident: 33,
                    metadata: 44,
                    retained: 55,
                    tcache: 66,
                })
            })
            .expect("first install");
        let rendered = metrics.render();
        for (gauge, value) in GAUGES.into_iter().zip([11, 22, 33, 44, 55, 66]) {
            assert!(
                rendered.contains(&format!("\n{gauge} {value}\n")),
                "missing {gauge} {value} in:\n{rendered}"
            );
        }

        let failing = Metrics::new();
        failing
            .export_allocator_stats(|| None)
            .expect("first install");
        let rendered = failing.render();
        assert!(
            !rendered.contains("hearth_allocator_"),
            "allocator gauges from a reader that failed:\n{rendered}"
        );
    }

    #[test]
    fn rate_limiters_disabled_gauge_absent_until_marked() {
        let metrics = Metrics::new();

        let before = metrics.render();
        assert!(
            !before.contains("hearth_rate_limiters_disabled"),
            "gauge must be absent before the escape hatch marks it, got:\n{before}"
        );

        metrics.mark_rate_limiters_disabled("load_test");
        let after = metrics.render();
        assert!(
            after.contains("hearth_rate_limiters_disabled{reason=\"load_test\"} 1"),
            "gauge must read 1 for reason=load_test once marked, got:\n{after}"
        );
    }
}
