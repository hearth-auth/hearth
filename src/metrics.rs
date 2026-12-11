use std::sync::OnceLock;

use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{
    Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, Opts, Registry,
};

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

    pub active_sessions: Gauge,

    pub storage_operation_duration_seconds: HistogramVec,

    pub audit_integrity_failures_total: Counter,

    pub agent_delegation_total: CounterVec,

    pub agent_approval_total: CounterVec,

    pub agent_aat_issued_total: CounterVec,

    pub agent_aat_revoked_total: CounterVec,

    pub agent_txn_token_total: CounterVec,

    pub rate_limiters_disabled: GaugeVec,

    pub wal_write_fenced: GaugeVec,

    pub storage_get_total: CounterVec,

    storage_get_hot_hit: Counter,

    pub storage_get_duration_seconds: HistogramVec,

    pub storage_get_ssts_probed: Histogram,

    pub storage_hot_tier_evictions_total: Counter,

    pub storage_hot_tier_promotions_total: Counter,

    pub storage_hot_tier_evictions_by_realm_total: CounterVec,

    pub storage_hot_tier_promotions_by_realm_total: CounterVec,

    pub storage_hot_tier_stale_fills_discarded_total: Counter,

    pub storage_sst_files: Gauge,

    pub storage_sst_reader_bytes: Gauge,

    pub storage_wal_fsync_duration_seconds: Histogram,

    pub storage_compactions_total: CounterVec,

    pub storage_compaction_duration_seconds: HistogramVec,

    pub storage_compaction_last_success_timestamp_seconds: Gauge,

    pub storage_memtable_entries: GaugeVec,

    pub storage_memtable_bytes: GaugeVec,

    memtable_entries_by_state: [Gauge; 2],

    memtable_bytes_by_state: [Gauge; 2],

    pub storage_hot_tier_entries: Gauge,

    pub storage_hot_tier_bytes: Gauge,

    pub storage_block_cache_bytes: Gauge,

    pub kdf_in_flight: Gauge,

    pub kdf_admin_in_flight: Gauge,

    pub kdf_permits: Gauge,

    pub kdf_admin_permits: Gauge,

    pub kdf_queue_wait_seconds: Histogram,

    pub kdf_compute_seconds: Histogram,

    pub kdf_shed_total: Counter,

    pub kdf_admin_shed_total: Counter,

    pub user_create_in_flight: Gauge,

    pub user_create_permits: Gauge,

    pub user_create_queue_wait_seconds: Histogram,

    pub user_create_shed_total: Counter,

    pub storage_writes_in_flight: Gauge,

    pub storage_write_permits: Gauge,

    pub storage_writes_shed_total: Counter,

    pub control_epoch_bump_failures_total: Counter,
    pub control_epoch_bumps_owed: Gauge,

    pub cluster_forwarded_writes_total: CounterVec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedWriteOutcomeLabel {
    Committed,
    NotAppliedLocally,
    NotLeader,
    Unreachable,
    Busy,
    Rejected,
    OutcomeUnknown,
}

impl ForwardedWriteOutcomeLabel {
    pub const ALL: [Self; 7] = [
        Self::Committed,
        Self::NotAppliedLocally,
        Self::NotLeader,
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
    #[allow(clippy::too_many_lines)]
    fn new() -> Self {
        let registry = Registry::new();

        let http_request_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "hearth_http_request_duration_seconds",
                "HTTP request latency in seconds",
            )
            .buckets(HTTP_BUCKETS.to_vec()),
            &["method", "route", "status"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(http_request_duration_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let auth_attempts_total = CounterVec::new(
            Opts::new(
                "hearth_auth_attempts_total",
                "Total authentication attempts, labelled by outcome",
            ),
            &["realm", "outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(auth_attempts_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let tokens_issued_total = CounterVec::new(
            Opts::new(
                "hearth_tokens_issued_total",
                "Total tokens issued, labelled by grant type",
            ),
            &["realm", "grant_type"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(tokens_issued_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let active_sessions = Gauge::new(
            "hearth_active_sessions",
            "Instantaneous count of active sessions across all realms",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(active_sessions.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_operation_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "hearth_storage_operation_duration_seconds",
                "Storage write and scan operation latency in seconds",
            )
            .buckets(STORAGE_BUCKETS.to_vec()),
            &["operation"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_operation_duration_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let audit_integrity_failures_total = Counter::new(
            "hearth_audit_integrity_failures_total",
            "Total audit chain integrity verification failures detected",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(audit_integrity_failures_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let agent_delegation_total = CounterVec::new(
            Opts::new(
                "hearth_agent_delegation_total",
                "Total agent delegation token exchanges",
            ),
            &["realm", "outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(agent_delegation_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let agent_approval_total = CounterVec::new(
            Opts::new(
                "hearth_agent_approval_total",
                "Total approval request state transitions",
            ),
            &["realm", "transition"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(agent_approval_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let agent_aat_issued_total = CounterVec::new(
            Opts::new(
                "hearth_agent_aat_issued_total",
                "Total Attenuating Authorization Tokens issued or derived",
            ),
            &["realm", "kind"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(agent_aat_issued_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let agent_aat_revoked_total = CounterVec::new(
            Opts::new("hearth_agent_aat_revoked_total", "Total AAT revocations"),
            &["realm"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(agent_aat_revoked_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let agent_txn_token_total = CounterVec::new(
            Opts::new(
                "hearth_agent_txn_token_total",
                "Total transaction token operations",
            ),
            &["realm", "op"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(agent_txn_token_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let rate_limiters_disabled = GaugeVec::new(
            Opts::new(
                "hearth_rate_limiters_disabled",
                "Set to 1 when all request-rate limiters are disabled (load-test escape hatch)",
            ),
            &["reason"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(rate_limiters_disabled.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let wal_write_fenced = GaugeVec::new(
            Opts::new(
                "hearth_wal_write_fenced",
                "Set to 1 when the WAL write fence is engaged and every write is refused",
            ),
            &["reason"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(wal_write_fenced.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_get_total = CounterVec::new(
            Opts::new(
                "hearth_storage_get_total",
                "Total storage get operations, labelled by satisfying tier",
            ),
            &["outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_get_total.clone()))
            .expect("metric registration succeeds on a fresh registry");
        let storage_get_hot_hit = storage_get_total.with_label_values(&["hot_hit"]);
        let _ = storage_get_total.with_label_values(&["memtable_hit"]);
        let _ = storage_get_total.with_label_values(&["sst_hit"]);
        let _ = storage_get_total.with_label_values(&["miss"]);

        let storage_get_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "hearth_storage_get_duration_seconds",
                "Storage get fall-through latency in seconds (excludes hot-tier hits)",
            )
            .buckets(GET_BUCKETS.to_vec()),
            &["outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_get_duration_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_get_ssts_probed = Histogram::with_opts(
            HistogramOpts::new(
                "hearth_storage_get_ssts_probed",
                "Number of SST files probed per fall-through get",
            )
            .buckets(SST_PROBE_BUCKETS.to_vec()),
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_get_ssts_probed.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_evictions_total = Counter::new(
            "hearth_storage_hot_tier_evictions_total",
            "Total hot-tier evictions (clock-sweep and capacity-driven)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_evictions_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_promotions_total = Counter::new(
            "hearth_storage_hot_tier_promotions_total",
            "Total hot-tier promotions admitted (write lock taken and entry inserted)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_promotions_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_evictions_by_realm_total = CounterVec::new(
            Opts::new(
                "hearth_storage_hot_tier_evictions_by_realm_total",
                "Hot-tier evictions, labelled by the realm that owned the evicted key",
            ),
            &["realm"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_evictions_by_realm_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_promotions_by_realm_total = CounterVec::new(
            Opts::new(
                "hearth_storage_hot_tier_promotions_by_realm_total",
                "Hot-tier promotions admitted, labelled by realm",
            ),
            &["realm"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_promotions_by_realm_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_stale_fills_discarded_total = Counter::new(
            "hearth_storage_hot_tier_stale_fills_discarded_total",
            "Hot-tier fills discarded because a delete or update invalidated \
             the tier between the authoritative read and the fill",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(
                storage_hot_tier_stale_fills_discarded_total.clone(),
            ))
            .expect("metric registration succeeds on a fresh registry");

        let storage_sst_files = Gauge::new(
            "hearth_storage_sst_files",
            "Live SST file count backing the storage engine",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_sst_files.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_sst_reader_bytes = Gauge::new(
            "hearth_storage_sst_reader_bytes",
            "Heap held by the live SST readers: v4 partition lists, v3 block indexes and Bloom \
             filters, and key ranges",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_sst_reader_bytes.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_wal_fsync_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "hearth_storage_wal_fsync_duration_seconds",
                "WAL group-commit fsync latency in seconds, one observation per commit batch",
            )
            .buckets(WAL_FSYNC_BUCKETS.to_vec()),
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_wal_fsync_duration_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_compactions_total = CounterVec::new(
            Opts::new(
                "hearth_storage_compactions_total",
                "SST compactions that merged files, by kind and outcome",
            ),
            &["kind", "outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_compactions_total.clone()))
            .expect("metric registration succeeds on a fresh registry");
        for kind in CompactionKindLabel::ALL {
            for outcome in ["ok", "error"] {
                let _ = storage_compactions_total.with_label_values(&[kind.as_str(), outcome]);
            }
        }

        let storage_compaction_duration_seconds = HistogramVec::new(
            HistogramOpts::new(
                "hearth_storage_compaction_duration_seconds",
                "Duration in seconds of the SST compactions that merged files and succeeded",
            )
            .buckets(COMPACTION_BUCKETS.to_vec()),
            &["kind"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_compaction_duration_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");
        for kind in CompactionKindLabel::ALL {
            let _ = storage_compaction_duration_seconds.with_label_values(&[kind.as_str()]);
        }

        let storage_compaction_last_success_timestamp_seconds = Gauge::new(
            "hearth_storage_compaction_last_success_timestamp_seconds",
            "Unix time in seconds of the last SST compaction that merged files and succeeded",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(
                storage_compaction_last_success_timestamp_seconds.clone(),
            ))
            .expect("metric registration succeeds on a fresh registry");

        let storage_memtable_entries = GaugeVec::new(
            Opts::new(
                "hearth_storage_memtable_entries",
                "Entries held by the storage memtable (active map, or the map flushing to an SST)",
            ),
            &["state"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_memtable_entries.clone()))
            .expect("metric registration succeeds on a fresh registry");
        let memtable_entries_by_state = MemtableStateLabel::ALL
            .map(|state| storage_memtable_entries.with_label_values(&[state.as_str()]));

        let storage_memtable_bytes = GaugeVec::new(
            Opts::new(
                "hearth_storage_memtable_bytes",
                "Estimated bytes held by the storage memtable (active map, or the map flushing \
                 to an SST)",
            ),
            &["state"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_memtable_bytes.clone()))
            .expect("metric registration succeeds on a fresh registry");
        let memtable_bytes_by_state = MemtableStateLabel::ALL
            .map(|state| storage_memtable_bytes.with_label_values(&[state.as_str()]));

        let storage_hot_tier_entries = Gauge::new(
            "hearth_storage_hot_tier_entries",
            "Live hot-tier entry count",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_entries.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_hot_tier_bytes = Gauge::new(
            "hearth_storage_hot_tier_bytes",
            "Heap held by the hot tier's shard maps: tables plus cached keys and values",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_hot_tier_bytes.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_block_cache_bytes = Gauge::new(
            "hearth_storage_block_cache_bytes",
            "Bytes the block cache charges against storage.block_cache_bytes",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_block_cache_bytes.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_in_flight = Gauge::new(
            "hearth_kdf_in_flight",
            "Argon2id operations currently executing (holding an admission permit)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_in_flight.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_admin_in_flight = Gauge::new(
            "hearth_kdf_admin_in_flight",
            "Argon2id operations currently executing on the admin-reserved pool",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_admin_in_flight.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_permits = Gauge::new(
            "hearth_kdf_permits",
            "Configured maximum concurrent Argon2id operations (permit count)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_permits.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_admin_permits = Gauge::new(
            "hearth_kdf_admin_permits",
            "Configured maximum concurrent Argon2id operations reserved for admin login",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_admin_permits.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_queue_wait_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "hearth_kdf_queue_wait_seconds",
                "Seconds spent waiting for a KDF admission permit (successful acquisitions only)",
            )
            .buckets(KDF_QUEUE_WAIT_BUCKETS.to_vec()),
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_queue_wait_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_compute_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "hearth_kdf_compute_seconds",
                "Wall-clock seconds for one Argon2id operation (excludes queue wait)",
            )
            .buckets(KDF_COMPUTE_BUCKETS.to_vec()),
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_compute_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_shed_total = Counter::new(
            "hearth_kdf_shed_total",
            "Total Argon2id operations shed (503/Retry-After) due to a full KDF queue",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_shed_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let kdf_admin_shed_total = Counter::new(
            "hearth_kdf_admin_shed_total",
            "Total Argon2id operations shed (503/Retry-After) on the admin-reserved KDF pool",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(kdf_admin_shed_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let user_create_in_flight = Gauge::new(
            "hearth_user_create_in_flight",
            "User creates currently holding a user-create admission permit",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(user_create_in_flight.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let user_create_permits = Gauge::new(
            "hearth_user_create_permits",
            "Configured maximum concurrent user creates (permit count)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(user_create_permits.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let user_create_queue_wait_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "hearth_user_create_queue_wait_seconds",
                "Seconds a user create waited for an admission permit (successful acquisitions only)",
            )
            .buckets(KDF_QUEUE_WAIT_BUCKETS.to_vec()),
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(user_create_queue_wait_seconds.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let user_create_shed_total = Counter::new(
            "hearth_user_create_shed_total",
            "Total user creates shed (503/Retry-After) because the user-create admission limit was full",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(user_create_shed_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_writes_in_flight = Gauge::new(
            "hearth_storage_writes_in_flight",
            "Single-node storage writes in progress (each holds a thread)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_writes_in_flight.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_write_permits = Gauge::new(
            "hearth_storage_write_permits",
            "Configured maximum single-node storage writes in progress",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_write_permits.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let storage_writes_shed_total = Counter::new(
            "hearth_storage_writes_shed_total",
            "Total single-node storage writes refused (503/Retry-After) because the write limit was full",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(storage_writes_shed_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let control_epoch_bump_failures_total = Counter::new(
            "hearth_control_epoch_bump_failures_total",
            "Control-epoch bumps that could not be persisted (other nodes miss the control \
             until the next successful bump)",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(control_epoch_bump_failures_total.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let control_epoch_bumps_owed = Gauge::new(
            "hearth_control_epoch_bumps_owed",
            "Controls whose control-epoch bump failed and is being retried; other nodes do \
             not enforce them until it succeeds",
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(control_epoch_bumps_owed.clone()))
            .expect("metric registration succeeds on a fresh registry");

        let cluster_forwarded_writes_total = CounterVec::new(
            Opts::new(
                "hearth_cluster_forwarded_writes_total",
                "Writes a cluster follower forwarded to the Raft leader, by outcome",
            ),
            &["outcome"],
        )
        .expect("metric descriptor is valid");
        registry
            .register(Box::new(cluster_forwarded_writes_total.clone()))
            .expect("metric registration succeeds on a fresh registry");
        for label in ForwardedWriteOutcomeLabel::ALL {
            let _ = cluster_forwarded_writes_total.with_label_values(&[label.as_str()]);
        }

        Self {
            registry,
            http_request_duration_seconds,
            auth_attempts_total,
            tokens_issued_total,
            active_sessions,
            storage_operation_duration_seconds,
            audit_integrity_failures_total,
            agent_delegation_total,
            agent_approval_total,
            agent_aat_issued_total,
            agent_aat_revoked_total,
            agent_txn_token_total,
            rate_limiters_disabled,
            wal_write_fenced,
            storage_get_total,
            storage_get_hot_hit,
            storage_get_duration_seconds,
            storage_get_ssts_probed,
            storage_hot_tier_evictions_total,
            storage_hot_tier_promotions_total,
            storage_hot_tier_evictions_by_realm_total,
            storage_hot_tier_promotions_by_realm_total,
            storage_hot_tier_stale_fills_discarded_total,
            storage_sst_files,
            storage_sst_reader_bytes,
            storage_wal_fsync_duration_seconds,
            storage_compactions_total,
            storage_compaction_duration_seconds,
            storage_compaction_last_success_timestamp_seconds,
            storage_memtable_entries,
            storage_memtable_bytes,
            memtable_entries_by_state,
            memtable_bytes_by_state,
            storage_hot_tier_entries,
            storage_hot_tier_bytes,
            storage_block_cache_bytes,
            kdf_in_flight,
            kdf_admin_in_flight,
            kdf_permits,
            kdf_admin_permits,
            kdf_queue_wait_seconds,
            kdf_compute_seconds,
            kdf_shed_total,
            kdf_admin_shed_total,
            user_create_in_flight,
            user_create_permits,
            user_create_queue_wait_seconds,
            user_create_shed_total,
            storage_writes_in_flight,
            storage_write_permits,
            storage_writes_shed_total,
            control_epoch_bump_failures_total,
            control_epoch_bumps_owed,
            cluster_forwarded_writes_total,
        }
    }

    pub fn record_forwarded_write(&self, outcome: ForwardedWriteOutcomeLabel) {
        self.cluster_forwarded_writes_total
            .with_label_values(&[outcome.as_str()])
            .inc();
    }

    #[must_use]
    pub fn forwarded_writes(&self, outcome: ForwardedWriteOutcomeLabel) -> u64 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = self
            .cluster_forwarded_writes_total
            .with_label_values(&[outcome.as_str()])
            .get() as u64;
        n
    }

    #[inline]
    pub fn inc_get_hot_hit(&self) {
        self.storage_get_hot_hit.inc();
    }

    pub fn adjust_memtable_size(&self, state: MemtableStateLabel, entries: f64, bytes: f64) {
        let i = state.index();
        if entries != 0.0 {
            self.memtable_entries_by_state[i].add(entries);
        }
        if bytes != 0.0 {
            self.memtable_bytes_by_state[i].add(bytes);
        }
    }

    #[must_use]
    pub fn memtable_entries(&self, state: MemtableStateLabel) -> f64 {
        self.memtable_entries_by_state[state.index()].get()
    }

    #[must_use]
    pub fn memtable_bytes(&self, state: MemtableStateLabel) -> f64 {
        self.memtable_bytes_by_state[state.index()].get()
    }

    pub fn record_get_fallthrough(
        &self,
        outcome: &str,
        elapsed: std::time::Duration,
        ssts_probed: u64,
    ) {
        self.storage_get_total.with_label_values(&[outcome]).inc();
        self.storage_get_duration_seconds
            .with_label_values(&[outcome])
            .observe(elapsed.as_secs_f64());
        #[allow(clippy::cast_precision_loss)]
        self.storage_get_ssts_probed.observe(ssts_probed as f64);
    }

    pub fn mark_rate_limiters_disabled(&self, reason: &str) {
        self.rate_limiters_disabled
            .with_label_values(&[reason])
            .set(1.0);
    }

    pub fn mark_wal_write_fenced(&self, reason: &str) {
        self.wal_write_fenced.with_label_values(&[reason]).set(1.0);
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
    pub fn record_compaction(
        &self,
        kind: CompactionKindLabel,
        merged: Result<usize, ()>,
        elapsed: std::time::Duration,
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
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                self.storage_compaction_last_success_timestamp_seconds
                    .set(now.as_secs_f64());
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
    pub fn export_backup_status(&self, data_dir: std::path::PathBuf) -> prometheus::Result<()> {
        self.registry
            .register(Box::new(BackupStatusCollector::new(data_dir)))
    }
}

struct BackupStatusCollector {
    data_dir: std::path::PathBuf,
    last_success: GaugeVec,
}

impl BackupStatusCollector {
    fn new(data_dir: std::path::PathBuf) -> Self {
        Self {
            data_dir,
            last_success: GaugeVec::new(
                Opts::new(
                    "hearth_backup_last_success_timestamp_seconds",
                    "Unix time of the last successful backup, by source (online: POST \
                     /admin/backup, offline: hearth backup create); 0 if none",
                ),
                &["source"],
            )
            .expect("metric descriptor is valid"),
        }
    }
}

impl Collector for BackupStatusCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.last_success.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        use crate::backup::marker::{last_success, BackupSource};
        for source in BackupSource::ALL {
            #[allow(clippy::cast_precision_loss)]
            let secs = last_success(&self.data_dir, source).map_or(0.0, |s| s as f64);
            self.last_success
                .with_label_values(&[source.as_str()])
                .set(secs);
        }
        self.last_success.collect()
    }
}

struct DataDirSpaceCollector {
    data_dir: std::path::PathBuf,
    available: Gauge,
    total: Gauge,
}

impl DataDirSpaceCollector {
    fn new(data_dir: std::path::PathBuf) -> Self {
        let gauge =
            |name: &str, help: &str| Gauge::new(name, help).expect("metric descriptor is valid");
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
        #[allow(clippy::cast_precision_loss)]
        {
            self.available.set(available as f64);
            self.total.set(total as f64);
        }
        [&self.available, &self.total]
            .into_iter()
            .flat_map(Collector::collect)
            .collect()
    }
}

struct AllocatorCollector {
    source: fn() -> Option<AllocatorStats>,
    allocated: Gauge,
    active: Gauge,
    resident: Gauge,
    metadata: Gauge,
    retained: Gauge,
    tcache: Gauge,
}

impl AllocatorCollector {
    fn new(source: fn() -> Option<AllocatorStats>) -> Self {
        let gauge =
            |name: &str, help: &str| Gauge::new(name, help).expect("metric descriptor is valid");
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

    fn gauges(&self) -> [&Gauge; 6] {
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
            #[allow(clippy::cast_precision_loss)]
            gauge.set(bytes as f64);
        }
        self.gauges()
            .into_iter()
            .flat_map(Collector::collect)
            .collect()
    }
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

        metrics.adjust_memtable_size(MemtableStateLabel::Flushing, 3.0, 120.0);
        metrics.adjust_memtable_size(MemtableStateLabel::Flushing, -1.0, -40.0);
        assert_eq!(
            (
                metrics.memtable_entries(MemtableStateLabel::Flushing),
                metrics.memtable_bytes(MemtableStateLabel::Flushing),
            ),
            (2.0, 80.0)
        );
        assert_eq!(
            (
                metrics.memtable_entries(MemtableStateLabel::Active),
                metrics.memtable_bytes(MemtableStateLabel::Active),
            ),
            (0.0, 0.0)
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
