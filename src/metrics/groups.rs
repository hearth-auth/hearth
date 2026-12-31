use prometheus::{
    Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter,
    IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
};

use super::{
    CompactionKindLabel, ForwardedWriteOutcomeLabel, MemtableStateLabel, COMPACTION_BUCKETS,
    GET_BUCKETS, HTTP_BUCKETS, KDF_COMPUTE_BUCKETS, KDF_QUEUE_WAIT_BUCKETS, SST_PROBE_BUCKETS,
    STORAGE_BUCKETS, WAL_FSYNC_BUCKETS,
};

pub(super) struct RequestMetrics {
    pub(super) http_request_duration_seconds: HistogramVec,
    pub(super) auth_attempts_total: CounterVec,
    pub(super) tokens_issued_total: CounterVec,
    pub(super) active_sessions: IntGauge,
    pub(super) storage_operation_duration_seconds: HistogramVec,
    pub(super) connections_refused_per_ip_total: Counter,
    pub(super) audit_integrity_failures_total: Counter,
}

pub(super) struct AgentAndFlagMetrics {
    pub(super) agent_delegation_total: CounterVec,
    pub(super) agent_approval_total: CounterVec,
    pub(super) agent_aat_issued_total: CounterVec,
    pub(super) agent_aat_revoked_total: CounterVec,
    pub(super) agent_txn_token_total: CounterVec,
    pub(super) rate_limiters_disabled: GaugeVec,
    pub(super) wal_write_fenced: GaugeVec,
    pub(super) config_not_applied: IntGauge,
    pub(super) cluster_settings_differ: IntGauge,
}

pub(super) struct StorageReadMetrics {
    pub(super) get_total: CounterVec,
    pub(super) get_hot_hit: Counter,
    pub(super) get_duration_seconds: HistogramVec,
    pub(super) get_ssts_probed: Histogram,
    pub(super) hot_tier_evictions_total: Counter,
    pub(super) hot_tier_promotions_total: IntCounter,
    pub(super) hot_tier_evictions_by_realm_total: CounterVec,
    pub(super) hot_tier_promotions_by_realm_total: CounterVec,
    pub(super) hot_tier_stale_fills_discarded_total: Counter,
}

pub(super) struct StorageFileMetrics {
    pub(super) sst_files: IntGauge,
    pub(super) sst_reader_bytes: IntGauge,
    pub(super) disk_full: IntGauge,
    pub(super) old_keys: IntGauge,
    pub(super) wal_fsync_duration_seconds: Histogram,
    pub(super) compactions_total: CounterVec,
    pub(super) compaction_duration_seconds: HistogramVec,
    pub(super) compaction_last_success_timestamp_seconds: Gauge,
}

pub(super) struct StorageMemoryMetrics {
    pub(super) storage_memtable_entries: IntGaugeVec,
    pub(super) memtable_entries_by_state: [IntGauge; 2],
    pub(super) storage_memtable_bytes: IntGaugeVec,
    pub(super) memtable_bytes_by_state: [IntGauge; 2],
    pub(super) storage_hot_tier_entries: IntGauge,
    pub(super) storage_hot_tier_bytes: IntGauge,
    pub(super) storage_block_cache_bytes: IntGauge,
}

pub(super) struct KdfMetrics {
    pub(super) in_flight: Gauge,
    pub(super) admin_in_flight: Gauge,
    pub(super) permits: IntGauge,
    pub(super) admin_permits: IntGauge,
    pub(super) queue_wait_seconds: Histogram,
    pub(super) compute_seconds: Histogram,
    pub(super) shed_total: Counter,
    pub(super) admin_shed_total: Counter,
    pub(super) trusted_admitted_total: Counter,
}

pub(super) struct WriteAdmissionMetrics {
    pub(super) user_create_in_flight: Gauge,
    pub(super) user_create_permits: IntGauge,
    pub(super) user_create_queue_wait_seconds: Histogram,
    pub(super) user_create_shed_total: Counter,
    pub(super) storage_writes_in_flight: Gauge,
    pub(super) storage_write_permits: IntGauge,
    pub(super) storage_writes_shed_total: Counter,
}

pub(super) struct ClusterMetrics {
    pub(super) control_epoch_bump_failures_total: Counter,
    pub(super) control_epoch_bumps_owed: IntGauge,
    pub(super) raft_log_unencrypted: IntGauge,
    pub(super) cluster_forwarded_writes_total: IntCounterVec,
}

pub(super) fn request_metrics(registry: &Registry) -> RequestMetrics {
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

    let active_sessions = IntGauge::new(
        "hearth_active_sessions",
        "Stored sessions of all realms that have not ended, counted at each scrape",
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

    let connections_refused_per_ip_total = Counter::new(
        "hearth_connections_refused_per_ip_total",
        "Total connections refused because their address held operational.max_connections_per_ip and none was idle",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(connections_refused_per_ip_total.clone()))
        .expect("metric registration succeeds on a fresh registry");

    RequestMetrics {
        http_request_duration_seconds,
        auth_attempts_total,
        tokens_issued_total,
        active_sessions,
        storage_operation_duration_seconds,
        connections_refused_per_ip_total,
        audit_integrity_failures_total,
    }
}

fn int_gauge(registry: &Registry, name: &str, help: &str) -> IntGauge {
    let gauge = IntGauge::new(name, help).expect("metric descriptor is valid");
    registry
        .register(Box::new(gauge.clone()))
        .expect("metric registration succeeds on a fresh registry");
    gauge
}

pub(super) fn passkey_prompt_total(registry: &Registry) -> CounterVec {
    let total = CounterVec::new(
        Opts::new(
            "hearth_passkey_prompt_total",
            "Passkey prompts after a sign-in, by what became of them",
        ),
        &["outcome"],
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(total.clone()))
        .expect("metric registration succeeds on a fresh registry");
    total
}

pub(super) fn agent_and_flag_metrics(registry: &Registry) -> AgentAndFlagMetrics {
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
    let config_not_applied = int_gauge(
        registry,
        "hearth_config_not_applied",
        "1 while a part of hearth.yaml could not be applied, else 0",
    );
    let cluster_settings_differ = int_gauge(
        registry,
        "hearth_cluster_settings_differ",
        "Settings of this node's hearth.yaml that differ from the other cluster nodes",
    );

    AgentAndFlagMetrics {
        agent_delegation_total,
        agent_approval_total,
        agent_aat_issued_total,
        agent_aat_revoked_total,
        agent_txn_token_total,
        rate_limiters_disabled,
        wal_write_fenced,
        config_not_applied,
        cluster_settings_differ,
    }
}

pub(super) fn storage_read_metrics(registry: &Registry) -> StorageReadMetrics {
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

    let storage_hot_tier_promotions_total = IntCounter::new(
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

    StorageReadMetrics {
        get_total: storage_get_total,
        get_hot_hit: storage_get_hot_hit,
        get_duration_seconds: storage_get_duration_seconds,
        get_ssts_probed: storage_get_ssts_probed,
        hot_tier_evictions_total: storage_hot_tier_evictions_total,
        hot_tier_promotions_total: storage_hot_tier_promotions_total,
        hot_tier_evictions_by_realm_total: storage_hot_tier_evictions_by_realm_total,
        hot_tier_promotions_by_realm_total: storage_hot_tier_promotions_by_realm_total,
        hot_tier_stale_fills_discarded_total: storage_hot_tier_stale_fills_discarded_total,
    }
}

pub(super) fn storage_file_metrics(registry: &Registry) -> StorageFileMetrics {
    let storage_sst_files = IntGauge::new(
        "hearth_storage_sst_files",
        "Live SST file count backing the storage engine",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_sst_files.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let storage_disk_full = IntGauge::new(
        "hearth_storage_disk_full",
        "1 while the volume of the data directory is almost full and writes that store data \
         are refused",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_disk_full.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let storage_old_keys = IntGauge::new(
        "hearth_storage_old_keys",
        "Old storage keys in hearth.keys that some file still needs after a rotation of the \
         master key",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_old_keys.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let storage_sst_reader_bytes = IntGauge::new(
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

    StorageFileMetrics {
        sst_files: storage_sst_files,
        sst_reader_bytes: storage_sst_reader_bytes,
        disk_full: storage_disk_full,
        old_keys: storage_old_keys,
        wal_fsync_duration_seconds: storage_wal_fsync_duration_seconds,
        compactions_total: storage_compactions_total,
        compaction_duration_seconds: storage_compaction_duration_seconds,
        compaction_last_success_timestamp_seconds:
            storage_compaction_last_success_timestamp_seconds,
    }
}

pub(super) fn storage_memory_metrics(registry: &Registry) -> StorageMemoryMetrics {
    let storage_memtable_entries = IntGaugeVec::new(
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

    let storage_memtable_bytes = IntGaugeVec::new(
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

    let storage_hot_tier_entries = IntGauge::new(
        "hearth_storage_hot_tier_entries",
        "Live hot-tier entry count",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_hot_tier_entries.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let storage_hot_tier_bytes = IntGauge::new(
        "hearth_storage_hot_tier_bytes",
        "Heap held by the hot tier's shard maps: tables plus cached keys and values",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_hot_tier_bytes.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let storage_block_cache_bytes = IntGauge::new(
        "hearth_storage_block_cache_bytes",
        "Bytes the block cache charges against storage.block_cache_bytes",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(storage_block_cache_bytes.clone()))
        .expect("metric registration succeeds on a fresh registry");

    StorageMemoryMetrics {
        storage_memtable_entries,
        memtable_entries_by_state,
        storage_memtable_bytes,
        memtable_bytes_by_state,
        storage_hot_tier_entries,
        storage_hot_tier_bytes,
        storage_block_cache_bytes,
    }
}

pub(super) fn kdf_metrics(registry: &Registry) -> KdfMetrics {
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

    let kdf_permits = IntGauge::new(
        "hearth_kdf_permits",
        "Configured maximum concurrent Argon2id operations (permit count)",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(kdf_permits.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let kdf_admin_permits = IntGauge::new(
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

    let kdf_trusted_admitted_total = Counter::new(
        "hearth_kdf_trusted_admitted_total",
        "Total sign-ins from a known device that the shared KDF pool admitted",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(kdf_trusted_admitted_total.clone()))
        .expect("metric registration succeeds on a fresh registry");

    KdfMetrics {
        in_flight: kdf_in_flight,
        admin_in_flight: kdf_admin_in_flight,
        permits: kdf_permits,
        admin_permits: kdf_admin_permits,
        queue_wait_seconds: kdf_queue_wait_seconds,
        compute_seconds: kdf_compute_seconds,
        shed_total: kdf_shed_total,
        admin_shed_total: kdf_admin_shed_total,
        trusted_admitted_total: kdf_trusted_admitted_total,
    }
}

pub(super) fn write_admission_metrics(registry: &Registry) -> WriteAdmissionMetrics {
    let user_create_in_flight = Gauge::new(
        "hearth_user_create_in_flight",
        "User creates currently holding a user-create admission permit",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(user_create_in_flight.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let user_create_permits = IntGauge::new(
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

    let storage_write_permits = IntGauge::new(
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

    WriteAdmissionMetrics {
        user_create_in_flight,
        user_create_permits,
        user_create_queue_wait_seconds,
        user_create_shed_total,
        storage_writes_in_flight,
        storage_write_permits,
        storage_writes_shed_total,
    }
}

pub(super) fn cluster_metrics(registry: &Registry) -> ClusterMetrics {
    let control_epoch_bump_failures_total = Counter::new(
        "hearth_control_epoch_bump_failures_total",
        "Control-epoch bumps that could not be persisted (other nodes miss the control \
         until the next successful bump)",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(control_epoch_bump_failures_total.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let control_epoch_bumps_owed = IntGauge::new(
        "hearth_control_epoch_bumps_owed",
        "Controls whose control-epoch bump failed and is being retried; other nodes do \
         not enforce them until it succeeds",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(control_epoch_bumps_owed.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let raft_log_unencrypted = IntGauge::new(
        "hearth_raft_log_unencrypted",
        "1 while raft.db holds log entries that an earlier version wrote unencrypted, because \
         their encrypted copy could not be written at the start; 0 otherwise",
    )
    .expect("metric descriptor is valid");
    registry
        .register(Box::new(raft_log_unencrypted.clone()))
        .expect("metric registration succeeds on a fresh registry");

    let cluster_forwarded_writes_total = IntCounterVec::new(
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

    ClusterMetrics {
        control_epoch_bump_failures_total,
        control_epoch_bumps_owed,
        raft_log_unencrypted,
        cluster_forwarded_writes_total,
    }
}
