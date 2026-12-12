use hearth::metrics::metrics;
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

use hearth::core::RealmId;

fn sample_value(render: &str, line_prefix: &str) -> f64 {
    for line in render.lines() {
        if let Some(rest) = line.strip_prefix(line_prefix) {
            if let Some(v) = rest.split_whitespace().next() {
                if let Ok(f) = v.parse::<f64>() {
                    return f;
                }
            }
        }
    }
    0.0
}

fn engine_forcing_all_tiers() -> (tempfile::TempDir, EmbeddedStorageEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.set_memtable_flush_bytes(128);
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    (dir, engine)
}

#[test]
fn get_tier_outcomes_and_fanout_are_observable() {
    let (_dir, engine) = engine_forcing_all_tiers();
    let realm = RealmId::generate();

    engine.put(&realm, b"hot-key", b"hot-val").expect("put");
    let _ = engine.get(&realm, b"hot-key").expect("get");
    let before = metrics().render();
    let hot_before = sample_value(&before, "hearth_storage_get_total{outcome=\"hot_hit\"}");
    let val = engine.get(&realm, b"hot-key").expect("get");
    assert_eq!(val, Some(b"hot-val".to_vec()));
    let after = metrics().render();
    let hot_after = sample_value(&after, "hearth_storage_get_total{outcome=\"hot_hit\"}");
    assert!(
        hot_after >= hot_before + 1.0,
        "hot_hit counter must increment on a hot-tier hit ({hot_before} -> {hot_after})"
    );

    let before = metrics().render();
    let miss_before = sample_value(&before, "hearth_storage_get_total{outcome=\"miss\"}");
    assert_eq!(engine.get(&realm, b"absent-key").expect("get"), None);
    let after = metrics().render();
    let miss_after = sample_value(&after, "hearth_storage_get_total{outcome=\"miss\"}");
    assert!(
        miss_after >= miss_before + 1.0,
        "miss counter must increment on an absent key ({miss_before} -> {miss_after})"
    );

    for i in 0u32..40 {
        let k = format!("cold-{i:04}");
        engine
            .put(&realm, k.as_bytes(), b"cold-value")
            .expect("put");
    }
    let before = metrics().render();
    let sst_before = sample_value(&before, "hearth_storage_get_total{outcome=\"sst_hit\"}");
    let probe_count_before = sample_value(&before, "hearth_storage_get_ssts_probed_count");
    let cold = engine.get(&realm, b"cold-0000").expect("get");
    assert_eq!(cold, Some(b"cold-value".to_vec()));
    let after = metrics().render();
    let sst_after = sample_value(&after, "hearth_storage_get_total{outcome=\"sst_hit\"}");
    let probe_count_after = sample_value(&after, "hearth_storage_get_ssts_probed_count");
    assert!(
        sst_after >= sst_before + 1.0,
        "sst_hit counter must increment on a cold/SST read ({sst_before} -> {sst_after})"
    );
    assert!(
        probe_count_after >= probe_count_before + 1.0,
        "ssts_probed histogram must observe the cold read ({probe_count_before} -> {probe_count_after})"
    );

    let render = metrics().render();
    let sst_latency_count = sample_value(
        &render,
        "hearth_storage_get_duration_seconds_count{outcome=\"sst_hit\"}",
    );
    assert!(
        sst_latency_count >= 1.0,
        "sst_hit latency histogram must have at least one observation, render:\n{render}"
    );
    assert!(
        !render.contains("hearth_storage_get_duration_seconds_count{outcome=\"hot_hit\"}"),
        "hot-tier hits must not be timed (would break the zero-syscall hot-path rule)"
    );

    engine.put(&realm, b"promote-key", b"v").expect("put");
    let before = metrics().render();
    let promo_before = sample_value(&before, "hearth_storage_hot_tier_promotions_total");
    let _ = engine.get(&realm, b"promote-key").expect("get");
    let after = metrics().render();
    let promo_after = sample_value(&after, "hearth_storage_hot_tier_promotions_total");
    assert!(
        promo_after >= promo_before + 1.0,
        "promotions counter must increment on a fall-through hit ({promo_before} -> {promo_after})"
    );

    let render = metrics().render();
    let sst_files = sample_value(&render, "hearth_storage_sst_files");
    assert!(
        sst_files >= 1.0,
        "live SST file gauge must be positive after flushes, got {sst_files}, render:\n{render}"
    );
}

fn engine_forcing_evictions(per_realm_metrics: bool) -> (tempfile::TempDir, EmbeddedStorageEngine) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = StorageConfig::dev(dir.path().to_path_buf());
    config.set_memtable_flush_bytes(128);
    config.set_hot_tier_capacity(1);
    config.set_hot_tier_per_realm_metrics(per_realm_metrics);
    let engine = EmbeddedStorageEngine::open(config).expect("open");
    (dir, engine)
}

fn by_realm_series(realm: &RealmId) -> (String, String) {
    let uuid = realm.as_uuid();
    (
        format!("hearth_storage_hot_tier_promotions_by_realm_total{{realm=\"{uuid}\"}}"),
        format!("hearth_storage_hot_tier_evictions_by_realm_total{{realm=\"{uuid}\"}}"),
    )
}

fn drive_promotions_and_evictions(engine: &EmbeddedStorageEngine, realm: &RealmId, count: u32) {
    for i in 0..count {
        let key = format!("k{i}");
        engine.put(realm, key.as_bytes(), b"v").expect("put");
        let _ = engine.get(realm, key.as_bytes()).expect("get");
    }
}

#[test]
fn hot_tier_promotions_and_evictions_are_labelled_by_realm() {
    let (_dir, engine) = engine_forcing_evictions(true);
    let realm = RealmId::generate();
    let (promo_series, evict_series) = by_realm_series(&realm);

    drive_promotions_and_evictions(&engine, &realm, 8);

    let render = metrics().render();
    let promotions = sample_value(&render, &promo_series);
    let evictions = sample_value(&render, &evict_series);

    assert!(
        promotions >= 1.0,
        "promotions must be counted under the promoting realm's label \
         ({promo_series} = {promotions}), render:\n{render}"
    );
    assert!(
        evictions >= 1.0,
        "evictions must be counted under the evicted key's realm label \
         ({evict_series} = {evictions}), render:\n{render}"
    );
}

#[test]
fn hot_tier_per_realm_metrics_can_be_switched_off() {
    let (_dir, engine) = engine_forcing_evictions(false);
    let realm = RealmId::generate();
    let (promo_series, evict_series) = by_realm_series(&realm);

    let before = metrics().render();
    let promo_total_before = sample_value(&before, "hearth_storage_hot_tier_promotions_total");
    let evict_total_before = sample_value(&before, "hearth_storage_hot_tier_evictions_total");

    drive_promotions_and_evictions(&engine, &realm, 8);

    let render = metrics().render();
    assert!(
        !render.contains(&promo_series),
        "no per-realm promotion series may exist when the knob is off, render:\n{render}"
    );
    assert!(
        !render.contains(&evict_series),
        "no per-realm eviction series may exist when the knob is off, render:\n{render}"
    );

    let promo_total_after = sample_value(&render, "hearth_storage_hot_tier_promotions_total");
    let evict_total_after = sample_value(&render, "hearth_storage_hot_tier_evictions_total");
    assert!(
        promo_total_after >= promo_total_before + 1.0,
        "the unlabelled promotion total must still count \
         ({promo_total_before} -> {promo_total_after})"
    );
    assert!(
        evict_total_after >= evict_total_before + 1.0,
        "the unlabelled eviction total must still count \
         ({evict_total_before} -> {evict_total_after})"
    );
}

#[test]
fn memtable_and_hot_tier_size_gauges_are_observable() {
    const ACTIVE_ENTRIES: &str = "hearth_storage_memtable_entries{state=\"active\"}";
    const ACTIVE_BYTES: &str = "hearth_storage_memtable_bytes{state=\"active\"}";
    const FLUSHING_ENTRIES: &str = "hearth_storage_memtable_entries{state=\"flushing\"}";
    const FLUSHING_BYTES: &str = "hearth_storage_memtable_bytes{state=\"flushing\"}";
    const HOT_ENTRIES: &str = "hearth_storage_hot_tier_entries";

    let dir = tempfile::tempdir().expect("tempdir");
    let engine =
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open");
    let realm = RealmId::generate();

    let base = metrics().render();
    for i in 0u32..10 {
        let k = format!("size-{i:02}");
        engine
            .put(&realm, k.as_bytes(), b"0123456789")
            .expect("put");
    }
    let after_puts = metrics().render();
    assert_eq!(
        sample_value(&after_puts, ACTIVE_ENTRIES) - sample_value(&base, ACTIVE_ENTRIES),
        10.0,
        "ten new keys are ten active memtable entries, render:\n{after_puts}"
    );
    assert!(
        sample_value(&after_puts, ACTIVE_BYTES) - sample_value(&base, ACTIVE_BYTES) >= 10.0 * 17.0,
        "each entry adds at least its key and value bytes, render:\n{after_puts}"
    );

    engine.flush_memtable().expect("flush");
    let after_flush = metrics().render();
    assert!(
        sample_value(&after_flush, ACTIVE_ENTRIES) <= sample_value(&base, ACTIVE_ENTRIES),
        "a flush empties the active memtable, render:\n{after_flush}"
    );
    assert!(
        sample_value(&after_flush, ACTIVE_BYTES) <= sample_value(&base, ACTIVE_BYTES),
        "a flush empties the active memtable, render:\n{after_flush}"
    );
    assert_eq!(
        sample_value(&after_flush, FLUSHING_ENTRIES),
        sample_value(&base, FLUSHING_ENTRIES),
        "nothing is left flushing once the flush returns, render:\n{after_flush}"
    );
    assert_eq!(
        sample_value(&after_flush, FLUSHING_BYTES),
        sample_value(&base, FLUSHING_BYTES),
        "nothing is left flushing once the flush returns, render:\n{after_flush}"
    );

    let hot_before = sample_value(&metrics().render(), HOT_ENTRIES);
    assert_eq!(
        engine.get(&realm, b"size-00").expect("get"),
        Some(b"0123456789".to_vec())
    );
    let hot_after = sample_value(&metrics().render(), HOT_ENTRIES);
    assert_eq!(
        hot_after - hot_before,
        1.0,
        "a promotion adds one live hot-tier entry ({hot_before} -> {hot_after})"
    );
}
