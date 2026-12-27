use hearth_test_support::common;

use hearth::audit::{AuditAction, AuditEngine, AuditRetentionConfig, CreateAuditEvent};
use hearth::core::{Clock, SystemClock};
use hearth::core::{RealmId, Timestamp};
use hearth::identity::audit_prune::{prune_all_realms, prune_realm_audit, realm_retention};
use hearth::identity::{CreateRealmRequest, Realm, RealmConfig, RealmQuotaConfig};
use hearth::storage::{ScanEntry, StorageEngine, StorageError};

fn fill_to(audit: &dyn AuditEngine, realm: &RealmId, total: u64) {
    let have = audit.count_events(realm).expect("count before fill");
    assert!(have <= total, "the realm already holds {have} events");
    for _ in have..total {
        audit
            .append(&CreateAuditEvent {
                realm_id: realm.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: uuid::Uuid::new_v4().to_string(),
                metadata: None,
            })
            .expect("append");
    }
}

fn realm_with_quota(h: &common::TestHarness, quota: RealmQuotaConfig) -> Realm {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("audit-rows-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                quotas: Some(quota),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm with quota")
}

#[tokio::test]
async fn a24_the_daily_prune_enforces_max_audit_rows() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_quota(
        &h,
        RealmQuotaConfig {
            max_audit_rows: Some(1000),
            ..RealmQuotaConfig::default()
        },
    );
    fill_to(h.audit(), realm.id(), 1500);

    let report = prune_realm_audit(h.audit(), h.storage(), &realm, SystemClock.now());

    assert_eq!(report.row_limit, Some(1000));
    assert_eq!(report.deleted_by_rows, 500, "the oldest 500 events go");
    assert_eq!(h.audit().count_events(realm.id()).expect("count"), 1000);
}

#[tokio::test]
async fn the_retention_in_the_realm_settings_decides_what_the_prune_deletes() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let in_100_days = Timestamp::from_micros(SystemClock.now().as_micros() + 100 * 86_400_000_000);
    for (retention_days, deleted) in [(None, 5), (Some(365), 0), (Some(0), 0), (Some(30), 5)] {
        let realm = h
            .identity()
            .create_realm(&CreateRealmRequest {
                name: format!("retention-{}", uuid::Uuid::new_v4()),
                config: Some(RealmConfig {
                    audit_retention_days: retention_days,
                    ..RealmConfig::default()
                }),
            })
            .expect("create realm");
        let before = h.audit().count_events(realm.id()).expect("count");
        fill_to(h.audit(), realm.id(), 5);
        assert!(before <= 5, "realm creation wrote {before} events");

        let report = prune_realm_audit(h.audit(), h.storage(), &realm, in_100_days);

        assert_eq!(report.deleted_by_age, deleted, "{retention_days:?}");
    }
}

#[tokio::test]
async fn the_retention_of_the_file_wins_over_a_stored_one() {
    let h = common::TestHarness::in_process().await.expect("setup");
    for (in_file, expected) in [(None, 7), (Some(365), 365), (Some(0), 0)] {
        let config = RealmConfig {
            audit_retention_days: in_file,
            ..RealmConfig::default()
        };
        let request = CreateRealmRequest {
            name: format!("retention-{}", uuid::Uuid::new_v4()),
            config: Some(config),
        };
        let realm = h.identity().create_realm(&request).expect("create realm");
        let stored = AuditRetentionConfig {
            retention_days: 7,
            max_rows: Some(1_000),
        };
        h.audit()
            .set_retention_config(realm.id(), &stored)
            .expect("set retention");
        let used = realm_retention(h.audit(), &realm).expect("retention");
        assert_eq!(used.retention_days, expected, "{in_file:?}");
        assert_eq!(used.max_rows, Some(1_000));
    }
}

#[tokio::test]
async fn a24_the_lower_row_limit_wins() {
    let h = common::TestHarness::in_process().await.expect("setup");
    for (max_rows, max_audit_rows) in [(12, 10), (10, 12)] {
        let realm = realm_with_quota(
            &h,
            RealmQuotaConfig {
                max_audit_rows: Some(max_audit_rows),
                ..RealmQuotaConfig::default()
            },
        );
        h.audit()
            .set_retention_config(
                realm.id(),
                &AuditRetentionConfig {
                    retention_days: 90,
                    max_rows: Some(max_rows),
                },
            )
            .expect("set retention");
        fill_to(h.audit(), realm.id(), 15);

        let report = prune_realm_audit(h.audit(), h.storage(), &realm, SystemClock.now());

        assert_eq!(
            report.row_limit,
            Some(10),
            "max_rows {max_rows}, max_audit_rows {max_audit_rows}"
        );
        assert_eq!(h.audit().count_events(realm.id()).expect("count"), 10);
    }
}

#[tokio::test]
async fn a24_no_row_limit_prunes_no_rows() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_quota(&h, RealmQuotaConfig::default());
    fill_to(h.audit(), realm.id(), 20);

    let report = prune_realm_audit(h.audit(), h.storage(), &realm, SystemClock.now());

    assert_eq!(report.row_limit, None);
    assert_eq!(report.deleted_by_rows, 0);
    assert_eq!(h.audit().count_events(realm.id()).expect("count"), 20);
}

struct WholeRealmValueScanRefused<'a> {
    inner: &'a dyn StorageEngine,
}

impl StorageEngine for WholeRealmValueScanRefused<'_> {
    fn write_window(&self) -> std::time::Duration {
        self.inner.write_window()
    }

    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.inner.get(realm_id, key)
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.inner.put(realm_id, key, value)
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        if start.is_empty() {
            return Err(StorageError::Io(std::io::Error::other(
                "a value scan of the whole realm",
            )));
        }
        self.inner.scan(realm_id, start, end)
    }

    fn visit_entries(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut hearth::storage::EntryVisitor<'_>,
    ) -> Result<(), StorageError> {
        self.inner.visit_entries(realm_id, start, end, visit)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}

#[tokio::test]
async fn a24_the_disk_sample_streams_the_realm() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_quota(
        &h,
        RealmQuotaConfig {
            max_disk_bytes: Some(1),
            ..RealmQuotaConfig::default()
        },
    );
    fill_to(h.audit(), realm.id(), 5);
    let storage = WholeRealmValueScanRefused { inner: h.storage() };

    let report = prune_realm_audit(h.audit(), &storage, &realm, SystemClock.now());

    let usage = report
        .usage_bytes
        .expect("the sample must measure the realm without a whole-realm value scan");
    assert!(usage > 0, "a realm with 5 events uses some bytes");
}

#[tokio::test]
async fn a_realm_whose_prune_fails_does_not_stop_the_prune_of_the_others() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let old_only = RealmConfig {
        audit_retention_days: Some(1),
        ..RealmConfig::default()
    };
    let realms: Vec<Realm> = (0..3)
        .map(|i| {
            let request = CreateRealmRequest {
                name: format!("prune-{i}-{}", uuid::Uuid::new_v4()),
                config: Some(old_only.clone()),
            };
            let realm = h.identity().create_realm(&request).expect("realm");
            fill_to(h.audit(), realm.id(), 5);
            realm
        })
        .collect();
    let in_two_days = SystemClock.now().add_micros(2 * 86_400 * 1_000_000);

    for broken in &realms {
        for realm in &realms {
            fill_to(h.audit(), realm.id(), 5);
        }
        h.storage()
            .put(broken.id(), b"audit:evt:?", b"")
            .expect("an unreadable row");
        prune_all_realms(h.audit(), h.identity(), h.storage(), in_two_days);
        for realm in &realms {
            let left = h.audit().count_events(realm.id()).expect("count");
            let expected = if realm.id() == broken.id() { 6 } else { 0 };
            assert_eq!(left, expected, "{}", realm.name());
        }
        h.storage()
            .delete(broken.id(), b"audit:evt:?")
            .expect("repair");
    }
}

#[tokio::test]
async fn the_daily_prune_covers_the_system_realm_with_its_own_retention() {
    let h = common::TestHarness::in_process().await.expect("harness");
    let system = RealmId::system();
    let request = CreateRealmRequest {
        name: format!("prune-{}", uuid::Uuid::new_v4()),
        config: None,
    };
    let tenant = h.identity().create_realm(&request).expect("realm");
    for realm in [&system, tenant.id()] {
        fill_to(h.audit(), realm, 5);
    }
    let retention = AuditRetentionConfig {
        retention_days: 10,
        ..AuditRetentionConfig::default()
    };
    h.audit()
        .set_retention_config(&system, &retention)
        .expect("retention of the system realm");
    let left = || [&system, tenant.id()].map(|realm| h.audit().count_events(realm).expect("count"));
    let before = left();
    let after_days = |days: i64| SystemClock.now().add_micros(days * 86_400 * 1_000_000);

    prune_all_realms(h.audit(), h.identity(), h.storage(), after_days(9));
    assert_eq!(left(), before);
    prune_all_realms(h.audit(), h.identity(), h.storage(), after_days(11));
    assert_eq!(left(), [0, before[1]]);
}
