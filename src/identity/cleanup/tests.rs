use super::*;
use crate::core::{FakeClock, Timestamp};
use crate::identity::keys;
use crate::identity::oidc::{DeviceCodeStatus, StoredAuthorizationCode, StoredDeviceCode};
use crate::identity::types::PendingAuthorizationRequest;
use crate::storage::EmbeddedStorageEngine;

fn storage() -> (EmbeddedStorageEngine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let engine =
        EmbeddedStorageEngine::open(crate::storage::StorageConfig::dev(dir.path().to_path_buf()))
            .expect("open storage");
    (engine, dir)
}

fn fake_clock(micros: i64) -> FakeClock {
    FakeClock::new(Timestamp::from_micros(micros))
}

const ALL: usize = usize::MAX;
const T0: i64 = 1_700_000_000_000_000;
const ONE_HOUR: i64 = 3_600_000_000;
const TEN_MINUTES: i64 = 600_000_000;

#[test]
fn sweep_auth_codes_deletes_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    let code = StoredAuthorizationCode {
        dpop_jkt: None,
        org_id: None,
        authorizing_session_id: None,
        issued_session_id: None,
        access_generation: uuid::Uuid::nil(),
        code_hash: "hash1".into(),
        client_id: crate::core::ClientId::generate(),
        user_id: crate::core::UserId::generate(),
        redirect_uri: "https://ex.com/cb".into(),
        scope: "openid".into(),
        code_challenge: None,
        code_challenge_method: None,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
        nonce: None,
        resource: None,
        amr_values: Vec::new(),
        mfa_proof: crate::identity::MfaProof::None,
        scope_narrowed: false,
        auth_time: None,
        auth_time_source: crate::identity::AuthTime::default(),
        browser_address: None,
    };
    let key = keys::encode_oauth_code("hash1");
    s.put(&realm, &key, &serde_json::to_vec(&code).expect("serialize"))
        .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.auth_codes_deleted, 1);
    assert!(s.get(&realm, &key).expect("get").is_none());
}

#[test]
fn sweep_auth_codes_keeps_valid() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + TEN_MINUTES / 2);

    let code = StoredAuthorizationCode {
        dpop_jkt: None,
        org_id: None,
        authorizing_session_id: None,
        issued_session_id: None,
        access_generation: uuid::Uuid::nil(),
        code_hash: "hash2".into(),
        client_id: crate::core::ClientId::generate(),
        user_id: crate::core::UserId::generate(),
        redirect_uri: "https://ex.com/cb".into(),
        scope: "openid".into(),
        code_challenge: None,
        code_challenge_method: None,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
        nonce: None,
        resource: None,
        amr_values: Vec::new(),
        mfa_proof: crate::identity::MfaProof::None,
        scope_narrowed: false,
        auth_time: None,
        auth_time_source: crate::identity::AuthTime::default(),
        browser_address: None,
    };
    let key = keys::encode_oauth_code("hash2");
    s.put(&realm, &key, &serde_json::to_vec(&code).expect("serialize"))
        .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.auth_codes_deleted, 0);
    assert!(s.get(&realm, &key).expect("get").is_some());
}

#[test]
fn sweep_device_codes_deletes_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    let dc = StoredDeviceCode {
        device_code_hash: "dch1".into(),
        user_code: "BDFGJKMN".into(),
        client_id: crate::core::ClientId::generate(),
        realm_id: realm.clone(),
        scope: Some("openid".into()),
        status: DeviceCodeStatus::Pending,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
        interval: 5,
        last_polled_at: None,
        mfa_proof: crate::identity::MfaProof::None,
        access_generation: uuid::Uuid::nil(),
        approved_in: None,
        amr_values: Vec::new(),
        resource: None,
        signed_in_at: None,
        auth_time_source: crate::identity::AuthTime::default(),
        browser_address: None,
    };

    let dc_key = keys::encode_device_code("dch1");
    s.put(
        &realm,
        &dc_key,
        &serde_json::to_vec(&dc).expect("serialize"),
    )
    .expect("put");
    let uc_key = keys::encode_user_code("BDFGJKMN");
    s.put(&realm, &uc_key, b"dch1").expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.device_codes_deleted, 1);
    assert!(s.get(&realm, &dc_key).expect("get").is_none());
    assert!(s.get(&realm, &uc_key).expect("get").is_none());
}

#[test]
fn sweep_device_codes_keeps_valid() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + TEN_MINUTES / 2);

    let dc = StoredDeviceCode {
        device_code_hash: "dch2".into(),
        user_code: "BCDFGHJK".into(),
        client_id: crate::core::ClientId::generate(),
        realm_id: realm.clone(),
        scope: None,
        status: DeviceCodeStatus::Pending,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + ONE_HOUR),
        interval: 5,
        last_polled_at: None,
        mfa_proof: crate::identity::MfaProof::None,
        access_generation: uuid::Uuid::nil(),
        approved_in: None,
        amr_values: Vec::new(),
        resource: None,
        signed_in_at: None,
        auth_time_source: crate::identity::AuthTime::default(),
        browser_address: None,
    };

    let dc_key = keys::encode_device_code("dch2");
    s.put(
        &realm,
        &dc_key,
        &serde_json::to_vec(&dc).expect("serialize"),
    )
    .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.device_codes_deleted, 0);
    assert!(s.get(&realm, &dc_key).expect("get").is_some());
}

#[test]
fn sweep_pending_tickets_deletes_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    let ticket = PendingAuthorizationRequest {
        scope_narrowed: false,
        dpop_jkt: None,
        organization: None,
        realm_id: realm.clone(),
        user_id: crate::core::UserId::generate(),
        client_id: crate::core::ClientId::generate(),
        redirect_uri: "https://ex.com/cb".into(),
        requested_scopes: vec!["openid".into()],
        state: "state1".into(),
        response_type: "code".into(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        response_mode: None,
        resource: None,
        amr_values: Vec::new(),
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
    };

    let ticket_id = uuid::Uuid::new_v4().to_string();
    let key = keys::encode_pending_auth_key(&ticket_id);
    s.put(
        &realm,
        &key,
        &serde_json::to_vec(&ticket).expect("serialize"),
    )
    .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.pending_tickets_deleted, 1);
    assert!(s.get(&realm, &key).expect("get").is_none());
}

#[test]
fn sweep_pending_tickets_keeps_valid() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + TEN_MINUTES / 2);

    let ticket = PendingAuthorizationRequest {
        scope_narrowed: false,
        dpop_jkt: None,
        organization: None,
        realm_id: realm.clone(),
        user_id: crate::core::UserId::generate(),
        client_id: crate::core::ClientId::generate(),
        redirect_uri: "https://ex.com/cb".into(),
        requested_scopes: vec!["openid".into()],
        state: "state2".into(),
        response_type: "code".into(),
        code_challenge: None,
        code_challenge_method: None,
        nonce: None,
        response_mode: None,
        resource: None,
        amr_values: Vec::new(),
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + ONE_HOUR),
    };

    let ticket_id = uuid::Uuid::new_v4().to_string();
    let key = keys::encode_pending_auth_key(&ticket_id);
    s.put(
        &realm,
        &key,
        &serde_json::to_vec(&ticket).expect("serialize"),
    )
    .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.pending_tickets_deleted, 0);
    assert!(s.get(&realm, &key).expect("get").is_some());
}

#[test]
fn sweep_grant_families_deletes_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    let family = StoredGrantFamily {
        family_id: "fid1".into(),
        current_refresh_hash: "hash".into(),
        session_id: crate::core::SessionId::generate(),
        realm_id: realm.clone(),
        revoked: false,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
        client_id: None,
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };

    let key = keys::encode_grant_family("fid1");
    s.put(
        &realm,
        &key,
        &serde_json::to_vec(&family).expect("serialize"),
    )
    .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.grant_families_deleted, 1);
    assert!(s.get(&realm, &key).expect("get").is_none());
}

#[test]
fn sweep_grant_families_deletes_revoked_when_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    let family = StoredGrantFamily {
        family_id: "fid2".into(),
        current_refresh_hash: "hash".into(),
        session_id: crate::core::SessionId::generate(),
        realm_id: realm.clone(),
        revoked: true,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
        client_id: None,
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };

    let key = keys::encode_grant_family("fid2");
    s.put(
        &realm,
        &key,
        &serde_json::to_vec(&family).expect("serialize"),
    )
    .expect("put");
    let tombstone = keys::encode_grant_family_revoked("fid2");
    s.put(&realm, &tombstone, &[]).expect("put tombstone");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.grant_families_deleted, 1);
    assert!(s.get(&realm, &key).expect("get").is_none());
    assert!(
        s.get(&realm, &tombstone).expect("get tombstone").is_none(),
        "the revocation tombstone outlived the family row it guards"
    );
}

#[test]
fn sweep_grant_families_keeps_valid() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + TEN_MINUTES / 2);

    let family = StoredGrantFamily {
        family_id: "fid3".into(),
        current_refresh_hash: "hash".into(),
        session_id: crate::core::SessionId::generate(),
        realm_id: realm.clone(),
        revoked: false,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + ONE_HOUR),
        client_id: None,
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };

    let key = keys::encode_grant_family("fid3");
    s.put(
        &realm,
        &key,
        &serde_json::to_vec(&family).expect("serialize"),
    )
    .expect("put");
    let tombstone = keys::encode_grant_family_revoked("fid3");
    s.put(&realm, &tombstone, &[]).expect("put tombstone");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.grant_families_deleted, 0);
    assert!(s.get(&realm, &key).expect("get").is_some());
    assert!(
        s.get(&realm, &tombstone).expect("get tombstone").is_some(),
        "a live family's revocation tombstone was swept"
    );
}

#[test]
fn sweep_respects_max_per_type() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + 2 * ONE_HOUR);

    for i in 0..5 {
        let code = StoredAuthorizationCode {
            dpop_jkt: None,
            org_id: None,
            authorizing_session_id: None,
            issued_session_id: None,
            auth_time: None,
            auth_time_source: crate::identity::AuthTime::default(),
            access_generation: uuid::Uuid::nil(),
            code_hash: format!("expired_hash_{i}"),
            client_id: crate::core::ClientId::generate(),
            user_id: crate::core::UserId::generate(),
            redirect_uri: "https://ex.com/cb".into(),
            scope: "openid".into(),
            code_challenge: None,
            code_challenge_method: None,
            created_at: Timestamp::from_micros(T0),
            expires_at: Timestamp::from_micros(T0 + TEN_MINUTES),
            nonce: None,
            resource: None,
            amr_values: Vec::new(),
            mfa_proof: crate::identity::MfaProof::None,
            scope_narrowed: false,
            browser_address: None,
        };
        let key = keys::encode_oauth_code(&format!("expired_hash_{i}"));
        s.put(&realm, &key, &serde_json::to_vec(&code).expect("serialize"))
            .expect("put");
    }

    let config = CleanupConfig {
        max_per_type: 3,
        ..Default::default()
    };
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(stats.auth_codes_deleted, 3);
}

fn seed_expired_family(s: &EmbeddedStorageEngine, realm: &RealmId, id: &str) {
    s.put(
        realm,
        &keys::encode_grant_family(id),
        &expired_family_bytes(realm, id),
    )
    .expect("put family");
}

fn expired_family_bytes(realm: &RealmId, id: &str) -> Vec<u8> {
    let family = StoredGrantFamily {
        family_id: id.into(),
        current_refresh_hash: "h".into(),
        session_id: crate::core::SessionId::generate(),
        realm_id: realm.clone(),
        revoked: false,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + ONE_HOUR),
        client_id: None,
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };
    serde_json::to_vec(&family).expect("serialize")
}

fn rounds_until_finished(
    realm: &RealmId,
    s: &EmbeddedStorageEngine,
    clock: &FakeClock,
    config: &CleanupConfig,
) -> Vec<CleanupStats> {
    let mut rounds = Vec::new();
    loop {
        rounds.push(sweep_expired(realm, s, clock, config, &[]));
        if rounds.last().is_none_or(|r| r.unfinished.is_empty()) {
            return rounds;
        }
    }
}

#[test]
fn sweeps_until_finished_delete_every_expired_grant_family() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    for i in 0..5 {
        seed_expired_family(&s, &realm, &format!("fam-{i}"));
    }
    let config = CleanupConfig {
        max_per_type: 2,
        ..Default::default()
    };

    let rounds = rounds_until_finished(&realm, &s, &fake_clock(T0 + 2 * ONE_HOUR), &config);

    let deleted: Vec<u64> = rounds.iter().map(|r| r.grant_families_deleted).collect();
    assert_eq!(deleted, [2, 2, 1]);
    for i in 0..5 {
        let key = keys::encode_grant_family(&format!("fam-{i}"));
        assert!(s.get(&realm, &key).expect("get").is_none(), "fam-{i}");
    }
}

#[test]
fn sweeps_until_finished_reclaim_every_orphaned_session_family_row() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let session_id = crate::core::SessionId::generate();
    let rows: Vec<Vec<u8>> = (0..5)
        .map(|i| keys::encode_session_grant_family(&session_id, &format!("gone-{i}")))
        .collect();
    for row in &rows {
        s.put(&realm, row, &[]).expect("put orphan row");
    }
    let config = CleanupConfig {
        max_per_type: 2,
        ..Default::default()
    };

    let rounds = rounds_until_finished(&realm, &s, &fake_clock(T0), &config);

    let deleted: Vec<u64> = rounds
        .iter()
        .map(|r| r.session_family_rows_deleted)
        .collect();
    assert_eq!(deleted, [2, 2, 1]);
    for row in &rows {
        assert!(s.get(&realm, row).expect("get").is_none());
    }
}

fn durable_storage() -> (EmbeddedStorageEngine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = crate::storage::StorageConfig::dev(dir.path().to_path_buf());
    config.wal_config.sync_mode = crate::storage::wal::SyncMode::EveryWrite;
    let engine = EmbeddedStorageEngine::open(config).expect("open storage");
    (engine, dir)
}

#[test]
fn a_sweep_deletes_each_chunk_of_expired_rows_in_one_durable_write() {
    let (s, _dir) = durable_storage();
    let realm = RealmId::generate();
    let n = 2 * SWEEP_CHUNK + 76;
    let session_id = crate::core::SessionId::generate();
    let marker_expiry = (T0 / 1_000_000).to_le_bytes().to_vec();
    let mut rows = Vec::with_capacity(4 * n);
    for i in 0..n {
        let family = format!("fam-{i}");
        rows.push((
            keys::encode_grant_family(&family),
            expired_family_bytes(&realm, &family),
        ));
        rows.push((keys::encode_grant_family_revoked(&family), Vec::new()));
        rows.push((
            keys::encode_session_grant_family(&session_id, &family),
            Vec::new(),
        ));
        rows.push((
            keys::encode_consumed_refresh(&format!("rt-{i}")),
            marker_expiry.clone(),
        ));
    }
    s.put_batch(&realm, &rows).expect("seed");
    let before = s.wal_sync_count();

    let stats = sweep_expired(
        &realm,
        &s,
        &fake_clock(T0 + 2 * ONE_HOUR),
        &CleanupConfig::default(),
        &[],
    );

    let n_rows = n as u64;
    assert_eq!(stats.grant_families_deleted, n_rows);
    assert_eq!(stats.session_family_rows_deleted, n_rows);
    assert_eq!(stats.consumed_markers_deleted, n_rows);
    for (key, _) in &rows {
        assert!(s.get(&realm, key).expect("get").is_none());
    }
    let chunks = 3 * n.div_ceil(SWEEP_CHUNK) as u64;
    let syncs = s.wal_sync_count() - before;
    assert!(
        syncs <= chunks,
        "{syncs} durable writes to delete {} rows in {chunks} chunks",
        rows.len()
    );
}

#[test]
fn total_deleted_sums_all_types() {
    let stats = CleanupStats {
        auth_codes_deleted: 1,
        device_codes_deleted: 2,
        pending_tickets_deleted: 3,
        grant_families_deleted: 4,
        par_requests_deleted: 5,
        ..Default::default()
    };
    assert_eq!(stats.total_deleted(), 15);
}

const NOW_SECS: i64 = 1_700_000_000;

fn seed_jar_jti(s: &EmbeddedStorageEngine, realm: &RealmId, jti: &str, expires_at: i64) {
    let key = keys::encode_jar_jti(jti);
    s.put(realm, &key, &expires_at.to_le_bytes())
        .expect("put jar jti");
}

#[test]
fn sweep_jar_jtis_deletes_expired_keeps_active() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_jar_jti(&s, &realm, "expired-1", NOW_SECS - 1);
    seed_jar_jti(&s, &realm, "expired-2", NOW_SECS - 3600);
    seed_jar_jti(&s, &realm, "active-1", NOW_SECS + 300);

    let deleted = sweep_jar_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 2, "both expired entries must be removed");

    assert!(
        s.get(&realm, &keys::encode_jar_jti("expired-1"))
            .expect("get")
            .is_none(),
        "expired-1 must be gone"
    );
    assert!(
        s.get(&realm, &keys::encode_jar_jti("active-1"))
            .expect("get")
            .is_some(),
        "active-1 must survive"
    );
}

#[test]
fn sweep_delegation_parent_index_deletes_rows_of_expired_children() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let expired = keys::encode_delegation_grant_parent_index("parent", "expired-child");
    let live = keys::encode_delegation_grant_parent_index("parent", "live-child");
    s.put(&realm, &expired, &(NOW_SECS - 1).to_le_bytes())
        .expect("put expired");
    s.put(&realm, &live, &(NOW_SECS + 300).to_le_bytes())
        .expect("put live");

    let deleted = sweep_delegation_parent_index(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 1, "only the expired child's row is removed");
    assert!(s.get(&realm, &expired).expect("get").is_none());
    assert!(s.get(&realm, &live).expect("get").is_some());
}

#[test]
fn sweep_aat_records_deletes_records_of_expired_aats() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let expired = keys::encode_aat_record("expired");
    let live = keys::encode_aat_record("live");
    s.put(
        &realm,
        &expired,
        format!(r#"{{"exp":{}}}"#, NOW_SECS - 1).as_bytes(),
    )
    .expect("put expired");
    s.put(
        &realm,
        &live,
        format!(r#"{{"exp":{}}}"#, NOW_SECS + 300).as_bytes(),
    )
    .expect("put live");

    let deleted = sweep_aat_records(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 1, "only the expired AAT's record is removed");
    assert!(s.get(&realm, &expired).expect("get").is_none());
    assert!(s.get(&realm, &live).expect("get").is_some());
}

#[test]
fn sweep_jar_jtis_boundary_at_exactly_now_is_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_jar_jti(&s, &realm, "boundary", NOW_SECS);

    let deleted = sweep_jar_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep boundary");
    assert_eq!(deleted, 1, "entry expiring exactly at now must be evicted");
}

#[test]
fn sweep_jar_jtis_empty_realm_is_ok() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let deleted = sweep_jar_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep empty");
    assert_eq!(deleted, 0);
}

#[test]
fn sweep_jar_jtis_isolated_across_realms() {
    let (s, _dir) = storage();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    seed_jar_jti(&s, &realm_a, "jti-expired", NOW_SECS - 1);
    seed_jar_jti(&s, &realm_b, "jti-active", NOW_SECS + 86400);

    let deleted_a = sweep_jar_jtis(&realm_a, &s, NOW_SECS, ALL).expect("sweep realm_a");
    assert_eq!(deleted_a, 1);

    let deleted_b = sweep_jar_jtis(&realm_b, &s, NOW_SECS, ALL).expect("sweep realm_b");
    assert_eq!(deleted_b, 0, "realm_b entry must be untouched");
    assert!(s
        .get(&realm_b, &keys::encode_jar_jti("jti-active"))
        .expect("get")
        .is_some());
}

#[test]
fn sweep_expired_includes_jar_jtis() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);

    let expires_at_secs = (T0 + ONE_HOUR) / 1_000_000 - 1800;
    seed_jar_jti(&s, &realm, "jar-expired", expires_at_secs);

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(
        stats.jar_jtis_deleted, 1,
        "sweep_expired must include JAR JTI sweep"
    );
}

fn seed_marker(s: &EmbeddedStorageEngine, realm: &RealmId, key: &[u8], expires_at: i64) {
    s.put(realm, key, &expires_at.to_le_bytes())
        .expect("put consumed marker");
}

#[test]
fn sweep_consumed_markers_deletes_expired_keeps_active_for_every_kind() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let expired = [
        keys::encode_consumed_par("par-old"),
        keys::encode_consumed_code("code-old"),
        keys::encode_consumed_device_code("device-old"),
        keys::encode_consumed_magic_link("magic-old"),
        keys::encode_consumed_password_reset("reset-old"),
        keys::encode_consumed_email_verify("verify-old"),
        keys::encode_consumed_refresh("refresh-old"),
    ];
    let live = [
        keys::encode_consumed_par("par-live"),
        keys::encode_consumed_code("code-live"),
        keys::encode_consumed_device_code("device-live"),
        keys::encode_consumed_magic_link("magic-live"),
        keys::encode_consumed_password_reset("reset-live"),
        keys::encode_consumed_email_verify("verify-live"),
        keys::encode_consumed_refresh("refresh-live"),
    ];
    for key in &expired {
        seed_marker(&s, &realm, key, NOW_SECS);
    }
    for key in &live {
        seed_marker(&s, &realm, key, NOW_SECS + 1);
    }

    let deleted = sweep_consumed_markers(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 7, "exactly the markers at or past expiry go");
    for key in &expired {
        assert!(s.get(&realm, key).expect("get").is_none(), "{key:?} kept");
    }
    for key in &live {
        assert!(s.get(&realm, key).expect("get").is_some(), "{key:?} swept");
    }
}

#[test]
fn sweep_consumed_markers_keeps_a_marker_it_cannot_date() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let key = keys::encode_consumed_par("undatable");
    s.put(&realm, &key, b"1").expect("put");

    let deleted = sweep_consumed_markers(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 0);
    assert!(s.get(&realm, &key).expect("get").is_some());
}

#[test]
fn sweep_consumed_markers_is_realm_scoped() {
    let (s, _dir) = storage();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    let key = keys::encode_consumed_code("shared-hash");
    seed_marker(&s, &realm_a, &key, NOW_SECS - 1);
    seed_marker(&s, &realm_b, &key, NOW_SECS - 1);

    assert_eq!(
        sweep_consumed_markers(&realm_a, &s, NOW_SECS, ALL).expect("sweep a"),
        1
    );
    assert!(
        s.get(&realm_b, &key).expect("get").is_some(),
        "realm_b's marker must be untouched by realm_a's sweep"
    );
}

#[test]
fn sweep_expired_includes_consumed_markers() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let now_secs = (T0 + ONE_HOUR) / 1_000_000;
    seed_marker(&s, &realm, &keys::encode_consumed_par("gone"), now_secs - 3);
    seed_marker(
        &s,
        &realm,
        &keys::encode_consumed_par("kept"),
        now_secs + 60,
    );

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);
    assert_eq!(stats.consumed_markers_deleted, 1);
    assert_eq!(stats.errors, 0);
    assert!(stats.total_deleted() >= 1);
}

fn seed_ca_jti(s: &EmbeddedStorageEngine, realm: &RealmId, jti: &str, expires_at: i64) {
    s.put(
        realm,
        &keys::encode_client_assertion_jti(jti),
        &expires_at.to_le_bytes(),
    )
    .expect("put client-assertion jti");
}

#[test]
fn sweep_client_assertion_jtis_deletes_expired_keeps_active() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_ca_jti(&s, &realm, "ca-expired", NOW_SECS - 1);
    seed_ca_jti(&s, &realm, "ca-boundary", NOW_SECS);
    seed_ca_jti(&s, &realm, "ca-active", NOW_SECS + 1);

    let deleted = sweep_client_assertion_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(
        deleted, 2,
        "expired and exactly-now entries must be removed"
    );
    for (jti, present) in [
        ("ca-expired", false),
        ("ca-boundary", false),
        ("ca-active", true),
    ] {
        assert_eq!(
            s.get(&realm, &keys::encode_client_assertion_jti(jti))
                .expect("get")
                .is_some(),
            present,
            "{jti}: expected present={present}"
        );
    }
}

#[test]
fn sweep_client_assertion_jtis_leaves_legacy_and_malformed_rows() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_ca_jti(&s, &realm, "ca-expired", NOW_SECS - 1);
    let legacy = keys::encode_client_assertion_jti("ca-legacy");
    s.put(&realm, &legacy, b"1").expect("put legacy");

    let deleted = sweep_client_assertion_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 1, "only the expiry-carrying row is reclaimable");
    assert!(
        s.get(&realm, &legacy).expect("get").is_some(),
        "a legacy b\"1\" row carries no expiry and must not be deleted"
    );
}

#[test]
fn sweep_client_assertion_jtis_isolated_across_realms() {
    let (s, _dir) = storage();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    seed_ca_jti(&s, &realm_a, "ca-a", NOW_SECS - 1);
    seed_ca_jti(&s, &realm_b, "ca-b", NOW_SECS - 1);

    assert_eq!(
        sweep_client_assertion_jtis(&realm_a, &s, NOW_SECS, ALL).expect("sweep a"),
        1
    );
    assert!(
        s.get(&realm_b, &keys::encode_client_assertion_jti("ca-b"))
            .expect("get")
            .is_some(),
        "sweeping realm_a must not touch realm_b"
    );
}

#[test]
fn sweep_expired_includes_client_assertion_jtis() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let now_secs = (T0 + ONE_HOUR) / 1_000_000;

    seed_ca_jti(&s, &realm, "ca-expired", now_secs - 60);
    seed_ca_jti(&s, &realm, "ca-live", now_secs + 60);

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);
    assert_eq!(
        stats.client_assertion_jtis_deleted, 1,
        "sweep_expired must include the client-assertion JTI sweep"
    );
    assert_eq!(stats.errors, 0);
}

fn seed_dpop_jti(s: &EmbeddedStorageEngine, realm: &RealmId, jti: &str, expires_at: i64) {
    let key = keys::encode_dpop_jti(jti);
    s.put(realm, &key, &expires_at.to_le_bytes())
        .expect("put dpop jti");
}

#[test]
fn sweep_dpop_jtis_deletes_expired_keeps_active() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_dpop_jti(&s, &realm, "dpop-expired-1", NOW_SECS - 1);
    seed_dpop_jti(&s, &realm, "dpop-expired-2", NOW_SECS - 3600);
    seed_dpop_jti(&s, &realm, "dpop-active-1", NOW_SECS + 120);

    let deleted = sweep_dpop_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 2, "both expired entries must be removed");

    assert!(
        s.get(&realm, &keys::encode_dpop_jti("dpop-expired-1"))
            .expect("get")
            .is_none(),
        "dpop-expired-1 must be gone"
    );
    assert!(
        s.get(&realm, &keys::encode_dpop_jti("dpop-active-1"))
            .expect("get")
            .is_some(),
        "dpop-active-1 must survive"
    );
}

#[test]
fn sweep_dpop_jtis_boundary_at_exactly_now_is_expired() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_dpop_jti(&s, &realm, "dpop-boundary", NOW_SECS);

    let deleted = sweep_dpop_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep boundary");
    assert_eq!(deleted, 1, "entry expiring exactly at now must be evicted");
}

#[test]
fn sweep_dpop_jtis_empty_realm_is_ok() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let deleted = sweep_dpop_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep empty");
    assert_eq!(deleted, 0);
}

#[test]
fn sweep_dpop_jtis_isolated_across_realms() {
    let (s, _dir) = storage();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();

    seed_dpop_jti(&s, &realm_a, "jti-expired", NOW_SECS - 1);
    seed_dpop_jti(&s, &realm_b, "jti-active", NOW_SECS + 86400);

    let deleted_a = sweep_dpop_jtis(&realm_a, &s, NOW_SECS, ALL).expect("sweep realm_a");
    assert_eq!(deleted_a, 1);

    let deleted_b = sweep_dpop_jtis(&realm_b, &s, NOW_SECS, ALL).expect("sweep realm_b");
    assert_eq!(deleted_b, 0, "realm_b entry must be untouched");
}

#[test]
fn sweep_expired_includes_dpop_jtis() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);

    let expires_at_secs = (T0 + ONE_HOUR) / 1_000_000 - 60;
    seed_dpop_jti(&s, &realm, "dpop-expired", expires_at_secs);

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(
        stats.dpop_jtis_deleted, 1,
        "sweep_expired must include DPoP JTI sweep"
    );
}

#[test]
fn sweep_jar_jtis_malformed_and_legacy_entries_are_skipped() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_jar_jti(&s, &realm, "expired-ok", NOW_SECS - 1);
    let legacy_key = keys::encode_jar_jti("legacy-jti");
    s.put(&realm, &legacy_key, b"1").expect("put legacy");
    let bad_key = keys::encode_jar_jti("malformed-jti");
    s.put(&realm, &bad_key, b"bad").expect("put malformed");

    let deleted = sweep_jar_jtis(&realm, &s, NOW_SECS, ALL).expect("sweep with legacy/malformed");
    assert_eq!(deleted, 1, "only the valid expired entry should be deleted");
    assert!(
        s.get(&realm, &legacy_key).expect("get").is_some(),
        "legacy b\"1\" entry must survive"
    );
    assert!(
        s.get(&realm, &bad_key).expect("get").is_some(),
        "malformed entry must survive"
    );
}

fn seed_saml_state(s: &EmbeddedStorageEngine, realm: &RealmId, token: &str, created_at_secs: i64) {
    let bag = crate::identity::federation::saml::SamlStateBag {
        token: token.to_string(),
        request_id: format!("_req-{token}"),
        realm_id: realm.clone(),
        idp_id: crate::core::IdpId::generate(),
        return_to: None,
        created_at: Timestamp::from_micros(created_at_secs * 1_000_000),
        fresh: None,
        replaces: None,
    };
    let key = keys::encode_saml_state_key(token);
    s.put(
        realm,
        &key,
        &serde_json::to_vec(&bag).expect("serialize bag"),
    )
    .expect("put saml state");
}

fn seed_saml_assertion(
    s: &EmbeddedStorageEngine,
    realm: &RealmId,
    idp_id: &crate::core::IdpId,
    assertion_id: &str,
    expires_at_secs: i64,
) {
    let key = keys::encode_saml_assertion_id(idp_id, assertion_id);
    s.put(realm, &key, &expires_at_secs.to_le_bytes())
        .expect("put saml assertion sentinel");
}

#[test]
fn sweep_saml_states_deletes_expired_keeps_active() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();

    seed_saml_state(&s, &realm, "stale-1", NOW_SECS - 601);
    seed_saml_state(&s, &realm, "stale-2", NOW_SECS - 7200);
    seed_saml_state(&s, &realm, "fresh-1", NOW_SECS - 30);

    let deleted = sweep_saml_states(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 2, "both expired state bags must be removed");
    assert!(
        s.get(&realm, &keys::encode_saml_state_key("stale-1"))
            .expect("get")
            .is_none(),
        "stale-1 must be gone"
    );
    assert!(
        s.get(&realm, &keys::encode_saml_state_key("fresh-1"))
            .expect("get")
            .is_some(),
        "an in-flight login must survive the sweep"
    );
}

#[test]
fn sweep_saml_assertions_deletes_expired_keeps_active() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let idp = crate::core::IdpId::generate();

    seed_saml_assertion(&s, &realm, &idp, "_a-expired", NOW_SECS - 1);
    seed_saml_assertion(&s, &realm, &idp, "_a-active", NOW_SECS + 300);

    let deleted = sweep_saml_assertions(&realm, &s, NOW_SECS, ALL).expect("sweep");
    assert_eq!(deleted, 1, "only the expired replay sentinel is reclaimed");
    assert!(
        s.get(&realm, &keys::encode_saml_assertion_id(&idp, "_a-active"))
            .expect("get")
            .is_some(),
        "a sentinel whose assertion can still be replayed must survive"
    );
}

#[test]
fn sweep_saml_key_spaces_are_isolated_across_realms() {
    let (s, _dir) = storage();
    let realm_a = RealmId::generate();
    let realm_b = RealmId::generate();
    let idp = crate::core::IdpId::generate();

    seed_saml_state(&s, &realm_b, "other-realm", NOW_SECS - 7200);
    seed_saml_assertion(&s, &realm_b, &idp, "_a-other", NOW_SECS - 1);

    assert_eq!(
        sweep_saml_states(&realm_a, &s, NOW_SECS, ALL).expect("sweep states"),
        0
    );
    assert_eq!(
        sweep_saml_assertions(&realm_a, &s, NOW_SECS, ALL).expect("sweep assertions"),
        0
    );
    assert!(
        s.get(&realm_b, &keys::encode_saml_state_key("other-realm"))
            .expect("get")
            .is_some(),
        "realm_b entries must be untouched by a realm_a sweep"
    );
}

#[test]
fn sweep_expired_includes_saml_key_spaces() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let now_secs = (T0 + ONE_HOUR) / 1_000_000;
    let idp = crate::core::IdpId::generate();

    seed_saml_state(&s, &realm, "stale", now_secs - 7200);
    seed_saml_assertion(&s, &realm, &idp, "_a-expired", now_secs - 60);

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);
    assert_eq!(
        stats.saml_states_deleted, 1,
        "sweep_expired must reclaim expired SAML request state"
    );
    assert_eq!(
        stats.saml_assertions_deleted, 1,
        "sweep_expired must reclaim expired SAML replay sentinels"
    );
}

#[test]
fn sweep_expired_reclaims_expired_revoked_jtis() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let now_secs = (T0 + ONE_HOUR) / 1_000_000;

    let stale = keys::encode_revoked_jti("jti-stale");
    s.put(&realm, &stale, &(now_secs - 3).to_le_bytes())
        .expect("put stale");
    let live = keys::encode_revoked_jti("jti-live");
    s.put(&realm, &live, &(now_secs + 3600).to_le_bytes())
        .expect("put live");
    let legacy = keys::encode_revoked_jti("jti-legacy");
    s.put(&realm, &legacy, b"1").expect("put legacy");

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);

    assert_eq!(
        stats.revoked_jtis_deleted, 1,
        "only the entry whose own exp has passed may be reclaimed"
    );
    assert!(
        s.get(&realm, &stale).expect("get").is_none(),
        "an expired blocklist entry must be reclaimed"
    );
    assert!(
        s.get(&realm, &live).expect("get").is_some(),
        "a blocklist entry for a still-valid token must survive"
    );
    assert!(
        s.get(&realm, &legacy).expect("get").is_some(),
        "a legacy no-expiry blocklist entry must survive"
    );
}

#[test]
fn sweep_expired_reclaims_orphaned_session_family_index_rows() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let session_id = crate::core::SessionId::generate();

    let live_family = StoredGrantFamily {
        family_id: "fam-live".into(),
        current_refresh_hash: "h".into(),
        session_id: session_id.clone(),
        realm_id: realm.clone(),
        revoked: false,
        created_at: Timestamp::from_micros(T0),
        expires_at: Timestamp::from_micros(T0 + 10 * ONE_HOUR),
        client_id: None,
        resources: Vec::new(),
        amr_values: Vec::new(),
        bound_jkt: None,
        scope_narrowed: false,
        granted_scope: None,
    };
    s.put(
        &realm,
        &keys::encode_grant_family("fam-live"),
        &serde_json::to_vec(&live_family).expect("serialize"),
    )
    .expect("put family");
    let live_row = keys::encode_session_grant_family(&session_id, "fam-live");
    s.put(&realm, &live_row, &[]).expect("put live row");

    let orphan_row = keys::encode_session_grant_family(&session_id, "fam-gone");
    s.put(&realm, &orphan_row, &[]).expect("put orphan row");

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);

    assert_eq!(
        stats.session_family_rows_deleted, 1,
        "only the index row whose grant family is gone may be reclaimed"
    );
    assert!(
        s.get(&realm, &orphan_row).expect("get").is_none(),
        "an index row pointing at a deleted grant family must be reclaimed"
    );
    assert!(
        s.get(&realm, &live_row).expect("get").is_some(),
        "an index row for a live grant family must survive: it is what \
         cascades refresh-token revocation when the session ends"
    );
}

#[test]
fn a_session_parent_link_goes_with_its_token_session() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let parent = crate::core::SessionId::generate();
    let live = crate::core::SessionId::generate();
    let gone = crate::core::SessionId::generate();
    s.put(&realm, &keys::encode_session_id(&live), b"session")
        .expect("put live session");
    for token_session in [&live, &gone] {
        s.put(
            &realm,
            &keys::encode_session_parent(token_session),
            parent.as_uuid().to_string().as_bytes(),
        )
        .expect("put link");
    }

    let deleted = sweep_session_parent_links(&realm, &s, ALL).expect("sweep");

    assert_eq!(deleted, 1, "only the link whose token session is gone");
    assert!(
        s.get(&realm, &keys::encode_session_parent(&gone))
            .expect("get")
            .is_none(),
        "a link to a deleted token session must be reclaimed"
    );
    assert!(
        s.get(&realm, &keys::encode_session_parent(&live))
            .expect("get")
            .is_some(),
        "a live token session keeps its link: logout follows it"
    );
}

#[test]
fn the_session_family_sweep_caches_none_of_the_families_it_checks() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    for i in 0..500 {
        let family_id = format!("fam-{i:04}");
        let session_id = crate::core::SessionId::generate();
        s.put(&realm, &keys::encode_grant_family(&family_id), b"{}")
            .expect("put family");
        s.put(
            &realm,
            &keys::encode_session_grant_family(&session_id, &family_id),
            &[],
        )
        .expect("put index row");
    }
    s.flush_memtable().expect("flush");
    let before = s.cache_footprint();

    let deleted = sweep_session_family_index(&realm, &s, ALL).expect("sweep");

    assert_eq!(deleted, 0, "every family exists, so no index row goes");
    assert_eq!(
        s.cache_footprint(),
        before,
        "(hot-tier entries, block-cache bytes): the sweep cached nothing"
    );
}

#[test]
fn sweep_expired_removes_abandoned_provider_sign_ins_and_keeps_open_ones() {
    use crate::identity::federation::StateBag;

    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let clock = fake_clock(T0 + ONE_HOUR);
    let mut kept = Vec::new();
    for (name, expires_at) in [
        ("old", T0 + ONE_HOUR - EXPIRY_MARGIN_MICROS - 1),
        ("open", T0 + ONE_HOUR - EXPIRY_MARGIN_MICROS + 1),
    ] {
        let bag = serde_json::to_vec(&StateBag {
            state_token: name.to_string(),
            realm_id: realm.clone(),
            idp_id: crate::core::IdpId::generate(),
            nonce: "n".to_string(),
            pkce_verifier: "v".to_string(),
            return_to: "/".to_string(),
            expires_at: Timestamp::from_micros(expires_at),
            apple_user_json: None,
            fresh: None,
            replaces: None,
        })
        .expect("state");
        let state = keys::encode_federation_state_key(name);
        s.put(&realm, &state, &bag).expect("put state");
        let confirm = keys::encode_federation_confirm_key(name);
        let ticket = format!(r#"{{"expires_at":{expires_at}}}"#);
        s.put(&realm, &confirm, ticket.as_bytes())
            .expect("put ticket");
        kept = vec![state, confirm];
    }

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);

    assert_eq!(stats.federation_states_deleted, 2, "{stats:?}");
    for key in kept {
        assert!(
            s.get(&realm, &key).expect("get").is_some(),
            "an open sign-in was removed: {}",
            String::from_utf8_lossy(&key)
        );
    }
}

fn reserve(s: &EmbeddedStorageEngine, realm: &RealmId, name: &str, at: i64, owner: bool) {
    let row = StoredEmailReservation {
        reserved_at_micros: at,
        user_id: owner.then(crate::core::UserId::generate),
    };
    let row = serde_json::to_vec(&row).expect("reservation");
    s.put(realm, &keys::encode_email_reserved(name), &row)
        .expect("put reservation");
}

fn reserved(s: &EmbeddedStorageEngine, realm: &RealmId) -> Vec<String> {
    let prefix = keys::email_reserved_scan_prefix();
    let rows = s.scan(realm, &prefix, &keys::prefix_end(&prefix));
    let name = |key: &[u8]| String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
    rows.expect("scan").iter().map(|r| name(&r.key)).collect()
}

#[test]
fn a_reservation_of_a_deleted_user_goes_after_90_days() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let ninety_days = 90 * 24 * ONE_HOUR;
    reserve(&s, &realm, "over", T0, false);
    reserve(&s, &realm, "holds", T0 + 1, false);
    reserve(&s, &realm, "user-exists", T0, true);
    let clock = fake_clock(T0 + ninety_days + EXPIRY_MARGIN_MICROS);

    let stats = sweep_expired(&realm, &s, &clock, &CleanupConfig::default(), &[]);

    assert_eq!(stats.email_reservations_deleted, 1, "{stats:?}");
    assert_eq!(reserved(&s, &realm), ["holds", "user-exists"]);
}

#[test]
fn one_run_deletes_at_most_max_per_type_reservations() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    for name in ["a", "b", "c"] {
        reserve(&s, &realm, name, T0, false);
    }
    let clock = fake_clock(T0 + 91 * 24 * ONE_HOUR);
    let config = CleanupConfig {
        max_per_type: 2,
        ..CleanupConfig::default()
    };

    sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(reserved(&s, &realm), ["c"]);
    sweep_expired(&realm, &s, &clock, &config, &[]);
    assert_eq!(reserved(&s, &realm), Vec::<String>::new());
}

#[test]
fn a_row_that_is_renewed_between_the_read_and_the_delete_stays() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    reserve(&s, &realm, "over", T0, false);
    reserve(&s, &realm, "renewed", T0 + 1, false);

    let deleted = super::over::sweep_unchanged_rows_over(
        &realm,
        &s,
        &keys::email_reserved_scan_prefix(),
        ALL,
        |row: &StoredEmailReservation| {
            if row.reserved_at_micros == T0 + 1 {
                reserve(&s, &realm, "renewed", T0 + ONE_HOUR, false);
            }
            true
        },
    );

    assert_eq!(deleted.expect("sweep"), 1);
    assert_eq!(reserved(&s, &realm), ["renewed"]);
}

#[test]
fn a_repeat_mark_is_kept_for_a_day_and_then_deleted() {
    let (s, _dir) = storage();
    let realm = RealmId::generate();
    let mark = |name: &str| [crate::core::REPEAT_MARK_KEY_PREFIX, name.as_bytes()].concat();
    let a_day_later = fake_clock(T0 + 24 * ONE_HOUR + EXPIRY_MARGIN_MICROS);
    s.put(&realm, &mark("old"), &T0.to_be_bytes()).expect("put");
    s.put(&realm, &mark("new"), &(T0 + 1).to_be_bytes())
        .expect("put");

    let config = CleanupConfig::default();
    let stats = sweep_expired(&realm, &s, &a_day_later, &config, &[]);
    assert_eq!(stats.repeat_marks_deleted, 1);
    assert_eq!(s.get(&realm, &mark("old")).expect("get"), None);
    let kept = s.get(&realm, &mark("new")).expect("get");
    assert_eq!(kept, Some((T0 + 1).to_be_bytes().to_vec()));
}
