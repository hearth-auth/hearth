use std::io::Write;
use std::sync::Arc;
use std::thread;

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{AgentId, Clock, FakeClock, RealmId, Timestamp};
use hearth::identity::prelude::*;
use hearth::identity::{
    AgentOwner, ApprovalRequestStatus, CreateAgentRequest, CreateApprovalRequestInput,
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig,
};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

fn open_engine(dir: &std::path::Path) -> (Arc<EmbeddedStorageEngine>, EmbeddedIdentityEngine) {
    let config = StorageConfig::dev(dir.to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000_000)));
    let identity_config = IdentityConfig {
        credential: CredentialConfig::fast_for_testing(),
        ..IdentityConfig::default()
    };
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )) as Arc<dyn AuditEngine>;
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage) as Arc<dyn StorageEngine>,
        clock as Arc<dyn Clock>,
        identity_config,
        audit,
    )
    .expect("engine init");
    (storage, engine)
}

fn make_realm_and_agent(engine: &EmbeddedIdentityEngine) -> (RealmId, AgentId) {
    let realm = engine
        .create_realm(&CreateRealmRequest {
            name: format!("sim-appr-{}", uuid::Uuid::new_v4()),
            config: None,
        })
        .expect("create realm")
        .id()
        .clone();

    let owner = engine
        .create_user(
            &realm,
            &CreateUserRequest {
                email: format!("owner-{}@sim.test", uuid::Uuid::new_v4()),
                display_name: "Owner".to_string(),
                ..Default::default()
            },
        )
        .expect("create owner user")
        .id()
        .clone();

    let agent = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "sim-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner),
                capabilities: vec![],
                max_delegation_depth: 3,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent")
        .id()
        .clone();

    (realm, agent)
}

fn make_request(agent_id: AgentId) -> CreateApprovalRequestInput {
    CreateApprovalRequestInput {
        agent_id,
        tool: "delete_file".to_string(),
        action: "invoke".to_string(),
        context: serde_json::json!({"file": "/tmp/test.log"}),
        delegation_chain: vec![],
        expires_in_secs: Some(3600),
    }
}

#[test]
fn simulation_approval_cas_create_crash_discards_partial_record() {
    let seed = 60u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut request_ids = Vec::new();
    let realm_id;

    {
        let (_storage, engine) = open_engine(dir.path());
        let (realm, agent) = make_realm_and_agent(&engine);
        realm_id = realm;

        for _ in 0..2 {
            let created = engine
                .create_approval_request(&realm_id, &make_request(agent.clone()))
                .expect("create approval request");
            request_ids.push(created.request_id);
        }
    }

    {
        let wal_path = dir.path().join("hearth.wal");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal for corruption");
        file.write_all(&4096u32.to_le_bytes())
            .expect("write orphan length header");
        file.sync_all().expect("sync");
    }

    {
        let (_storage, engine) = open_engine(dir.path());

        let page = engine
            .list_approval_requests(&realm_id, None, None, 100)
            .expect("list after crash");
        assert_eq!(
            page.items.len(),
            2,
            "crashed create must be rolled back entirely — no partial record (seed={seed})"
        );

        for rid in &request_ids {
            let req = engine
                .get_approval_request(&realm_id, rid)
                .expect("get survived request");
            assert_eq!(
                req.status,
                ApprovalRequestStatus::Pending,
                "survived request {rid} must remain Pending after crash (seed={seed})"
            );
        }

        let pending_page = engine
            .list_approval_requests(&realm_id, Some(ApprovalRequestStatus::Pending), None, 100)
            .expect("list pending after crash");
        assert_eq!(
            pending_page.items.len(),
            2,
            "pending index must match total count after crash rollback (seed={seed})"
        );
    }
}

#[test]
fn simulation_approval_cas_transition_crash_leaves_recoverable_state() {
    let seed = 61u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm_id;
    let request_id;

    {
        let (_storage, engine) = open_engine(dir.path());
        let (realm, agent) = make_realm_and_agent(&engine);
        realm_id = realm;

        let created = engine
            .create_approval_request(&realm_id, &make_request(agent))
            .expect("create approval request");
        request_id = created.request_id;
    }

    {
        let config = StorageConfig::dev(dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("reopen storage"));
        let pending_key = format!("appreq:pending:{request_id}").into_bytes();
        storage
            .delete(&realm_id, &pending_key)
            .expect("delete pending key (simulating first half of approve)");
    }

    {
        let (_storage, engine) = open_engine(dir.path());

        let req = engine
            .get_approval_request(&realm_id, &request_id)
            .expect("get request after partial approve crash");
        assert_eq!(
            req.status,
            ApprovalRequestStatus::Pending,
            "primary record must remain Pending after crash before put(Approved) (seed={seed})"
        );

        let pending_page = engine
            .list_approval_requests(&realm_id, Some(ApprovalRequestStatus::Pending), None, 100)
            .expect("list pending after partial approve");
        assert_eq!(
            pending_page.items.len(),
            0,
            "pending index must be empty after the delete half of approve survived crash (seed={seed})"
        );

        let response = engine
            .approve_approval_request(&realm_id, &request_id, None)
            .expect("second approve must succeed after crash (idempotent recovery)");
        assert_eq!(
            response.status,
            ApprovalRequestStatus::Approved,
            "approve must transition to Approved on idempotent recovery (seed={seed})"
        );
        assert!(
            response.capability_token.is_some(),
            "approved request must yield a capability token on recovery (seed={seed})"
        );

        let final_req = engine
            .get_approval_request(&realm_id, &request_id)
            .expect("get after recovery approve");
        assert_eq!(
            final_req.status,
            ApprovalRequestStatus::Approved,
            "request must be Approved in storage after recovery (seed={seed})"
        );
    }
}

#[test]
fn simulation_approval_webhook_outbox_survives_crash_before_delivery() {
    let seed = 62u64;

    let dir = tempfile::tempdir().expect("tempdir");
    let realm_id;
    let request_id;

    {
        let (_storage, engine) = open_engine(dir.path());
        let (realm, agent) = make_realm_and_agent(&engine);
        realm_id = realm;

        let created = engine
            .create_approval_request(&realm_id, &make_request(agent))
            .expect("create approval request");
        request_id = created.request_id;
    }

    {
        let wal_path = dir.path().join("hearth.wal");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open wal for corruption");
        file.write_all(&4096u32.to_le_bytes())
            .expect("write orphan length header");
        file.sync_all().expect("sync");
    }

    {
        let (storage, engine) = open_engine(dir.path());

        let req = engine
            .get_approval_request(&realm_id, &request_id)
            .expect("get request after crash");
        assert_eq!(
            req.status,
            ApprovalRequestStatus::Pending,
            "request must survive crash-before-delivery reopen (seed={seed})"
        );

        let outbox_prefix = b"appreq:outbox:".to_vec();
        let outbox_end = {
            let mut end = outbox_prefix.clone();
            *end.last_mut().expect("non-empty") += 1;
            end
        };

        let outbox_entries = storage
            .scan(&realm_id, &outbox_prefix, &outbox_end)
            .expect("scan outbox");
        assert_eq!(
            outbox_entries.len(),
            1,
            "outbox entry must survive crash-before-delivery — written atomically with the create batch (seed={seed})"
        );

        let outbox_key_str = String::from_utf8_lossy(&outbox_entries[0].key);
        assert!(
            outbox_key_str.ends_with(&request_id),
            "outbox entry must be for the created request (seed={seed}); got key={outbox_key_str}"
        );
    }
}

#[test]
fn simulation_approval_cas_concurrent_approve_deny_exactly_one_wins() {
    let seed = 63u64;

    let dir = tempfile::tempdir().expect("tempdir");

    let (storage, engine) = open_engine(dir.path());
    let (realm_id, agent_id) = make_realm_and_agent(&engine);

    let created = engine
        .create_approval_request(&realm_id, &make_request(agent_id))
        .expect("create approval request");
    let request_id = created.request_id;

    drop(storage);
    let engine = Arc::new(engine);

    let rid_approve = request_id.clone();
    let realm_approve = realm_id.clone();
    let engine_approve = Arc::clone(&engine);

    let rid_deny = request_id.clone();
    let realm_deny = realm_id.clone();
    let engine_deny = Arc::clone(&engine);

    let handle_approve = thread::spawn(move || {
        engine_approve.approve_approval_request(&realm_approve, &rid_approve, None)
    });

    let handle_deny = thread::spawn(move || {
        engine_deny.deny_approval_request(
            &realm_deny,
            &rid_deny,
            Some("concurrent test".to_string()),
        )
    });

    let result_approve = handle_approve.join().expect("approve thread panicked");
    let result_deny = handle_deny.join().expect("deny thread panicked");

    let (winner_status, loser_err) = match (&result_approve, &result_deny) {
        (Ok(r), Err(e)) => (r.status.clone(), e),
        (Err(e), Ok(r)) => (r.status.clone(), e),
        (Ok(_), Ok(_)) => panic!(
            "both approve and deny succeeded on the same Pending request — CAS violated (seed={seed})"
        ),
        (Err(e1), Err(e2)) => panic!(
            "both approve and deny failed — one must succeed; approve={e1:?} deny={e2:?} (seed={seed})"
        ),
    };

    assert!(
        winner_status == ApprovalRequestStatus::Approved
            || winner_status == ApprovalRequestStatus::Denied,
        "winning transition must land in Approved or Denied (seed={seed})"
    );

    assert!(
        matches!(
            loser_err,
            hearth::identity::IdentityError::ApprovalRequestNotPending { .. }
        ),
        "losing transition must return ApprovalRequestNotPending, got {loser_err:?} (seed={seed})"
    );

    let final_req = engine
        .get_approval_request(&realm_id, &request_id)
        .expect("get final state");
    assert_eq!(
        final_req.status, winner_status,
        "storage must match the winner's transition (seed={seed})"
    );
    assert!(
        final_req.status != ApprovalRequestStatus::Pending,
        "request must not remain Pending after a race (seed={seed})"
    );
}
