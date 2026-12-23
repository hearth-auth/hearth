use super::*;

use std::sync::atomic::{AtomicI64, Ordering};

use crate::identity::types::{AatToolPermission, DeriveAatRequest, IssueAatRequest};
use crate::identity::{AgentOwner, CreateAgentRequest};

#[derive(Debug)]
struct SteppingClock {
    micros: AtomicI64,
    step: AtomicI64,
}

impl Clock for SteppingClock {
    fn now(&self) -> Timestamp {
        let step = self.step.load(Ordering::SeqCst);
        Timestamp::from_micros(self.micros.fetch_add(step, Ordering::SeqCst))
    }
}

#[test]
fn a_parent_that_expires_while_a_child_is_derived_is_refused_as_expired() {
    let (_dir, storage) = storage();
    let clock = Arc::new(SteppingClock {
        micros: AtomicI64::new(1_000_000),
        step: AtomicI64::new(0),
    });
    let audit = Arc::new(EmbeddedAuditEngine::new(
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let engine = EmbeddedIdentityEngine::new(
        storage,
        Arc::clone(&clock) as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine creation")
    .with_hibp_transport(Arc::new(NeverPwnedStub));
    let realm = create_test_realm(&engine);
    let owner = create_test_user(&engine, &realm);
    let agent = engine
        .create_agent(
            &realm,
            &CreateAgentRequest {
                display_name: "aat-expiry-agent".to_string(),
                description: None,
                owner: AgentOwner::User(owner.id().clone()),
                capabilities: vec![],
                max_delegation_depth: 1,
                endpoint_url: None,
            },
            None,
        )
        .expect("create agent");
    let tools = vec![AatToolPermission {
        tool: "search".to_string(),
        actions: vec!["invoke".to_string()],
        constraints: crate::identity::types::AatConstraints::Unconstrained,
    }];

    let derived: Vec<bool> = (1..=8)
        .map(|lifetime_secs| {
            clock.step.store(0, Ordering::SeqCst);
            let parent_aat = engine
                .issue_aat(
                    &realm,
                    &IssueAatRequest {
                        agent_id: agent.id().clone(),
                        tools: tools.clone(),
                        scope: vec![],
                        aud: None,
                        expires_in_secs: Some(lifetime_secs),
                    },
                )
                .expect("issue parent")
                .aat;
            clock.step.store(1_000_000, Ordering::SeqCst);
            let child = engine.derive_aat(
                &realm,
                &DeriveAatRequest {
                    parent_aat,
                    tools: tools.clone(),
                    scope: vec![],
                    aud: None,
                    expires_in_secs: None,
                },
            );
            assert!(
                matches!(child, Ok(_) | Err(IdentityError::AatExpired)),
                "a parent with {lifetime_secs} s left: {:?}",
                child.map(|c| c.expires_in_secs)
            );
            child.is_ok()
        })
        .collect();

    assert!(
        !derived[0] && derived[7],
        "the lifetimes must cover both outcomes: {derived:?}"
    );
}

fn storage() -> (tempfile::TempDir, Arc<dyn StorageEngine>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = StorageConfig::dev(dir.path().to_path_buf());
    let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("open storage"));
    (dir, storage)
}
