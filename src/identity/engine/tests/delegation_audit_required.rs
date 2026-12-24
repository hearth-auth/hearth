use super::*;

use crate::audit::{AuditAction, AuditError};
use crate::identity::Rfc8693Request;

pub(super) struct RefusesOneAction {
    pub(super) inner: Arc<EmbeddedAuditEngine>,
    pub(super) action: AuditAction,
}

impl RefusesOneAction {
    fn check(&self, action: &AuditAction) -> Result<(), AuditError> {
        if *action == self.action {
            return Err(AuditError::Storage("audit store unavailable".into()));
        }
        Ok(())
    }
}

impl AuditEngine for RefusesOneAction {
    fn recent(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, crate::audit::AuditError> {
        self.inner.recent(query)
    }

    fn append(
        &self,
        event: &crate::audit::CreateAuditEvent,
    ) -> Result<crate::audit::AuditEvent, AuditError> {
        self.check(&event.action)?;
        self.inner.append(event)
    }

    fn export_chain_material(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<crate::audit::AuditChainMaterial>, AuditError> {
        self.inner.export_chain_material(realm_id)
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        self.inner.on_replicated_row(realm_id, key);
    }

    fn on_replicated_snapshot(&self) {
        self.inner.on_replicated_snapshot();
    }

    fn forget_realm(&self, realm_id: &RealmId) {
        self.inner.forget_realm(realm_id);
    }

    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        events: &mut dyn Iterator<Item = crate::audit::AuditEvent>,
    ) -> Result<crate::audit::AuditImportOutcome, AuditError> {
        self.inner.import_event_stream(realm_id, events)
    }

    fn query(
        &self,
        query: &crate::audit::AuditQuery,
    ) -> Result<Vec<crate::audit::AuditEvent>, AuditError> {
        self.inner.query(query)
    }

    fn verify_integrity(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<bool, AuditError> {
        self.inner.verify_integrity(realm_id, start, end)
    }

    fn get_retention_config(
        &self,
        realm_id: &RealmId,
    ) -> Result<crate::audit::AuditRetentionConfig, AuditError> {
        self.inner.get_retention_config(realm_id)
    }

    fn set_retention_config(
        &self,
        realm_id: &RealmId,
        config: &crate::audit::AuditRetentionConfig,
    ) -> Result<(), AuditError> {
        self.inner.set_retention_config(realm_id, config)
    }

    fn prune_before(&self, realm_id: &RealmId, cutoff: Timestamp) -> Result<u64, AuditError> {
        self.inner.prune_before(realm_id, cutoff)
    }

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, AuditError> {
        self.inner.count_events(realm_id)
    }

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, AuditError> {
        self.inner.prune_oldest(realm_id, n)
    }

    fn with_pending_append(
        &self,
        request: &crate::audit::CreateAuditEvent,
        rows: crate::storage::RowWrite<'_>,
    ) -> Result<crate::audit::AuditPendingWrite, AuditError> {
        self.check(&request.action)?;
        self.inner.with_pending_append(request, rows)
    }
}

#[test]
fn a_delegation_whose_audit_write_fails_issues_no_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = Arc::new(
        EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).expect("open"),
    ) as Arc<dyn StorageEngine>;
    let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
    let audit = Arc::new(RefusesOneAction {
        inner: Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock) as Arc<dyn Clock>,
        )),
        action: AuditAction::AgentDelegation,
    });
    let engine = EmbeddedIdentityEngine::new(
        Arc::clone(&storage),
        clock as Arc<dyn Clock>,
        IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        },
        audit as Arc<dyn AuditEngine>,
    )
    .expect("engine")
    .with_hibp_transport(Arc::new(NeverPwnedStub));

    let realm = create_test_realm(&engine);
    declare_test_scopes(&engine, &realm, &["mcp:tools:invoke"]);
    let user = create_test_user(&engine, &realm);
    let client_id = engine
        .register_client(
            &realm,
            &crate::identity::RegisterClientRequest {
                client_name: "audited-exchanger".to_string(),
                redirect_uris: vec!["https://client.example.com/cb".to_string()],
                client_secret: Some("audited-exchanger-secret!".to_string()),
                grant_types: vec!["urn:ietf:params:oauth:grant-type:token-exchange".to_string()],
                require_consent: false,
                ..Default::default()
            },
        )
        .expect("register exchange client")
        .client_id()
        .clone();
    let session = engine
        .create_session(&realm, user.id(), &SessionContext::default())
        .expect("session");
    let subject_token = engine
        .issue_tokens_with_context(
            &realm,
            user.id(),
            session.id(),
            &crate::identity::TokenIssuanceContext {
                amr: Vec::new(),
                client_id: Some(client_id.clone()),
                granted_scopes: std::iter::once("mcp:tools:invoke".to_string()).collect(),
                oid: None,
                resource: None,
                dpop_jkt: None,
            },
        )
        .expect("subject token")
        .access_token()
        .to_string();

    let result = engine.rfc8693_token_exchange(
        &realm,
        &Rfc8693Request {
            client_id,
            subject_token,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token".to_string(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            scope: Some("mcp:tools:invoke".to_string()),
            resource: None,
            audience: None,
            dpop_jkt: None,
            dpop_jti: None,
        },
    );
    assert!(
        matches!(result, Err(IdentityError::AuditFailure { .. })),
        "a delegation that cannot be audited must not issue a token, got: {result:?}"
    );
    assert_eq!(
        engine
            .list_delegation_grants(&realm, &user.id().to_string())
            .expect("list")
            .len(),
        0,
        "no delegation grant is stored for a token that was not issued"
    );
}

#[test]
fn a_sign_in_over_an_old_one_deletes_its_rows_with_and_without_the_audit_event() {
    for refused in [AuditAction::AgentDelegation, AuditAction::SessionCreated] {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("open"),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let audit = Arc::new(RefusesOneAction {
            inner: Arc::new(EmbeddedAuditEngine::new(
                Arc::clone(&storage),
                Arc::clone(&clock) as Arc<dyn Clock>,
            )),
            action: refused,
        });
        let config = IdentityConfig {
            credential: CredentialConfig::fast_for_testing(),
            ..IdentityConfig::default()
        };
        let engine = EmbeddedIdentityEngine::new(Arc::clone(&storage), clock, config, audit)
            .expect("engine");
        let realm = create_test_realm(&engine);
        let user = create_test_user(&engine, &realm);
        let sign_in = |replaces| {
            let context = SessionContext {
                replaces,
                ..SessionContext::default()
            };
            engine
                .create_session(&realm, user.id(), &context)
                .expect("sign in")
        };
        let old = sign_in(None);
        let row = keys::encode_live_session(old.id());
        assert!(storage.get(&realm, &row).expect("read").is_some());

        let new = sign_in(Some((old.id().clone(), realm.clone())));

        assert_eq!(storage.get(&realm, &row).expect("read"), None);
        let live = |session| engine.get_session(&realm, session).expect("read").is_some();
        assert_eq!((live(old.id()), live(new.id())), (false, true));
    }
}
