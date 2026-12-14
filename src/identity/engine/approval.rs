use crate::audit::AuditAction;
use crate::core::{AgentId, ClaimValue, CustomClaims};
use crate::identity::approval_notifier;
use crate::identity::prelude::*;
use crate::identity::types::{
    ApprovalRequest, ApprovalRequestResponse, ApprovalRequestStatus, ApprovalWebhookPayload,
    CapabilityTokenInfo, CreateApprovalRequestInput, Page, ProtectedResource,
    ProtectedResourceReconcileReport, RegisterProtectedResourceRequest, Rfc8693Request,
    Rfc8693Response, UpdateProtectedResourceRequest,
};
use crate::identity::{keys, IdentityError};

use super::EmbeddedIdentityEngine;
use crate::core::RealmId;

const DEFAULT_CAPABILITY_TTL_SECS: i64 = 300;
const MAX_CAPABILITY_TTL_SECS: i64 = 3600;
const DEFAULT_APPROVAL_EXPIRY_SECS: i64 = 3600;

#[derive(serde::Serialize)]
struct ApprovalOutboxEntry<'a> {
    request_id: &'a str,
}

impl EmbeddedIdentityEngine {
    pub(super) fn store_approval_request(
        &self,
        realm_id: &RealmId,
        request: &CreateApprovalRequestInput,
    ) -> Result<ApprovalRequest, IdentityError> {
        self.require_active_agent(realm_id, &request.agent_id)?;

        let now = self.clock.now();
        let now_secs = now.as_micros() / 1_000_000;
        let expires_in = request
            .expires_in_secs
            .unwrap_or(DEFAULT_APPROVAL_EXPIRY_SECS);
        let expires_in = expires_in.clamp(1, DEFAULT_APPROVAL_EXPIRY_SECS);
        let exp_secs = now_secs + expires_in;

        let request_id = uuid::Uuid::new_v4().to_string();

        let record = ApprovalRequest {
            request_id: request_id.clone(),
            agent_id: request.agent_id.clone(),
            tool: request.tool.clone(),
            action: request.action.clone(),
            context: request.context.clone(),
            delegation_chain: request.delegation_chain.clone(),
            status: ApprovalRequestStatus::Pending,
            requested_at: now,
            expires_at: crate::core::Timestamp::from_micros(exp_secs * 1_000_000),
            resolved_at: None,
            denial_reason: None,
        };

        let primary_key = keys::encode_approval_request_id(&request_id);
        let list_key = keys::encode_approval_request_list(&request_id);
        let pending_key = keys::encode_approval_request_pending(&request_id);
        let outbox_key = keys::encode_approval_webhook_outbox(&request_id);
        let bytes = serde_json::to_vec(&record).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;

        let outbox_bytes = serde_json::to_vec(&ApprovalOutboxEntry {
            request_id: &request_id,
        })
        .unwrap_or_else(|_| b"1".to_vec());

        self.storage
            .put_batch(
                realm_id,
                &[
                    (primary_key, bytes),
                    (list_key, b"1".to_vec()),
                    (pending_key, b"1".to_vec()),
                    (outbox_key, outbox_bytes),
                ],
            )
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ApprovalRequested,
            "approval_request",
            &request_id,
        )?;

        Ok(record)
    }

    fn require_active_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
    ) -> Result<(), IdentityError> {
        let agent = self
            .get_agent(realm_id, agent_id)?
            .ok_or(IdentityError::AgentNotFound)?;
        if agent.status() == crate::identity::AgentStatus::Active {
            Ok(())
        } else {
            Err(IdentityError::AgentRevoked)
        }
    }

    fn mint_capability_token(
        &self,
        realm_id: &RealmId,
        request: &ApprovalRequest,
        now_secs: i64,
        ttl: i64,
    ) -> Result<String, IdentityError> {
        use crate::identity::tokens::TokenClaims;

        let signing_key = self.get_signing_key_or_default(realm_id);
        let jti = uuid::Uuid::new_v4().to_string();
        let exp = now_secs + ttl;
        let sub = request.agent_id.as_uuid().to_string();

        let mut custom = CustomClaims::new();
        custom.insert("approval_id", ClaimValue::text(request.request_id.clone()));
        custom.insert("tool", ClaimValue::text(request.tool.clone()));
        custom.insert("action", ClaimValue::text(request.action.clone()));

        let claims = TokenClaims {
            sub,
            iss: self.config.token.issuer.clone(),
            aud: crate::identity::tokens::Audience::Single("hearth:capability".to_string()),
            exp,
            iat: now_secs,
            nbf: None,
            sid: String::new(),
            tid: realm_id.as_uuid().to_string(),
            oid: None,
            token_type: "capability".to_string(),
            jti: Some(jti),
            fid: None,
            scope: Some(format!("tool.{}.{}", request.tool, request.action)),
            nonce: None,
            azp: None,
            cnf: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: vec![
                format!("tool.{}.{}", request.tool, request.action),
                format!("approval.{}.approved", request.request_id),
            ],
            act: None,
            amr: Vec::new(),
            sv: None,
            custom,
        };

        signing_key
            .issue_token(&claims)
            .map_err(|e| IdentityError::SigningError {
                reason: e.to_string(),
            })
    }

    pub(super) fn notify_approval_webhook(&self, realm_id: &RealmId, request: &ApprovalRequest) {
        let cfg = match self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|r| r.config().approval_webhook.clone())
        {
            Some(c) => c,
            None => return,
        };

        let delivery_id = format!("approval:{}", request.request_id);

        let payload = ApprovalWebhookPayload {
            delivery_id: delivery_id.clone(),
            request_id: request.request_id.clone(),
            agent_id: request.agent_id.as_uuid().to_string(),
            tool: request.tool.clone(),
            action: request.action.clone(),
            context: request.context.clone(),
            delegation_chain: request.delegation_chain.clone(),
            approve_url: format!(
                "{}/v1/approval-requests/{}/approve",
                self.config.token.issuer.trim_end_matches('/'),
                request.request_id
            ),
            deny_url: format!(
                "{}/v1/approval-requests/{}/deny",
                self.config.token.issuer.trim_end_matches('/'),
                request.request_id
            ),
            expires_at_secs: request.expires_at.as_micros() / 1_000_000,
        };

        match self.approval_client.deliver(&cfg, &payload) {
            Ok(()) => {
                approval_notifier::log_delivery_success(&request.request_id, &cfg.url);
                let outbox_key = keys::encode_approval_webhook_outbox(&request.request_id);
                if let Err(e) = self.storage.delete(realm_id, &outbox_key) {
                    tracing::warn!(
                        request_id = %request.request_id,
                        error = %e,
                        "delivered approval webhook but failed to remove outbox entry"
                    );
                }
            }
            Err(reason) => {
                approval_notifier::log_delivery_failure(&request.request_id, &reason);
            }
        }
    }
}

fn expired_if_past(mut record: ApprovalRequest, now: crate::core::Timestamp) -> ApprovalRequest {
    if record.status == ApprovalRequestStatus::Pending && record.expires_at <= now {
        record.status = ApprovalRequestStatus::Expired;
    }
    record
}

impl DelegationEngine for EmbeddedIdentityEngine {
    fn get_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
    ) -> Result<ApprovalRequest, IdentityError> {
        let key = keys::encode_approval_request_id(request_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ApprovalRequestNotFound)?;
        let record: ApprovalRequest =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(expired_if_past(record, self.clock.now()))
    }

    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        capability_ttl_secs: Option<i64>,
    ) -> Result<ApprovalRequestResponse, IdentityError> {
        let lock = self.approval_request_lock(request_id);
        let _guard = lock
            .lock()
            .expect("approval_locks per-request mutex poisoned");

        let key = keys::encode_approval_request_id(request_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ApprovalRequestNotFound)?;
        let mut record: ApprovalRequest =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if record.status != ApprovalRequestStatus::Pending {
            return Err(IdentityError::ApprovalRequestNotPending {
                current_status: format!("{:?}", record.status).to_lowercase(),
            });
        }

        let now = self.clock.now();
        if record.expires_at <= now {
            return Err(IdentityError::ApprovalRequestExpired);
        }

        self.require_active_agent(realm_id, &record.agent_id)?;

        let now_secs = now.as_micros() / 1_000_000;
        let ttl = capability_ttl_secs
            .unwrap_or(DEFAULT_CAPABILITY_TTL_SECS)
            .clamp(1, MAX_CAPABILITY_TTL_SECS);

        let cap_token = self.mint_capability_token(realm_id, &record, now_secs, ttl)?;

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_approval(request_id),
            record.expires_at,
        )? {
            return Err(IdentityError::ApprovalRequestNotPending {
                current_status: "resolved".to_string(),
            });
        }

        record.status = ApprovalRequestStatus::Approved;
        record.resolved_at = Some(now);

        let updated_bytes =
            serde_json::to_vec(&record).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let pending_key = keys::encode_approval_request_pending(request_id);
        self.storage
            .delete(realm_id, &pending_key)
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ApprovalGranted,
            "approval_request",
            request_id,
        )?;

        Ok(ApprovalRequestResponse {
            request_id: request_id.to_string(),
            status: ApprovalRequestStatus::Approved,
            capability_token: Some(CapabilityTokenInfo {
                token: cap_token,
                expires_in_secs: ttl,
            }),
        })
    }

    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        reason: Option<String>,
    ) -> Result<ApprovalRequestResponse, IdentityError> {
        let lock = self.approval_request_lock(request_id);
        let _guard = lock
            .lock()
            .expect("approval_locks per-request mutex poisoned");

        let key = keys::encode_approval_request_id(request_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::ApprovalRequestNotFound)?;
        let mut record: ApprovalRequest =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if record.status != ApprovalRequestStatus::Pending {
            return Err(IdentityError::ApprovalRequestNotPending {
                current_status: format!("{:?}", record.status).to_lowercase(),
            });
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_approval(request_id),
            record.expires_at,
        )? {
            return Err(IdentityError::ApprovalRequestNotPending {
                current_status: "resolved".to_string(),
            });
        }

        let now = self.clock.now();
        record.status = ApprovalRequestStatus::Denied;
        record.resolved_at = Some(now);
        record.denial_reason = reason;

        let updated_bytes =
            serde_json::to_vec(&record).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let pending_key = keys::encode_approval_request_pending(request_id);
        self.storage
            .delete(realm_id, &pending_key)
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::ApprovalDenied,
            "approval_request",
            request_id,
        )?;

        Ok(ApprovalRequestResponse {
            request_id: request_id.to_string(),
            status: ApprovalRequestStatus::Denied,
            capability_token: None,
        })
    }

    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        status_filter: Option<ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<ApprovalRequest>, IdentityError> {
        let use_pending_index = matches!(status_filter, Some(ApprovalRequestStatus::Pending));

        let prefix = if use_pending_index {
            keys::approval_request_pending_scan_prefix()
        } else {
            keys::approval_request_list_scan_prefix()
        };
        let end = keys::prefix_end(&prefix);

        let index_entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut request_ids: Vec<String> = index_entries
            .iter()
            .filter_map(|e| {
                let s = String::from_utf8_lossy(&e.key);
                s.rsplit(':').next().map(str::to_string)
            })
            .collect();

        if let Some(c) = cursor {
            if let Some(pos) = request_ids.iter().position(|id| id == c) {
                request_ids = request_ids.into_iter().skip(pos + 1).collect();
            }
        }

        let has_more = request_ids.len() > limit;
        request_ids.truncate(limit);

        let now = self.clock.now();
        let mut items = Vec::new();
        for rid in &request_ids {
            let pk = keys::encode_approval_request_id(rid);
            let Some(bytes) = self.storage.get(realm_id, &pk).map_err(Self::storage_err)? else {
                continue;
            };
            let record: ApprovalRequest =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let record = expired_if_past(record, now);

            if let Some(ref sf) = status_filter {
                if &record.status != sf {
                    continue;
                }
            }

            items.push(record);
        }

        let next_cursor = if has_more {
            items.last().map(|r| r.request_id.clone())
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn flush_approval_webhook_outbox(&self, realm_id: &RealmId) -> (u64, u64) {
        if self
            .get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|r| r.config().approval_webhook.clone())
            .is_none()
        {
            return (0, 0);
        }

        let prefix = keys::approval_webhook_outbox_scan_prefix();
        let end = keys::prefix_end(&prefix);

        let entries = match self.storage.scan(realm_id, &prefix, &end) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    realm_id = %realm_id,
                    error = %e,
                    "failed to scan approval webhook outbox"
                );
                return (0, 0);
            }
        };

        let mut delivered = 0u64;
        let mut remaining = 0u64;
        for entry in entries {
            let key_str = String::from_utf8_lossy(&entry.key);
            let Some(request_id) = key_str.strip_prefix("appreq:outbox:") else {
                continue;
            };

            let Ok(request) = self.get_approval_request(realm_id, request_id) else {
                continue;
            };

            self.notify_approval_webhook(realm_id, &request);
            match self.storage.get(realm_id, &entry.key) {
                Ok(None) => delivered += 1,
                _ => remaining += 1,
            }
            #[allow(clippy::disallowed_methods)]
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        (delivered, remaining)
    }

    fn validate_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        tool_name: &str,
        action: &str,
        caller_sub: &str,
    ) -> Result<AgentId, IdentityError> {
        let deny = || IdentityError::ToolApprovalRequired {
            tool: tool_name.to_string(),
        };

        let claims = self
            .verify_token_signature_for_realm(realm_id, token)
            .map_err(|_| deny())?;

        if claims.token_type != "capability" {
            return Err(deny());
        }

        if !claims.aud.contains("hearth:capability") {
            return Err(deny());
        }

        let now_secs = self.clock.now().as_micros() / 1_000_000;
        if claims.exp <= now_secs {
            return Err(deny());
        }

        let token_tool = claims.custom.text("tool").ok_or_else(deny)?;
        let token_action = claims.custom.text("action").ok_or_else(deny)?;
        if token_tool != tool_name || token_action != action {
            return Err(deny());
        }

        let jti = claims.jti.as_deref().ok_or_else(deny)?;
        let jti_key = keys::encode_capability_jti(jti);

        if claims.sub != caller_sub {
            return Err(deny());
        }

        let agent_uuid = uuid::Uuid::parse_str(&claims.sub).map_err(|_| deny())?;
        let agent_id = AgentId::new(agent_uuid);

        self.require_active_agent(realm_id, &agent_id)
            .map_err(|_| deny())?;

        let recorded = self
            .storage
            .put_if_absent(realm_id, &jti_key, b"1")
            .map_err(Self::storage_err)?;
        if !recorded {
            return Err(deny());
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::AgentToolInvocation,
            "tool",
            &format!("{}.{}", token_tool, token_action),
        )?;

        Ok(agent_id)
    }

    fn register_protected_resource(
        &self,
        realm_id: &RealmId,
        request: &RegisterProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.store_protected_resource(realm_id, request)
    }

    fn get_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<Option<ProtectedResource>, IdentityError> {
        self.load_protected_resource(realm_id, resource_id)
    }

    fn list_protected_resources(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<ProtectedResource>, IdentityError> {
        self.load_protected_resources(realm_id)
    }

    fn update_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
        request: &UpdateProtectedResourceRequest,
    ) -> Result<ProtectedResource, IdentityError> {
        self.apply_protected_resource_update(realm_id, resource_id, request)
    }

    fn delete_protected_resource(
        &self,
        realm_id: &RealmId,
        resource_id: &crate::core::ResourceServerId,
    ) -> Result<(), IdentityError> {
        self.remove_protected_resource(realm_id, resource_id)
    }

    fn reconcile_protected_resources(
        &self,
        realm_id: &RealmId,
        declared: &[RegisterProtectedResourceRequest],
    ) -> Result<ProtectedResourceReconcileReport, IdentityError> {
        self.reconcile_declared_protected_resources(realm_id, declared)
    }

    fn canonical_protected_resource(
        &self,
        realm_id: &RealmId,
        resource: &str,
    ) -> Result<String, IdentityError> {
        self.resolve_authorization_resource(realm_id, resource)
            .map(|uri| uri.as_str().to_string())
    }

    fn rfc8693_token_exchange(
        &self,
        realm_id: &RealmId,
        request: &Rfc8693Request,
    ) -> Result<Rfc8693Response, IdentityError> {
        self.exchange_rfc8693_token(realm_id, request)
    }

    fn check_and_record_actor_jti(
        &self,
        realm_id: &RealmId,
        jti: &str,
        now_secs: i64,
        exp_secs: i64,
    ) -> Result<(), IdentityError> {
        self.claim_actor_jti(realm_id, jti, now_secs, exp_secs)
    }

    fn list_delegation_grants(
        &self,
        realm_id: &RealmId,
        user_sub: &str,
    ) -> Result<Vec<crate::identity::types::DelegationGrantEntry>, IdentityError> {
        self.load_live_delegation_grants(realm_id, user_sub)
    }

    fn revoke_delegation_grant(
        &self,
        realm_id: &RealmId,
        delegation_id: &str,
        user_sub: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_user_delegation_grant(realm_id, delegation_id, user_sub)
    }

    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateApprovalRequestInput,
    ) -> Result<crate::identity::types::ApprovalRequest, IdentityError> {
        self.require_active_realm(realm_id)?;
        let approval = self.store_approval_request(realm_id, request)?;
        self.notify_approval_webhook(realm_id, &approval);
        Ok(approval)
    }

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::IssueAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.mint_aat(realm_id, request)
    }

    fn derive_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::DeriveAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.mint_derived_aat(realm_id, request)
    }

    fn validate_aat(
        &self,
        realm_id: &RealmId,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<crate::identity::types::AatClaims, IdentityError> {
        self.parse_and_validate_aat(realm_id, aat, expected_aud)
    }

    fn revoke_aat(&self, realm_id: &RealmId, jti: &str) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.mark_aat_revoked(realm_id, jti)
    }

    fn issue_transaction_token(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::CreateTransactionTokenRequest,
    ) -> Result<crate::identity::types::TransactionTokenResponse, IdentityError> {
        self.mint_transaction_token(realm_id, request)
    }

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::types::TransactionTokenClaims, IdentityError> {
        self.redeem_transaction_token(realm_id, token)
    }
}
