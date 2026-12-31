use serde::{Deserialize, Serialize};

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{AgentId, ClientId, RealmId, Timestamp, TokenSubject, UserId};
use crate::identity::prelude::*;
use crate::identity::tokens::{delegation_chain, TokenClaims};
use crate::identity::types::{
    ApprovalDecider, ApprovalRequest, ApprovalRequestStatus, CapabilityTokenInfo,
    CreateApprovalRequestInput, Page, ProtectedResource, ProtectedResourceReconcileReport,
    RegisterProtectedResourceRequest, Rfc8693Request, Rfc8693Response, ToolCall, ToolCaller,
    UpdateProtectedResourceRequest,
};
use crate::identity::{keys, ClientTrustLevel, IdentityError};
use crate::rbac::tool_permissions::ToolAccessDecision;
use crate::storage::Precondition;

use super::single_use::single_use_marker;
use super::{audit_metadata, EmbeddedIdentityEngine};

const DEFAULT_CAPABILITY_TTL_SECS: i64 = 300;
const MAX_CAPABILITY_TTL_SECS: i64 = 3600;
const DEFAULT_APPROVAL_EXPIRY_SECS: i64 = 3600;
const NOTICE_INTERVAL_MICROS: i64 = 5 * 60 * 1_000_000;
const MAX_CONTEXT_BYTES: usize = 2 * 1024;
const MAX_NAME_BYTES: usize = 256;
const REQUESTS_OF_AN_APP_PER_DAY: u32 = 100;
const DAY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;
const CAPABILITY_AUDIENCE: &str = "hearth:capability";

impl EmbeddedIdentityEngine {
    fn store_approval_request(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        input: &CreateApprovalRequestInput,
    ) -> Result<ApprovalRequest, IdentityError> {
        self.serve_agent_of_token(realm_id, claims)?;
        let (Some(TokenSubject::User(user_id)), Some(caller)) = (
            TokenSubject::parse(&claims.sub),
            self.tool_caller(realm_id, claims)?,
        ) else {
            return Err(IdentityError::InvalidToken);
        };
        if matches!(caller, ToolCaller::App(_)) && claims.act.is_some() {
            return Err(IdentityError::Unauthorized);
        }
        let call = &input.call;
        validate_request(input)?;
        match self.tool_access(realm_id, claims, &call.tool)? {
            ToolAccessDecision::RequireApproval => {}
            ToolAccessDecision::Allow => {
                return Err(IdentityError::InvalidInput {
                    reason: "this tool needs no approval".to_string(),
                })
            }
            ToolAccessDecision::Deny => {
                return Err(IdentityError::ToolAccessDenied {
                    tool: call.tool.clone(),
                })
            }
        }

        if let ToolCaller::App(app) = &caller {
            self.count_request_of_app(realm_id, &user_id, app)?;
        }

        let now = self.clock.now();
        let expires_in = input
            .expires_in_secs
            .unwrap_or(DEFAULT_APPROVAL_EXPIRY_SECS)
            .clamp(1, DEFAULT_APPROVAL_EXPIRY_SECS);
        let record = ApprovalRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            agent_id: match &caller {
                ToolCaller::Agent(id) => id.clone(),
                ToolCaller::App(id) => AgentId::new(*id.as_uuid()),
            },
            client_id: match caller {
                ToolCaller::Agent(_) => None,
                ToolCaller::App(id) => Some(id),
            },
            user_id: Some(user_id.clone()),
            tool: call.tool.clone(),
            action: call.action.clone(),
            parameters: call.parameters.clone(),
            context: input.context.clone(),
            delegation_chain: delegation_chain(&claims.sub, claims.act.as_ref()),
            status: ApprovalRequestStatus::Pending,
            requested_at: now,
            expires_at: after_secs(now, expires_in),
            resolved_at: None,
            decided_by: None,
            capability_expires_at: None,
            denial_reason: None,
        };
        let id = &record.request_id;
        self.storage
            .put_batch(
                realm_id,
                &[
                    (keys::encode_approval_request_id(id), encode(&record)?),
                    (keys::encode_approval_request_list(id), b"1".to_vec()),
                    (
                        keys::encode_approval_request_of_user(&user_id, id),
                        b"1".to_vec(),
                    ),
                    (keys::encode_approval_request_pending(id), b"1".to_vec()),
                ],
            )
            .map_err(Self::storage_err)?;
        self.audit_approval(
            realm_id,
            Actor::Client(ClientId::new(*record.agent_id.as_uuid())),
            AuditAction::ApprovalRequested,
            &record,
        )?;
        Ok(record)
    }

    fn count_request_of_app(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        app: &ClientId,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_approvals_asked(user_id, app);
        let lock = self.approval_request_lock(&String::from_utf8_lossy(&key));
        let _turn = lock.hold();
        let now = self.clock.now();
        let row = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        let asked = row
            .and_then(|row| serde_json::from_slice::<Asked>(&row).ok())
            .filter(|asked| asked.counts_at(now))
            .unwrap_or(Asked {
                since: now,
                requests: 0,
            });
        if asked.requests >= REQUESTS_OF_AN_APP_PER_DAY {
            return Err(IdentityError::RateLimited);
        }
        let row = Asked {
            requests: asked.requests + 1,
            ..asked
        };
        self.storage
            .put(realm_id, &key, &encode(&row)?)
            .map_err(Self::storage_err)
    }

    pub(super) fn tool_caller(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
    ) -> Result<Option<ToolCaller>, IdentityError> {
        let of_a_user = matches!(
            TokenSubject::parse(&claims.sub),
            Some(TokenSubject::User(_))
        );
        let given_to_an_app = claims.act.is_none() && of_a_user;
        let id = if given_to_an_app {
            claims
                .client_id()
                .and_then(crate::identity::tokens::parse_issued_client_id)
                .map(|id| AgentId::new(*id.as_uuid()))
        } else {
            acting_agent_id(claims)
        };
        let Some(id) = id else {
            return Ok(None);
        };
        if !given_to_an_app && self.get_agent(realm_id, &id)?.is_some() {
            return Ok(Some(ToolCaller::Agent(id)));
        }
        Ok(self
            .get_client(realm_id, &ClientId::new(*id.as_uuid()))?
            .filter(|client| Self::refuse_inactive_client(client).is_ok() && !client.is_agent())
            .filter(|client| {
                !given_to_an_app || client.trust_level() == ClientTrustLevel::ThirdParty
            })
            .map(|client| ToolCaller::App(client.client_id().clone())))
    }

    fn require_active_caller(
        &self,
        realm_id: &RealmId,
        caller: &ToolCaller,
    ) -> Result<(), IdentityError> {
        match caller {
            ToolCaller::Agent(id) => self.require_active_agent(realm_id, id),
            ToolCaller::App(id) => self
                .get_client(realm_id, id)?
                .filter(|client| Self::refuse_inactive_client(client).is_ok())
                .map(drop)
                .ok_or_else(|| IdentityError::InvalidInput {
                    reason: "the app that asked is no longer active".to_string(),
                }),
        }
    }

    fn audit_approval(
        &self,
        realm_id: &RealmId,
        actor: Actor,
        action: AuditAction,
        record: &ApprovalRequest,
    ) -> Result<(), IdentityError> {
        let ctx = AuditContext {
            actor,
            metadata: Some(AuditMetadata::of(&audit_metadata::Approval {
                agent_id: audit_metadata::agent_id(&record.asked_by()),
                client_id: audit_metadata::client_id(&record.asked_by()),
                user_id: record.user_id.as_ref().map(ToString::to_string),
                tool: &record.tool,
                action: &record.action,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            action,
            "approval_request",
            &record.request_id,
        )?;
        Ok(())
    }

    fn audit_tool_call(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        caller: Option<&ToolCaller>,
        call: &ToolCall,
        (outcome, approval_id): (&str, Option<&str>),
    ) -> Result<(), IdentityError> {
        let subject = TokenSubject::parse(&claims.sub);
        let app = match caller {
            Some(ToolCaller::App(id)) if claims.act.is_none() => {
                Some(TokenSubject::Client(id.clone()).to_string())
            }
            _ => None,
        };
        let actor = app
            .as_deref()
            .or(claims.act.as_ref().map(|act| act.sub.as_str()))
            .unwrap_or(&claims.sub);
        let ctx = AuditContext {
            actor: match (caller, subject) {
                (Some(ToolCaller::Agent(id)), _) => Actor::Client(ClientId::new(*id.as_uuid())),
                (Some(ToolCaller::App(id)), _) => Actor::Client(id.clone()),
                (None, Some(TokenSubject::User(id))) => Actor::User(id),
                (None, Some(TokenSubject::Client(id))) => Actor::Client(id),
                (None, _) => Actor::Anonymous,
            },
            metadata: Some(AuditMetadata::of(&audit_metadata::ToolInvocation {
                actor,
                agent_id: caller.and_then(audit_metadata::agent_id),
                client_id: caller.and_then(audit_metadata::client_id),
                on_behalf_of: (actor != claims.sub).then_some(claims.sub.as_str()),
                delegation_chain: delegation_chain(&claims.sub, claims.act.as_ref()),
                tool: &call.tool,
                action: &call.action,
                outcome,
                approval_id,
                token_jti: claims.jti.as_deref(),
                dpop_jkt: claims.cnf.as_ref().map(|cnf| cnf.jkt.as_str()),
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::AgentToolInvocation,
            "tool",
            &format!("{}.{}", call.tool, call.action),
        )?;
        Ok(())
    }

    fn decide_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        decider: &ApprovalDecider,
        action: AuditAction,
        decide: impl FnOnce(&mut ApprovalRequest, Timestamp),
    ) -> Result<ApprovalRequest, IdentityError> {
        self.require_active_realm(realm_id)?;
        let lock = self.approval_request_lock(request_id);
        let _guard = lock.hold();

        let mut record = self.get_approval_request(realm_id, request_id)?;
        if let ApprovalDecider::User(user_id) = decider {
            if record.user_id.as_ref() != Some(user_id) {
                return Err(IdentityError::ApprovalRequestNotFound);
            }
        }
        match record.status {
            ApprovalRequestStatus::Pending => {}
            ApprovalRequestStatus::Expired => return Err(IdentityError::ApprovalRequestExpired),
            _ => {
                return Err(IdentityError::ApprovalRequestNotPending {
                    current_status: format!("{:?}", record.status).to_lowercase(),
                })
            }
        }
        if action == AuditAction::ApprovalGranted {
            self.require_active_caller(realm_id, &record.asked_by())?;
        }
        let now = self.clock.now();
        record.resolved_at = Some(now);
        record.decided_by = Some(decider.user_id().clone());
        let consumed = keys::encode_consumed_approval(request_id);
        let mark = single_use_marker(record.expires_at).to_vec();
        decide(&mut record, now);
        if !self.write_if(
            realm_id,
            &[Precondition::absent(consumed.clone())],
            &[
                (consumed, mark),
                (
                    keys::encode_approval_request_id(request_id),
                    encode(&record)?,
                ),
            ],
            &[keys::encode_approval_request_pending(request_id)],
        )? {
            return Err(IdentityError::ApprovalRequestNotPending {
                current_status: "resolved".to_string(),
            });
        }
        self.audit_approval(
            realm_id,
            Actor::User(decider.user_id().clone()),
            action,
            &record,
        )?;
        Ok(record)
    }

    fn approval_requests_are_indexed(&self, realm_id: &RealmId) -> bool {
        let mark = keys::APPROVAL_REQUESTS_INDEXED_BY_USER;
        matches!(self.storage.get(realm_id, mark), Ok(Some(_)))
    }

    fn index_approval_requests_by_user(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        if self.approval_requests_are_indexed(realm_id) {
            return Ok(());
        }
        let prefix = keys::approval_request_id_scan_prefix();
        let rows = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        let mut index = Vec::with_capacity(rows.len() + 1);
        for row in rows {
            let request: ApprovalRequest =
                serde_json::from_slice(&row.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(user) = &request.user_id {
                let key = keys::encode_approval_request_of_user(user, &request.request_id);
                index.push((key, b"1".to_vec()));
            }
        }
        let mark = keys::APPROVAL_REQUESTS_INDEXED_BY_USER;
        index.push((mark.to_vec(), b"1".to_vec()));
        self.storage
            .put_batch(realm_id, &index)
            .map_err(Self::storage_err)
    }

    fn forget_old_approval_notices(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        let now = self.clock.now();
        let mut removed = 0;
        for (prefix, counts) in [
            (
                keys::approval_notice_scan_prefix(),
                notice_is_recent as fn(&[u8], Timestamp) -> bool,
            ),
            (keys::approvals_asked_scan_prefix(), row_of_asked_counts),
        ] {
            let rows = self
                .storage
                .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
                .map_err(Self::storage_err)?;
            for row in rows.iter().filter(|row| !counts(&row.value, now)) {
                self.storage
                    .delete(realm_id, &row.key)
                    .map_err(Self::storage_err)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn capability_token(
        &self,
        realm_id: &RealmId,
        request: &ApprovalRequest,
    ) -> Result<Option<CapabilityTokenInfo>, IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let Some(expires_at) = request
            .capability_expires_at
            .map(|at| at.as_micros() / 1_000_000)
            .filter(|at| request.status == ApprovalRequestStatus::Approved && *at > now_secs)
        else {
            return Ok(None);
        };
        let claims = TokenClaims {
            sub: match request.asked_by() {
                ToolCaller::Agent(id) => TokenSubject::Agent(id),
                ToolCaller::App(id) => TokenSubject::Client(id),
            }
            .to_string(),
            iss: self.config.token.issuer.clone(),
            aud: crate::identity::tokens::Audience::Single(CAPABILITY_AUDIENCE.to_string()),
            exp: expires_at,
            iat: now_secs,
            nbf: None,
            sid: String::new(),
            tid: realm_id.as_uuid().to_string(),
            oid: None,
            token_type: "capability".to_string(),
            jti: Some(request.request_id.clone()),
            fid: None,
            scope: None,
            nonce: None,
            azp: None,
            cnf: None,
            roles: Vec::new(),
            groups: Vec::new(),
            org_groups: Vec::new(),
            permissions: Vec::new(),
            act: None,
            amr: Vec::new(),
            custom: crate::core::CustomClaims::new(),
        };
        let token = self
            .issuing_key(realm_id)?
            .issue_token(&claims)
            .map_err(|e| IdentityError::SigningError {
                reason: e.to_string(),
            })?;
        Ok(Some(CapabilityTokenInfo {
            token,
            expires_in_secs: expires_at - now_secs,
        }))
    }

    fn stopped_since_approval(&self, realm_id: &RealmId, record: &ApprovalRequest) -> bool {
        record.resolved_at.is_none_or(|at| {
            let at = at.as_micros() / 1_000_000;
            self.agent_token_is_cut_off(realm_id, &record.agent_id, at)
                || self.is_client_uuid_cut_off(realm_id, *record.agent_id.as_uuid(), at)
        })
    }

    pub(super) fn approval_of_capability_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<ApprovalRequest>, IdentityError> {
        let Ok(claims) = self.verify_token_signature_for_realm(realm_id, token) else {
            return Ok(None);
        };
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let Some(request_id) = claims.jti.as_deref().filter(|_| {
            claims.token_type == "capability"
                && claims.aud.contains(CAPABILITY_AUDIENCE)
                && claims.exp > now_secs
        }) else {
            return Ok(None);
        };
        match self.get_approval_request(realm_id, request_id) {
            Ok(record) if record.status == ApprovalRequestStatus::Approved => Ok(Some(record)),
            Ok(_) | Err(IdentityError::ApprovalRequestNotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn validate_request(input: &CreateApprovalRequestInput) -> Result<(), IdentityError> {
    let name_is_valid = |name: &str| !name.is_empty() && name.len() <= MAX_NAME_BYTES;
    let reason = if !name_is_valid(&input.call.tool) || !name_is_valid(&input.call.action) {
        "tool and action must have 1 to 256 bytes"
    } else if input
        .context
        .as_ref()
        .is_some_and(|c| c.len() > MAX_CONTEXT_BYTES)
    {
        "context must not exceed 2 KiB"
    } else {
        return Ok(());
    };
    Err(IdentityError::InvalidInput {
        reason: reason.to_string(),
    })
}

pub(super) fn acting_agent_id(claims: &TokenClaims) -> Option<AgentId> {
    let actor = claims.act.as_ref().map_or(&claims.sub, |act| &act.sub);
    match TokenSubject::parse(actor)? {
        TokenSubject::Agent(id) => Some(id),
        TokenSubject::Client(id) => Some(AgentId::new(*id.as_uuid())),
        TokenSubject::User(id) => claims.act.as_ref().map(|_| AgentId::new(*id.as_uuid())),
    }
}

fn after_secs(now: Timestamp, secs: i64) -> Timestamp {
    Timestamp::from_micros((now.as_micros() / 1_000_000 + secs) * 1_000_000)
}

fn encode(record: &impl Serialize) -> Result<Vec<u8>, IdentityError> {
    serde_json::to_vec(record).map_err(|e| IdentityError::Serialization {
        reason: e.to_string(),
    })
}

#[derive(Serialize, Deserialize)]
struct Asked {
    since: Timestamp,
    requests: u32,
}

impl Asked {
    fn counts_at(&self, now: Timestamp) -> bool {
        now.as_micros().saturating_sub(self.since.as_micros()) < DAY_MICROS
    }
}

fn row_of_asked_counts(row: &[u8], now: Timestamp) -> bool {
    serde_json::from_slice::<Asked>(row).is_ok_and(|asked| asked.counts_at(now))
}

fn notice_is_recent(row: &[u8], now: Timestamp) -> bool {
    std::str::from_utf8(row)
        .ok()
        .and_then(|sent| sent.parse::<i64>().ok())
        .is_some_and(|sent| now.as_micros().saturating_sub(sent) < NOTICE_INTERVAL_MICROS)
}

fn expired_if_past(mut record: ApprovalRequest, now: Timestamp) -> ApprovalRequest {
    let undecidable = record.expires_at <= now || record.user_id.is_none();
    if record.status == ApprovalRequestStatus::Pending && undecidable {
        record.status = ApprovalRequestStatus::Expired;
    }
    record
}

impl DelegationEngine for EmbeddedIdentityEngine {
    fn create_approval_request(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        request: &CreateApprovalRequestInput,
    ) -> Result<ApprovalRequest, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.store_approval_request(realm_id, claims, request)
    }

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

    fn get_approval_request_of_agent(
        &self,
        realm_id: &RealmId,
        agent_id: &AgentId,
        request_id: &str,
    ) -> Result<(ApprovalRequest, Option<CapabilityTokenInfo>), IdentityError> {
        let record = self.get_approval_request(realm_id, request_id)?;
        if record.agent_id != *agent_id {
            return Err(IdentityError::ApprovalRequestNotFound);
        }
        let token = self.capability_token(realm_id, &record)?;
        Ok((record, token))
    }

    fn get_approval_request_of_app(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        request_id: &str,
    ) -> Result<(ApprovalRequest, Option<CapabilityTokenInfo>), IdentityError> {
        if !self.introspected_token_is_live(realm_id, claims)? {
            return Err(IdentityError::InvalidToken);
        }
        let caller = self.tool_caller(realm_id, claims)?;
        let record = self.get_approval_request(realm_id, request_id)?;
        let user = record.user_id.clone().map(TokenSubject::User);
        if caller != Some(record.asked_by())
            || user.is_none()
            || TokenSubject::parse(&claims.sub) != user
        {
            return Err(IdentityError::ApprovalRequestNotFound);
        }
        let token = self.capability_token(realm_id, &record)?;
        Ok((record, token))
    }

    fn approve_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        decider: &ApprovalDecider,
        capability_ttl_secs: Option<i64>,
    ) -> Result<ApprovalRequest, IdentityError> {
        let ttl = capability_ttl_secs
            .unwrap_or(DEFAULT_CAPABILITY_TTL_SECS)
            .clamp(1, MAX_CAPABILITY_TTL_SECS);
        self.decide_approval_request(
            realm_id,
            request_id,
            decider,
            AuditAction::ApprovalGranted,
            |record, now| {
                record.status = ApprovalRequestStatus::Approved;
                record.capability_expires_at = Some(after_secs(now, ttl));
            },
        )
    }

    fn deny_approval_request(
        &self,
        realm_id: &RealmId,
        request_id: &str,
        decider: &ApprovalDecider,
        reason: Option<String>,
    ) -> Result<ApprovalRequest, IdentityError> {
        self.decide_approval_request(
            realm_id,
            request_id,
            decider,
            AuditAction::ApprovalDenied,
            |record, _| {
                record.status = ApprovalRequestStatus::Denied;
                record.denial_reason = reason;
            },
        )
    }

    fn claim_approval_notice(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let key = keys::encode_approval_notice(user_id);
        let lock = format!("notice:{}", user_id.as_uuid());
        let lock = self.approval_request_lock(&lock);
        let _turn = lock.hold();
        let last = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        let now = self.clock.now();
        if last.is_some_and(|row| notice_is_recent(&row, now)) {
            return Ok(false);
        }
        let row = now.as_micros().to_string().into_bytes();
        self.storage
            .put(realm_id, &key, &row)
            .map_err(Self::storage_err)?;
        Ok(true)
    }

    fn list_approval_requests(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        status_filter: Option<ApprovalRequestStatus>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<ApprovalRequest>, IdentityError> {
        let of_user = user_id.filter(|_| self.approval_requests_are_indexed(realm_id));
        let prefix = if let Some(user) = of_user {
            keys::approval_requests_of_user_scan_prefix(user)
        } else if status_filter == Some(ApprovalRequestStatus::Pending) {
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
            request_ids.retain(|id| id.as_str() > c);
        }

        let now = self.clock.now();
        let mut items = Vec::new();
        for rid in &request_ids {
            if items.len() > limit {
                break;
            }
            let pk = keys::encode_approval_request_id(rid);
            let Some(bytes) = self.storage.get(realm_id, &pk).map_err(Self::storage_err)? else {
                continue;
            };
            let record: ApprovalRequest =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let record = expired_if_past(record, now);

            let wrong_status = status_filter.is_some_and(|status| record.status != status);
            let wrong_user = user_id.is_some_and(|id| record.user_id.as_ref() != Some(id));
            if wrong_status || wrong_user {
                continue;
            }

            items.push(record);
        }

        let next_cursor = if items.len() > limit {
            items.truncate(limit);
            items.last().map(|r: &ApprovalRequest| r.request_id.clone())
        } else {
            None
        };

        Ok(Page { items, next_cursor })
    }

    fn sweep_approval_requests(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        self.drop_old_approval_webhook(realm_id)?;
        self.index_approval_requests_by_user(realm_id)?;
        let mut removed = self.forget_old_approval_notices(realm_id)?;
        let outbox = keys::approval_webhook_outbox_scan_prefix();
        let pending = keys::approval_request_pending_scan_prefix();
        for prefix in [&outbox, &pending] {
            let rows = self
                .storage
                .scan(realm_id, prefix, &keys::prefix_end(prefix))
                .map_err(Self::storage_err)?;
            for row in rows {
                let id = String::from_utf8_lossy(row.key.get(prefix.len()..).unwrap_or_default());
                let waits = prefix == &pending
                    && match self.get_approval_request(realm_id, &id) {
                        Ok(record) => record.status == ApprovalRequestStatus::Pending,
                        Err(IdentityError::ApprovalRequestNotFound) => false,
                        Err(e) => return Err(e),
                    };
                if !waits {
                    self.storage
                        .delete(realm_id, &row.key)
                        .map_err(Self::storage_err)?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    fn authorize_approved_call(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        capability_token: &str,
        call: &ToolCall,
    ) -> Result<ToolCaller, IdentityError> {
        if !self.introspected_token_is_live(realm_id, claims)? {
            return Err(IdentityError::InvalidToken);
        }
        let not_approved = || IdentityError::ToolApprovalRequired {
            tool: call.tool.clone(),
        };
        let record = self
            .approval_of_capability_token(realm_id, capability_token)?
            .filter(|record| record.covers(call))
            .filter(|record| !self.stopped_since_approval(realm_id, record))
            .ok_or_else(not_approved)?;
        let caller = self
            .tool_caller(realm_id, claims)?
            .filter(|caller| *caller == record.asked_by())
            .ok_or_else(not_approved)?;
        let asked_for = record.user_id.clone().map(TokenSubject::User);
        if asked_for.is_none() || TokenSubject::parse(&claims.sub) != asked_for {
            return Err(not_approved());
        }
        if self.tool_access(realm_id, claims, &call.tool)? == ToolAccessDecision::Deny {
            return Err(IdentityError::ToolAccessDenied {
                tool: call.tool.clone(),
            });
        }
        if let (ToolCaller::App(app), Some(decided)) = (&caller, record.resolved_at) {
            if !self.agreed_since(realm_id, claims, app, decided)? {
                return Err(not_approved());
            }
        }
        let first_use = self
            .storage
            .put_if_absent(
                realm_id,
                &keys::encode_capability_jti(&record.request_id),
                b"1",
            )
            .map_err(Self::storage_err)?;
        if !first_use {
            return Err(not_approved());
        }
        self.audit_tool_call(
            realm_id,
            claims,
            Some(&caller),
            call,
            ("allowed", Some(&record.request_id)),
        )?;
        Ok(caller)
    }

    fn record_tool_call(
        &self,
        realm_id: &RealmId,
        claims: &TokenClaims,
        call: &ToolCall,
        allowed: bool,
    ) -> Result<Option<ToolCaller>, IdentityError> {
        let caller = self.tool_caller(realm_id, claims)?;
        let outcome = if allowed { "allowed" } else { "refused" };
        self.audit_tool_call(realm_id, claims, caller.as_ref(), call, (outcome, None))?;
        Ok(caller)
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

    fn revoke_delegations_of_actor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        actor: &ClientId,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.revoke_actor_of_user(realm_id, user_id, actor)
    }

    fn issue_aat(
        &self,
        realm_id: &RealmId,
        request: &crate::identity::types::IssueAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.mint_aat(realm_id, request, None)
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

    fn validate_aat_with_token(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        aat: &str,
        expected_aud: Option<&str>,
    ) -> Result<crate::identity::types::AatClaims, IdentityError> {
        self.serve_agent_of_token(realm_id, token)?;
        Ok(self.checked_aat(realm_id, aat, expected_aud)?.0)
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
        self.mint_transaction_token(realm_id, request, None)
    }

    fn consume_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::types::TransactionTokenClaims, IdentityError> {
        self.redeem_transaction_token(realm_id, token, None)
    }

    fn issue_agent_aat(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &crate::identity::types::AgentAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.mint_aat_of_agent(realm_id, token, request)
    }

    fn derive_aat_for_agent(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &crate::identity::types::DeriveAatRequest,
    ) -> Result<crate::identity::types::AatResponse, IdentityError> {
        self.mint_derived_aat_for_agent(realm_id, token, request)
    }

    fn revoke_own_aat(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        jti: &str,
    ) -> Result<bool, IdentityError> {
        self.mark_own_aat_revoked(realm_id, token, jti)
    }

    fn issue_agent_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        request: &crate::identity::types::AgentTransactionRequest,
    ) -> Result<crate::identity::types::TransactionTokenResponse, IdentityError> {
        self.mint_transaction_token_of_agent(realm_id, token, request)
    }

    fn consume_own_transaction_token(
        &self,
        realm_id: &RealmId,
        token: &TokenClaims,
        transaction_token: &str,
    ) -> Result<crate::identity::types::TransactionTokenClaims, IdentityError> {
        let agent_id = self.agent_of_live_token(realm_id, token)?;
        self.redeem_transaction_token(realm_id, transaction_token, Some(&agent_id))
    }
}
