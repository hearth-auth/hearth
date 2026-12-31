use serde::{Deserialize, Serialize};

use crate::core::{
    AgentId, ClaimValue, ClientId, CustomClaims, OrganizationId, RealmId, ResourceServerId,
    Timestamp, UserId, WebhookId,
};
use crate::identity::tokens::CnfClaim;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsentRecord {
    pub user_id: UserId,
    pub client_id: ClientId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_oid: Option<OrganizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub granted_scopes: Vec<String>,
    pub disclosure: ConsentDisclosure,
    pub granted_at: Timestamp,
    pub updated_at: Timestamp,
    pub granted_by: UserId,
    pub granted_via: ConsentSurface,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsentSurface {
    Web,
    Device,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsentDisclosure {
    pub permissions: Vec<String>,
    pub oidc_scopes: Vec<String>,
    pub claims: Vec<String>,
}

impl ConsentDisclosure {
    pub fn is_subset_of(&self, stored: &Self) -> bool {
        fn subset(current: &[String], stored: &[String]) -> bool {
            current.iter().all(|c| stored.binary_search(c).is_ok())
        }
        subset(&self.permissions, &stored.permissions)
            && subset(&self.oidc_scopes, &stored.oidc_scopes)
            && subset(&self.claims, &stored.claims)
    }

    pub fn merge(&mut self, other: &Self) {
        fn union(into: &mut Vec<String>, other: &[String]) {
            into.extend(other.iter().cloned());
            into.sort();
            into.dedup();
        }
        union(&mut self.permissions, &other.permissions);
        union(&mut self.oidc_scopes, &other.oidc_scopes);
        union(&mut self.claims, &other.claims);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentKey {
    pub user_id: UserId,
    pub client_id: ClientId,
    pub org_id: Option<OrganizationId>,
    pub resource: Option<crate::core::Uri>,
}

#[derive(Clone, Debug)]
pub struct ConsentGrant {
    pub key: ConsentKey,
    pub scopes: Vec<String>,
    pub via: ConsentSurface,
}

#[derive(Clone, Debug)]
pub struct ConsentPreview {
    pub scopes: Vec<(String, Vec<String>)>,
    pub claims: Vec<String>,
    pub held: Option<ConsentRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentState {
    NotRequired,
    Held,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationScopes {
    pub scopes: Vec<String>,
    pub consent: ConsentState,
    pub org_id: Option<OrganizationId>,
    pub scope_narrowed: bool,
}

pub fn canonicalize_scopes(mut scopes: Vec<String>) -> Vec<String> {
    scopes.retain(|s| !s.trim().is_empty());
    for s in &mut scopes {
        *s = s.trim().to_string();
    }
    scopes.sort();
    scopes.dedup();
    scopes
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentExport {
    pub agent: Agent,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationLinkExport {
    pub user_id: UserId,
    pub idp_id: crate::core::IdpId,
    pub external_sub: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScimMappingKind {
    User,
    Group,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimMappingExport {
    pub kind: ScimMappingKind,
    pub external_id: String,
    pub subject_id: uuid::Uuid,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetiringSigningKeyExport {
    pub key_id: String,
    pub deadline_secs: u64,
    pub pkcs8: Vec<u8>,
}

impl std::fmt::Debug for RetiringSigningKeyExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetiringSigningKeyExport")
            .field("key_id", &self.key_id)
            .field("deadline_secs", &self.deadline_secs)
            .field("pkcs8", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevocationExport {
    Jti {
        jti: String,
        exp: Option<i64>,
    },
    DpopJkt {
        jkt: String,
    },
    AatJti {
        jti: String,
    },
    RaGeneration {
        user_id: String,
        generation: u64,
    },
    RaConsumed {
        marker: String,
        hash: String,
        expires_at: i64,
    },
    TrustPolicy {
        policy: CrossRealmTrustPolicy,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsentExport {
    pub storage_key: String,
    pub record: ConsentRecord,
}

pub type ScopesByResource = Vec<(Option<String>, Vec<String>)>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsentListEntry {
    pub record: ConsentRecord,
    pub scopes_by_resource: ScopesByResource,
    pub client_name: String,
    pub client_logo_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingAuthorizationRequest {
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub requested_scopes: Vec<String>,
    #[serde(default)]
    pub scope_narrowed: bool,
    pub state: String,
    pub response_type: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_jkt: Option<String>,
    pub response_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr_values: Vec<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentDecision {
    Approve,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Webhook {
    id: WebhookId,
    realm_id: RealmId,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Webhook {
    pub(crate) fn new(
        id: WebhookId,
        realm_id: RealmId,
        url: String,
        secret: Option<String>,
        events: Vec<String>,
        enabled: bool,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            realm_id,
            url,
            secret,
            events,
            enabled,
            created_at,
            updated_at,
        }
    }

    #[must_use]
    pub fn id(&self) -> &WebhookId {
        &self.id
    }

    #[must_use]
    pub fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }
}

#[derive(Clone, Debug)]
pub struct CreateWebhookRequest {
    pub url: String,
    pub secret: Option<String>,
    pub events: Vec<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateWebhookRequest {
    pub url: String,
    pub secret: Option<String>,
    pub events: Vec<String>,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", content = "id")]
pub enum AgentOwner {
    User(UserId),
    Organization(OrganizationId),
}

impl AgentOwner {
    pub fn storage_tag(&self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::Organization(_) => "org",
        }
    }

    pub fn uuid_str(&self) -> String {
        match self {
            Self::User(id) => id.as_uuid().to_string(),
            Self::Organization(id) => id.as_uuid().to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    id: AgentId,
    realm_id: RealmId,
    owner: AgentOwner,
    display_name: String,
    description: String,
    capabilities: Vec<String>,
    status: AgentStatus,
    max_delegation_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_url: Option<String>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl Agent {
    pub(crate) fn new(
        id: AgentId,
        realm_id: RealmId,
        owner: AgentOwner,
        display_name: String,
        description: String,
        capabilities: Vec<String>,
        status: AgentStatus,
        max_delegation_depth: u8,
        endpoint_url: Option<String>,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            realm_id,
            owner,
            display_name,
            description,
            capabilities,
            status,
            max_delegation_depth,
            endpoint_url,
            created_at,
            updated_at,
        }
    }

    pub fn id(&self) -> &AgentId {
        &self.id
    }

    pub fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }

    pub fn owner(&self) -> &AgentOwner {
        &self.owner
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    pub fn status(&self) -> AgentStatus {
        self.status
    }

    pub fn max_delegation_depth(&self) -> u8 {
        self.max_delegation_depth
    }

    pub fn endpoint_url(&self) -> Option<&str> {
        self.endpoint_url.as_deref()
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    pub(crate) fn set_display_name(&mut self, name: String) {
        self.display_name = name;
    }

    pub(crate) fn set_description(&mut self, description: String) {
        self.description = description;
    }

    pub(crate) fn set_capabilities(&mut self, capabilities: Vec<String>) {
        self.capabilities = capabilities;
    }

    pub(crate) fn set_status(&mut self, status: AgentStatus) {
        self.status = status;
    }

    pub(crate) fn set_max_delegation_depth(&mut self, depth: u8) {
        self.max_delegation_depth = depth;
    }

    pub(crate) fn set_owner(&mut self, owner: AgentOwner) {
        self.owner = owner;
    }

    pub(crate) fn set_endpoint_url(&mut self, endpoint_url: Option<String>) {
        self.endpoint_url = endpoint_url;
    }

    pub(crate) fn set_updated_at(&mut self, ts: Timestamp) {
        self.updated_at = ts;
    }
}

#[derive(Clone, Debug)]
pub struct CreateAgentRequest {
    pub display_name: String,
    pub description: Option<String>,
    pub owner: AgentOwner,
    pub capabilities: Vec<String>,
    pub max_delegation_depth: u8,
    pub endpoint_url: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateAgentRequest {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub capabilities: Option<Vec<String>>,
    pub max_delegation_depth: Option<u8>,
    pub endpoint_url: Option<String>,
    pub owner: Option<AgentOwner>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentNotServed {
    OwnerDisabled,
    OwnerDeleted,
}

#[derive(Clone, Debug, Default)]
pub struct ListAgentsQuery {
    pub owner_id: Option<AgentOwner>,
    pub status: Option<AgentStatus>,
    pub capability: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AgentLoginRequest {
    pub scopes: Vec<String>,
    pub jwks: Option<String>,
    pub dpop_bound_access_tokens: bool,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateAgentLoginRequest {
    pub scopes: Option<Vec<String>>,
    pub token_exchange_clients: Option<Vec<ClientId>>,
    pub jwks: Option<String>,
    pub dpop_bound_access_tokens: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct CreatedAgent {
    pub agent: Agent,
    pub login: crate::identity::oidc::OAuthClient,
    pub client_secret: Option<crate::identity::oidc::GeneratedClientSecret>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedResource {
    pub id: ResourceServerId,
    pub realm_id: RealmId,
    pub resource_uri: String,
    pub display_name: String,
    pub scopes: Vec<String>,
    pub required_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_client_id: Option<ClientId>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct RegisterProtectedResourceRequest {
    pub resource_uri: String,
    pub display_name: String,
    pub scopes: Vec<String>,
    pub required_claims: Vec<String>,
    pub introspection_client_id: Option<ClientId>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateProtectedResourceRequest {
    pub display_name: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub required_claims: Option<Vec<String>>,
    pub introspection_client_id: Option<Option<ClientId>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectedResourceReconcileReport {
    pub registered: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
}

impl ProtectedResourceReconcileReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.registered.is_empty() && self.updated.is_empty() && self.removed.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Rfc8693Request {
    pub client_id: ClientId,
    pub subject_token: String,
    pub subject_token_type: String,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub dpop_jkt: Option<String>,
    pub dpop_jti: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Rfc8693Response {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredDelegationGrant {
    pub delegation_id: String,
    pub actor_sub: String,
    pub user_sub: String,
    pub granted_scope: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub revoked: bool,
    pub token_jti: String,
    #[serde(default)]
    pub parent_token_jti: Option<String>,
    #[serde(default)]
    pub parent_token_expires_at: Option<Timestamp>,
}

impl StoredDelegationGrant {
    pub(crate) fn kept_until(&self) -> Timestamp {
        self.parent_token_expires_at
            .map_or(self.expires_at, |parent| parent.max(self.expires_at))
    }
}

#[derive(Clone, Debug)]
pub struct DelegationGrantEntry {
    pub delegation_id: String,
    pub actor_sub: String,
    pub granted_scopes: Vec<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AatToolPermission {
    pub tool: String,
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "AatConstraints::is_unconstrained")]
    pub constraints: AatConstraints,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum AatConstraints {
    #[default]
    Unconstrained,
    Limits(CustomClaims),
    NotAnObject(ClaimValue),
}

impl AatConstraints {
    #[must_use]
    pub fn is_unconstrained(&self) -> bool {
        matches!(self, Self::Unconstrained)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AatClaims {
    pub jti: String,
    pub iss: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub tools: Vec<AatToolPermission>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aat_parent: Option<String>,
    #[serde(default)]
    pub aat_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CnfClaim>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueAatRequest {
    pub agent_id: AgentId,
    pub tools: Vec<AatToolPermission>,
    pub scope: Vec<String>,
    pub aud: Option<String>,
    pub expires_in_secs: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAatRequest {
    #[serde(default)]
    pub agent_id: Option<AgentId>,
    pub tools: Vec<AatToolPermission>,
    pub scope: Vec<String>,
    pub aud: Option<String>,
    pub expires_in_secs: Option<i64>,
}

impl AgentAatRequest {
    #[must_use]
    pub fn for_agent(self, agent_id: AgentId) -> IssueAatRequest {
        IssueAatRequest {
            agent_id,
            tools: self.tools,
            scope: self.scope,
            aud: self.aud,
            expires_in_secs: self.expires_in_secs,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeriveAatRequest {
    pub parent_aat: String,
    pub tools: Vec<AatToolPermission>,
    pub scope: Vec<String>,
    pub aud: Option<String>,
    pub expires_in_secs: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AatResponse {
    pub aat: String,
    pub expires_in_secs: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionTokenClaims {
    pub jti: String,
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub txn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ClaimValue>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTransactionTokenRequest {
    pub requesting_agent_id: AgentId,
    pub target_agent_id: AgentId,
    pub txn_id: String,
    pub delegation_context: Option<ClaimValue>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTransactionRequest {
    #[serde(default)]
    pub requesting_agent_id: Option<AgentId>,
    pub target_agent_id: AgentId,
    pub txn_id: String,
    pub delegation_context: Option<ClaimValue>,
}

impl AgentTransactionRequest {
    #[must_use]
    pub fn from_agent(self, requesting_agent_id: AgentId) -> CreateTransactionTokenRequest {
        CreateTransactionTokenRequest {
            requesting_agent_id,
            target_agent_id: self.target_agent_id,
            txn_id: self.txn_id,
            delegation_context: self.delegation_context,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionTokenResponse {
    pub token: String,
    pub txn_id: String,
    pub expires_in_secs: i64,
}

pub const CROSS_REALM_ADMIN_CAPABILITY: &str = "hearth.admin";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossRealmTrustPolicy {
    pub policy_id: String,
    pub target_realm_id: RealmId,
    pub source_realm_id: RealmId,
    pub allowed_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

impl CrossRealmTrustPolicy {
    #[must_use]
    pub fn allows(&self, capability: &str, now: Timestamp) -> bool {
        self.expires_at.is_none_or(|end| now < end)
            && self
                .allowed_capabilities
                .iter()
                .any(|c| c == capability || c == "*")
    }

    #[must_use]
    pub fn is_of_operators(&self) -> bool {
        crate::identity::keys::is_system_realm(&self.source_realm_id)
    }

    #[must_use]
    pub fn permits_operators(&self, now: Timestamp) -> bool {
        self.is_of_operators() && self.allows(CROSS_REALM_ADMIN_CAPABILITY, now)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCrossRealmPolicyRequest {
    pub source_realm_id: RealmId,
    pub allowed_capabilities: Vec<String>,
    pub expires_in_secs: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::{AatConstraints, AatToolPermission, TransactionTokenClaims};

    fn tool(json: &str) -> AatToolPermission {
        serde_json::from_str(json).expect("tool permission")
    }

    #[test]
    fn a_tool_permission_without_constraints_is_unconstrained_and_writes_none() {
        for json in [
            r#"{"tool":"fs","actions":["read"]}"#,
            r#"{"tool":"fs","actions":["read"],"constraints":null}"#,
        ] {
            let permission = tool(json);
            assert_eq!(permission.constraints, AatConstraints::Unconstrained);
            assert_eq!(
                serde_json::to_string(&permission).expect("serialize"),
                r#"{"tool":"fs","actions":["read"]}"#
            );
        }
    }

    #[test]
    fn an_object_constraint_is_a_set_of_limits_that_round_trips() {
        let json = r#"{"tool":"fs","actions":["read"],"constraints":{"folder":"inbox","max_results":100}}"#;
        let permission = tool(json);
        let AatConstraints::Limits(limits) = &permission.constraints else {
            panic!("expected limits, got {:?}", permission.constraints);
        };
        assert_eq!(limits.text("folder"), Some("inbox"));
        assert_eq!(serde_json::to_string(&permission).expect("serialize"), json);
    }

    #[test]
    fn an_empty_object_constraint_is_an_empty_set_of_limits() {
        let json = r#"{"tool":"fs","actions":["read"],"constraints":{}}"#;
        let permission = tool(json);
        assert!(matches!(&permission.constraints, AatConstraints::Limits(l) if l.is_empty()));
        assert_eq!(serde_json::to_string(&permission).expect("serialize"), json);
    }

    #[test]
    fn a_constraint_that_is_not_an_object_is_kept_for_the_engine_to_refuse() {
        for constraint in [r#""basic""#, r#"["read","write"]"#, "5", "true"] {
            let json = format!(r#"{{"tool":"fs","actions":["read"],"constraints":{constraint}}}"#);
            let permission = tool(&json);
            assert!(
                matches!(permission.constraints, AatConstraints::NotAnObject(_)),
                "{constraint} must parse as NotAnObject"
            );
            assert_eq!(serde_json::to_string(&permission).expect("serialize"), json);
        }
    }

    #[test]
    fn a_transaction_token_carries_the_caller_chosen_act_claim_unchanged() {
        let json = r#"{"jti":"j","iss":"i","sub":"s","aud":"a","exp":2,"iat":1,"txn":"t","act":{"chain":[1,{"x":null}],"sub":"agent"}}"#;
        let claims: TransactionTokenClaims = serde_json::from_str(json).expect("parse");
        assert_eq!(serde_json::to_string(&claims).expect("serialize"), json);
    }
}
