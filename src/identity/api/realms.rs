use crate::audit::AuditContext;
use crate::core::{ClientId, PageRequest, PagedResult, RealmId, SessionId, UserId};
use crate::identity::{
    types, CreateRealmRequest, IdentityError, PasskeyPrompt, Realm, RealmStatus, UpdateRealmRequest,
};

pub trait RealmEngine: Send + Sync {
    fn create_realm(&self, request: &CreateRealmRequest) -> Result<Realm, IdentityError>;

    fn get_realm(&self, realm_id: &RealmId) -> Result<Option<Realm>, IdentityError>;

    fn get_realm_by_name(&self, name: &str) -> Result<Option<Realm>, IdentityError>;

    fn update_realm(
        &self,
        realm_id: &RealmId,
        request: &UpdateRealmRequest,
    ) -> Result<Realm, IdentityError>;

    fn effective_mfa_requirement(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_id: Option<&ClientId>,
    ) -> Result<bool, IdentityError>;

    fn apply_system_realm_mfa_required(&self, required: bool) -> Result<bool, IdentityError>;

    fn apply_passkey_prompt(
        &self,
        realm_id: &RealmId,
        prompt: PasskeyPrompt,
    ) -> Result<(), IdentityError>;

    fn set_realm_suspended(
        &self,
        realm_id: &RealmId,
        suspended: bool,
        audit_ctx: &AuditContext,
    ) -> Result<(RealmStatus, Realm), IdentityError>;

    fn delete_realm(&self, realm_id: &RealmId) -> Result<(), IdentityError>;

    fn check_realm_network_policy(
        &self,
        realm_id: &RealmId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn check_session_network(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        client_ip: Option<&str>,
    ) -> Result<(), IdentityError>;

    fn list_realms(&self, page: &PageRequest) -> Result<PagedResult<Realm>, IdentityError>;

    fn search_realms(
        &self,
        query: &str,
        page: &PageRequest,
        sort_field: Option<crate::identity::search::RealmSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<PagedResult<Realm>, IdentityError>;

    fn import_realm(
        &self,
        request: &CreateRealmRequest,
        requested_id: Option<RealmId>,
        signing_key_pkcs8: Option<&[u8]>,
        restore: Option<&types::RealmRestoreStart>,
    ) -> Result<Realm, IdentityError>;

    fn continue_realm_restore(
        &self,
        realm_id: &RealmId,
        restore: &types::RealmRestoreStart,
    ) -> Result<(), IdentityError>;

    fn restart_realm_restore(
        &self,
        realm_id: &RealmId,
        request: &CreateRealmRequest,
        signing_key_pkcs8: Option<&[u8]>,
        restore: &types::RealmRestoreStart,
    ) -> Result<(), IdentityError>;

    fn renew_realm_restore(
        &self,
        realm_id: &RealmId,
        run: types::RestoreRunId,
    ) -> Result<(), IdentityError>;

    fn stop_realm_restore(
        &self,
        realm_id: &RealmId,
        run: types::RestoreRunId,
    ) -> Result<(), IdentityError>;

    fn finish_realm_restore(
        &self,
        realm_id: &RealmId,
        run: types::RestoreRunId,
    ) -> Result<(), IdentityError>;

    fn create_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        request: &types::CreateCrossRealmPolicyRequest,
    ) -> Result<types::CrossRealmTrustPolicy, IdentityError>;

    fn get_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<Option<types::CrossRealmTrustPolicy>, IdentityError>;

    fn list_cross_realm_policies(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<types::CrossRealmTrustPolicy>, IdentityError>;

    fn delete_cross_realm_policy(
        &self,
        realm_id: &RealmId,
        policy_id: &str,
    ) -> Result<(), IdentityError>;

    fn check_cross_realm_policy(
        &self,
        target_realm: &RealmId,
        source_realm: &RealmId,
        capability: &str,
    ) -> Result<bool, IdentityError>;
}
