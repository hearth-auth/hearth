use crate::core::{PageRequest, PagedResult, RealmId, SessionId, UserId};
use crate::identity::{
    IdentityError, Session, SessionContext, SvDeltaResponse, SvSnapshotResponse,
};

pub trait SessionEngine: Send + Sync {
    fn create_session(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        context: &SessionContext,
    ) -> Result<Session, IdentityError>;

    fn access_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<uuid::Uuid, IdentityError>;

    fn get_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Option<Session>, IdentityError>;

    fn revoke_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError>;

    fn refresh_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Session, IdentityError>;

    fn record_session_use(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError>;

    fn list_sessions_by_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    fn list_sessions_by_realm(
        &self,
        realm_id: &RealmId,
        page: &PageRequest,
    ) -> Result<PagedResult<Session>, IdentityError>;

    fn session_page_by_cursor(
        &self,
        realm_id: &RealmId,
        dir: crate::identity::search::SortDir,
        status: crate::identity::search::SessionStatusFilter,
        cursor: &crate::identity::search::SessionPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::SessionCursorPage, IdentityError>;

    fn revoke_all_user_sessions(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&SessionId>,
    ) -> Result<u32, IdentityError>;

    fn sv_list_deltas(
        &self,
        realm_id: &RealmId,
        since: u64,
        limit: usize,
    ) -> Result<Option<SvDeltaResponse>, IdentityError>;

    fn sv_snapshot(&self, realm_id: &RealmId) -> Result<SvSnapshotResponse, IdentityError>;

    fn sv_bump_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<u64, IdentityError>;

    fn sv_bump_all(&self, realm_id: &RealmId) -> Result<usize, IdentityError>;
}
