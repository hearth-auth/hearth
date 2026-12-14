use crate::core::SessionId;
use crate::identity::types::Session;

pub(super) const SESSION_PAGE_WALK_MAX: usize = 2_000;

#[derive(Default)]
pub(super) struct CreatedIndexWalk {
    pub(super) sessions: Vec<Session>,
    pub(super) first_walked: Option<SessionId>,
    pub(super) last_walked: Option<SessionId>,
    pub(super) more: bool,
}

pub(super) const SESSION_CACHE_MAX: usize = 4096;
