use crate::core::{RealmId, SessionId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::LogoutTargets;
use crate::identity::types::Session;
use crate::storage::Precondition;

use super::access_cut::{Made, RowChange, ROUNDS_AGAINST_NEW_SESSIONS};
use super::EmbeddedIdentityEngine;

pub(super) struct Renewal {
    pub(super) old: Session,
    pub(super) change: RowChange,
}

impl EmbeddedIdentityEngine {
    pub(super) fn end_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<LogoutTargets, IdentityError> {
        self.make_session_end(realm_id, session_id)?.finish()
    }

    pub(super) fn make_session_end(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Made<LogoutTargets>, IdentityError> {
        self.end_session_and_browser(realm_id, session_id, |session| {
            let held = !session.is_app() && self.is_current_sign_in(realm_id, session)?;
            Ok(held.then(|| session.browser().clone()))
        })
    }

    pub(super) fn end_session_and_its_browser(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<LogoutTargets, IdentityError> {
        self.end_session_and_browser(realm_id, session_id, |session| {
            self.browser_of(realm_id, session).map(Some)
        })?
        .finish()
    }

    fn end_session_and_browser(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
        browser_to_end: impl Fn(&Session) -> Result<Option<SessionId>, IdentityError>,
    ) -> Result<Made<LogoutTargets>, IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        for round in 0..=ROUNDS_AGAINST_NEW_SESSIONS {
            let last = round == ROUNDS_AGAINST_NEW_SESSIONS;
            let session = self
                .session_or_agreed_absence(realm_id, session_id)?
                .ok_or(IdentityError::SessionNotFound)?;
            let user_id = session.user_id().clone();
            let latest = self.row_as_seen(realm_id, keys::encode_latest_session(&user_id))?;
            let browser = browser_to_end(&session)?;
            let mut ending = match &browser {
                Some(browser) => self.live_sessions_of_browser(realm_id, browser)?,
                None => Vec::new(),
            };
            ending.retain(|other| other.id() != session.id());
            ending.insert(0, session);

            let change = RowChange {
                conditions: if last { Vec::new() } else { vec![latest] },
                ..RowChange::default()
            };
            let Some(mut told) = self.write_and_end_sessions(realm_id, ending, change)? else {
                continue;
            };
            if let Some(browser) = browser.filter(|_| last) {
                let late = self
                    .live_sessions_of_browser(realm_id, &browser)
                    .and_then(|late| self.end_sessions(realm_id, &late)?.finish())
                    .map(|late| told.change.add(late));
                told = told.and(late);
            }
            return Ok(told.and(self.bump_ra_generation(realm_id, &user_id)));
        }
        Err(Self::rows_differ_from_leader())
    }

    pub(super) fn renewal_of(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        replaces: Option<&(SessionId, RealmId)>,
    ) -> Result<Option<Renewal>, IdentityError> {
        let Some((replaces, _)) = replaces.filter(|(_, realm)| realm == realm_id) else {
            return Ok(None);
        };
        let Some((old, unchanged)) = self
            .current_sign_in(realm_id, replaces)?
            .filter(|(old, _)| old.user_id() == user_id)
        else {
            return Ok(None);
        };
        let mut change = RowChange {
            conditions: vec![unchanged],
            deletes: vec![keys::encode_session_child(old.browser(), old.id())],
            ..RowChange::default()
        };
        Self::stage_ended_sessions(std::slice::from_ref(&old), &mut change)?;
        Ok(Some(Renewal { old, change }))
    }

    pub(super) fn replaced_and_unseen(
        &self,
        realm_id: &RealmId,
        replaces: Option<&(SessionId, RealmId)>,
    ) -> Result<Option<Precondition>, IdentityError> {
        let Some((replaces, _)) = replaces.filter(|(_, realm)| realm == realm_id) else {
            return Ok(None);
        };
        let row = self.row_as_seen(realm_id, keys::encode_session_id(replaces))?;
        Ok(Some(row).filter(|row| row.expected.is_none()))
    }

    pub(super) fn end_sign_in_of_another_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        replaces: Option<&(SessionId, RealmId)>,
    ) -> Result<(), IdentityError> {
        let Some((replaces, their_realm)) = replaces else {
            return Ok(());
        };
        let of_another = self
            .current_sign_in(their_realm, replaces)?
            .filter(|(session, _)| (their_realm, session.user_id()) != (realm_id, user_id));
        if let Some((session, _)) = of_another {
            match self.end_session(their_realm, session.id()) {
                Err(IdentityError::RealmSuspended | IdentityError::RealmNotFound) | Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(super) fn end_sign_in_and_keep_its_apps(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        let session = self
            .load_session_raw(realm_id, session_id)?
            .ok_or(IdentityError::SessionNotFound)?;
        self.end_sessions(realm_id, std::slice::from_ref(&session))?
            .and(self.bump_ra_generation(realm_id, session.user_id()))
            .finish()
            .map(drop)
    }

    pub(super) fn browser_of(
        &self,
        realm_id: &RealmId,
        session: &Session,
    ) -> Result<SessionId, IdentityError> {
        if session.is_app() {
            return Ok(session.browser().clone());
        }
        Ok(self
            .session_parent(realm_id, session.id())?
            .unwrap_or_else(|| session.browser().clone()))
    }

    pub(super) fn current_sign_in(
        &self,
        realm_id: &RealmId,
        in_the_cookie: &SessionId,
    ) -> Result<Option<(Session, Precondition)>, IdentityError> {
        let Some(named) = self
            .load_session_row(realm_id, in_the_cookie)?
            .filter(|(session, _)| !session.is_app())
        else {
            return Ok(None);
        };
        if self.is_current_sign_in(realm_id, &named.0)? {
            return Ok(Some(named));
        }
        for id in self.session_ids_of_browser(realm_id, named.0.browser())? {
            if let Some(row) = self.load_session_row(realm_id, &id)? {
                if !row.0.is_app() && self.is_current_sign_in(realm_id, &row.0)? {
                    return Ok(Some(row));
                }
            }
        }
        Ok(None)
    }

    fn is_current_sign_in(
        &self,
        realm_id: &RealmId,
        session: &Session,
    ) -> Result<bool, IdentityError> {
        if !session.is_revoked() {
            return Ok(true);
        }
        let link = keys::encode_session_child(session.browser(), session.id());
        Ok(self.row_as_seen(realm_id, link)?.expected.is_some())
    }

    pub(super) fn session_ids_of_browser(
        &self,
        realm_id: &RealmId,
        browser: &SessionId,
    ) -> Result<Vec<SessionId>, IdentityError> {
        let prefix = keys::encode_session_child_prefix(browser);
        let rows = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        let mut ids: Vec<SessionId> = rows
            .iter()
            .filter_map(|row| keys::decode_session_child_key(&row.key))
            .collect();
        if !ids.contains(browser) {
            ids.push(browser.clone());
        }
        Ok(ids)
    }

    fn live_sessions_of_browser(
        &self,
        realm_id: &RealmId,
        browser: &SessionId,
    ) -> Result<Vec<Session>, IdentityError> {
        let ids = self.session_ids_of_browser(realm_id, browser)?;
        let now = self.clock.now();
        let mut live = Vec::with_capacity(ids.len());
        for id in ids {
            live.extend(
                self.load_session_raw(realm_id, &id)?
                    .filter(|session| session.is_valid(now)),
            );
        }
        Ok(live)
    }
}
