use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::core::{ClientId, SessionId};

pub const REVEAL_TTL: Duration = Duration::from_secs(300);

pub const MAX_PENDING: usize = 1024;

struct Pending {
    secret: Zeroizing<String>,
    expires_at: Instant,
}

#[derive(Default)]
pub struct SecretReveals {
    pending: Mutex<HashMap<(SessionId, ClientId), Pending>>,
}

impl SecretReveals {
    pub fn stash(&self, session: &SessionId, client: &ClientId, secret: Zeroizing<String>) {
        self.stash_at(session, client, secret, Instant::now());
    }

    #[must_use]
    pub fn take(&self, session: &SessionId, client: &ClientId) -> Option<Zeroizing<String>> {
        self.take_at(session, client, Instant::now())
    }

    fn stash_at(
        &self,
        session: &SessionId,
        client: &ClientId,
        secret: Zeroizing<String>,
        now: Instant,
    ) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.retain(|_, p| p.expires_at > now);
        if pending.len() >= MAX_PENDING {
            if let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, p)| p.expires_at)
                .map(|(k, _)| k.clone())
            {
                pending.remove(&oldest);
            }
        }
        pending.insert(
            (session.clone(), client.clone()),
            Pending {
                secret,
                expires_at: now + REVEAL_TTL,
            },
        );
    }

    fn take_at(
        &self,
        session: &SessionId,
        client: &ClientId,
        now: Instant,
    ) -> Option<Zeroizing<String>> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = pending.remove(&(session.clone(), client.clone()))?;
        (entry.expires_at > now).then_some(entry.secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn a_reveal_is_single_use_and_bound_to_its_session() {
        let store = SecretReveals::default();
        let (mine, theirs) = (SessionId::generate(), SessionId::generate());
        let client = ClientId::generate();
        store.stash(&mine, &client, secret("s3cret"));

        assert!(
            store.take(&theirs, &client).is_none(),
            "another session cannot take it"
        );
        assert!(
            store.take(&mine, &ClientId::generate()).is_none(),
            "nor another client's page"
        );
        assert_eq!(
            store.take(&mine, &client).as_deref().map(String::as_str),
            Some("s3cret")
        );
        assert!(store.take(&mine, &client).is_none(), "shown once");
    }

    #[test]
    fn a_reveal_expires() {
        let store = SecretReveals::default();
        let (session, client) = (SessionId::generate(), ClientId::generate());
        let t0 = Instant::now();
        store.stash_at(&session, &client, secret("s3cret"), t0);
        assert!(store
            .take_at(&session, &client, t0 + REVEAL_TTL + Duration::from_secs(1))
            .is_none());
    }

    #[test]
    fn the_store_is_bounded() {
        let store = SecretReveals::default();
        let t0 = Instant::now();
        for i in 0..(MAX_PENDING + 10) {
            store.stash_at(
                &SessionId::generate(),
                &ClientId::generate(),
                secret("x"),
                t0 + Duration::from_millis(u64::try_from(i).unwrap_or(u64::MAX)),
            );
        }
        let len = store
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!(len <= MAX_PENDING, "{len} pending reveals");
    }
}
