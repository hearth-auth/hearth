use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::Duration;

use tracing::warn;

use crate::identity::IdentityError;

use super::{BackupError, RealmRestore};

const RENEW_EVERY: Duration = Duration::from_secs(20);

pub(super) struct Held {
    lost: AtomicBool,
}

impl Held {
    pub(super) fn reader<'a>(&'a self, archive: &'a mut dyn Read) -> HeldReader<'a> {
        HeldReader {
            held: self,
            archive,
        }
    }

    fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }
}

pub(super) struct HeldReader<'a> {
    held: &'a Held,
    archive: &'a mut dyn Read,
}

impl Read for HeldReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.held.is_lost() {
            return Err(std::io::Error::other(
                "this restore no longer holds the realm",
            ));
        }
        self.archive.read(buffer)
    }
}

impl RealmRestore<'_> {
    pub(super) fn while_holding_the_realm(
        &mut self,
        restore: impl FnOnce(&mut Self, &Held) -> Result<(), BackupError>,
    ) -> Result<(), BackupError> {
        let held = Held {
            lost: AtomicBool::new(false),
        };
        let renews = self.claims_the_realm();
        let identity = &self.importer.identity;
        let (realm_id, run) = (self.realm.id(), self.start.run);
        let result = std::thread::scope(|scope| {
            let (ended, renew) = channel::<()>();
            if renews {
                let held = &held;
                scope.spawn(move || {
                    while renew.recv_timeout(RENEW_EVERY) == Err(RecvTimeoutError::Timeout) {
                        match identity.renew_realm_restore(realm_id, run) {
                            Err(IdentityError::RealmRestoreLost | IdentityError::RealmNotFound) => {
                                held.lost.store(true, Ordering::Release);
                            }
                            Err(e) => warn!(error = %e, "the restore could not renew its claim"),
                            Ok(()) => {}
                        }
                    }
                });
            }
            let result = self.claim_the_realm().and_then(|()| restore(self, &held));
            drop(ended);
            if held.is_lost() {
                return Err(BackupError::RestoreLost {
                    name: self.create_req.name.clone(),
                });
            }
            result
        });
        if result.is_err() && renews {
            self.stop_holding_the_realm();
        }
        result
    }

    pub(super) fn stop_holding_the_realm(&self) {
        if let Err(e) = self
            .importer
            .identity
            .stop_realm_restore(self.realm.id(), self.start.run)
        {
            warn!(error = %e, "the stopped restore could not give the realm back");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_that_lost_the_realm_reads_no_more_of_its_archive() {
        let held = Held {
            lost: AtomicBool::new(false),
        };
        let mut archive: &[u8] = b"first second";
        let mut buffer = [0u8; 6];
        held.reader(&mut archive)
            .read_exact(&mut buffer)
            .expect("the realm is held");

        held.lost.store(true, Ordering::Release);
        let error = held
            .reader(&mut archive)
            .read(&mut buffer)
            .expect_err("the realm is lost");

        assert_eq!(error.to_string(), "this restore no longer holds the realm");
        assert_eq!(archive, b"second");
    }
}
