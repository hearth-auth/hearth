use std::collections::BTreeSet;

use tracing::error;

use crate::identity::error::IdentityError;

#[derive(Default)]
pub(super) struct Failures(BTreeSet<String>);

impl Failures {
    pub(super) fn keep<T>(
        &mut self,
        realm: &str,
        what: &str,
        result: Result<T, IdentityError>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(IdentityError::SlugInCooldown { .. }) => {
                error!(
                    realm,
                    "the realm was deleted and its name is still reserved; hearth.yaml does not \
                     create it again before security.slug_cooldown_days is over"
                );
                None
            }
            Err(e) => {
                error!(realm, what, error = %e, "hearth.yaml could not be applied here");
                self.0.insert(format!("realm '{realm}', {what}: {e}"));
                None
            }
        }
    }

    pub(super) fn into_result(self) -> Result<(), IdentityError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let list: Vec<String> = self.0.into_iter().collect();
        Err(IdentityError::InvalidInput {
            reason: list.join("; "),
        })
    }
}
