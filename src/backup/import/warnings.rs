use tracing::warn;

use super::{ArchiveReader, Conflict, RealmRestore};

impl RealmRestore<'_> {
    pub(super) fn warn_about_an_older_archive(&mut self, reader: &ArchiveReader) {
        let Some(archived) = reader.realms().iter().find(|r| r.slug == self.realm_slug) else {
            return;
        };
        if archived.direct_grants_included {
            return;
        }
        warn!(
            realm = self.realm_slug,
            "an older Hearth wrote this archive and left out the permissions granted directly \
             to a user and the additional roles of organization members; compare the users' \
             permissions with the original realm and grant what is missing"
        );
        if !self.importer.identity.password_pepper_versions().is_empty() {
            warn!(
                realm = self.realm_slug,
                users = archived.record_counts.credentials,
                "an older Hearth wrote this archive and did not record which passwords use the \
                 pepper; the users in this count whose password was hashed with it must reset it"
            );
        }
    }

    pub(super) fn warn_about_unknown_peppers(&mut self) {
        let users = self.unknown_peppers;
        if users == 0 {
            return;
        }
        warn!(
            realm = self.realm_slug,
            users,
            "these users cannot sign in with their password: it was hashed with a pepper version \
             that is not in security.password.pepper; give the server the pepper of the original \
             server (and `hearth backup restore` its --config)"
        );
        self.report.conflicts.push(Conflict {
            entity_type: "password_pepper".to_string(),
            identifier: self.realm_slug.to_string(),
            reason: format!(
                "{users} passwords use a pepper version that is not in security.password.pepper; \
                 they work only on a server with that pepper"
            ),
        });
    }
}
