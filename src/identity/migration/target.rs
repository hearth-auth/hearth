use std::collections::BTreeMap;

use crate::core::RealmId;
use crate::identity::migration::error::MigrationError;
use crate::identity::migration::restrictions::imported_realm_config;
use crate::identity::types::{RealmRestoreStart, RestoreRunId, UnfinishedRestore, IMPORT_MARK};
use crate::identity::{
    CreateRealmRequest, IdentityEngine, IdentityError, RealmStatus, UpdateRealmRequest,
};
use crate::rbac::is_seed_role;

const MAX_ROLE_NAME: usize = 128;

pub(super) fn start_realm(
    identity: &dyn IdentityEngine,
    name: &str,
    id: Option<RealmId>,
) -> Result<RealmId, MigrationError> {
    crate::identity::validation::validate_realm_name(name)?;
    let mut import = import_run();
    if let Some(realm) = identity.get_realm_by_name(name)? {
        if !realm.is_unfinished_import() {
            return Err(MigrationError::RealmExists {
                name: name.to_string(),
            });
        }
        if realm
            .unfinished_restore()
            .is_some_and(UnfinishedRestore::was_suspended)
        {
            import.status = RealmStatus::Suspended;
        }
        if !matches!(
            realm.status(),
            RealmStatus::Archived | RealmStatus::DeletingInProgress
        ) {
            let archive = UpdateRealmRequest {
                status: Some(RealmStatus::Archived),
                ..UpdateRealmRequest::default()
            };
            identity.update_realm(realm.id(), &archive)?;
        }
        delete_all(identity, realm.id())?;
    }
    if let Some(id) = &id {
        if identity.get_realm(id)?.is_none() {
            delete_all(identity, id)?;
        }
    }
    let request = CreateRealmRequest {
        name: name.to_string(),
        config: Some(imported_realm_config()),
    };
    let realm = identity.import_realm(&request, id, None, Some(&import))?;
    identity.stop_realm_restore(realm.id(), import.run)?;
    Ok(realm.id().clone())
}

pub(super) fn finish_realm(
    identity: &dyn IdentityEngine,
    realm: &RealmId,
) -> Result<(), MigrationError> {
    let import = import_run();
    identity.continue_realm_restore(realm, &import)?;
    let finished = identity.finish_realm_restore(realm, import.run);
    if finished.is_err() {
        identity.stop_realm_restore(realm, import.run)?;
    }
    Ok(finished?)
}

fn import_run() -> RealmRestoreStart {
    RealmRestoreStart {
        run: RestoreRunId::generate(),
        archive: IMPORT_MARK.to_string(),
        status: RealmStatus::Active,
        suspended_before_archive: false,
        created_at: None,
    }
}

fn delete_all(identity: &dyn IdentityEngine, realm: &RealmId) -> Result<(), MigrationError> {
    let deleted = std::thread::scope(|scope| {
        scope
            .spawn(|| identity.delete_realm(realm))
            .join()
            .unwrap_or_else(|_| {
                Err(IdentityError::InvalidInput {
                    reason: "the unfinished import was not removed".to_string(),
                })
            })
    });
    match deleted {
        Ok(()) | Err(IdentityError::RealmNotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn role_names<'a>(
    source: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeMap<String, String>, MigrationError> {
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut problems = Vec::new();
    for source_name in source {
        if names.contains_key(source_name) {
            continue;
        }
        let name: String = source_name
            .chars()
            .map(|c| if allowed_in_role_name(c) { c } else { '-' })
            .collect();
        if name.is_empty() || name.len() > MAX_ROLE_NAME {
            problems.push(format!(
                "'{source_name}' must have 1 to {MAX_ROLE_NAME} characters"
            ));
        } else if is_seed_role(&name) {
            problems.push(format!("'{source_name}' is the name of a built-in role"));
        } else if let Some(other) = sources.get(&name) {
            problems.push(format!(
                "'{source_name}' and '{other}' would both be the role '{name}'"
            ));
        }
        sources.insert(name.clone(), source_name.to_string());
        names.insert(source_name.to_string(), name);
    }
    if problems.is_empty() {
        Ok(names)
    } else {
        Err(MigrationError::Roles { problems })
    }
}

fn allowed_in_role_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

pub(super) fn renamed_role_notes(names: &BTreeMap<String, String>) -> Vec<String> {
    names
        .iter()
        .filter(|(source, name)| source != name)
        .map(|(source, name)| {
            format!(
                "role '{source}' has the name '{name}' in Hearth; use the new name in your \
                 applications"
            )
        })
        .collect()
}
