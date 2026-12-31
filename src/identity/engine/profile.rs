use std::collections::BTreeMap;

use crate::audit::{Actor, AuditContext};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::types::{AttributeDefinition, AttributeDefinitions, RequiredAction, User};
use crate::identity::validation;
use crate::identity::RealmEngine;

use super::access_cut::RowChange;
use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn attribute_definitions(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<AttributeDefinitions>, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .and_then(|realm| realm.config().attribute_definitions.clone()))
    }

    pub(super) fn complete_profile_impl(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        answers: &BTreeMap<String, String>,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        let definitions = self.attribute_definitions(realm_id)?.unwrap_or_default();
        let fill_in = |user: &mut User| {
            if !is_asked(user) {
                return Ok(());
            }
            let asked: Vec<AttributeDefinition> =
                definitions.to_ask(user.attributes()).cloned().collect();
            let given = answers_to(&asked, answers)?;
            let mut attributes = user.attributes().clone();
            attributes.extend(given);
            validation::validate_attributes(&attributes, None)?;
            user.set_attributes(attributes);
            stop_asking_when_complete(user, Some(&definitions));
            user.set_updated_at(self.clock.now());
            Ok(())
        };
        let by_the_user = AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata: None,
        };
        self.update_user_and(
            realm_id,
            user_id,
            fill_in,
            || Ok(RowChange::default()),
            Some(&by_the_user),
        )?
        .answer()
    }
}

fn answers_to(
    asked: &[AttributeDefinition],
    answers: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, IdentityError> {
    let mut given = BTreeMap::new();
    for def in asked {
        let value = answers.get(&def.key).map_or("", |value| value.trim());
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(IdentityError::InvalidAttribute {
                reason: format!("Enter a value for {}.", def.display_label()),
            });
        }
        given.insert(def.key.clone(), value.to_string());
    }
    validation::validate_attributes(&given, Some(asked))?;
    Ok(given)
}

fn is_asked(user: &User) -> bool {
    user.required_actions()
        .contains(&RequiredAction::CompleteProfile)
}

pub(super) fn ask_for_missing_details(user: &mut User, definitions: Option<&AttributeDefinitions>) {
    let lacks_one = definitions.is_some_and(|d| d.to_ask(user.attributes()).next().is_some());
    if lacks_one && !is_asked(user) {
        let mut actions = user.required_actions().to_vec();
        actions.push(RequiredAction::CompleteProfile);
        user.set_required_actions(actions);
    }
}

pub(super) fn stop_asking_when_complete(
    user: &mut User,
    definitions: Option<&AttributeDefinitions>,
) {
    let lacks_one = definitions.is_some_and(|d| d.to_ask(user.attributes()).next().is_some());
    if !lacks_one && is_asked(user) {
        let mut actions = user.required_actions().to_vec();
        actions.retain(|action| *action != RequiredAction::CompleteProfile);
        user.set_required_actions(actions);
    }
}

pub(super) fn keep_asked_details(
    user: &User,
    attributes: &BTreeMap<String, String>,
    definitions: Option<&AttributeDefinitions>,
) -> Result<(), IdentityError> {
    let dropped = definitions.and_then(|d| {
        d.to_ask(attributes)
            .find(|def| user.attributes().contains_key(&def.key))
    });
    match dropped {
        Some(def) => Err(IdentityError::InvalidAttribute {
            reason: format!("required attribute '{}' is missing", def.key),
        }),
        None => Ok(()),
    }
}
