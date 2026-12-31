use std::collections::BTreeMap;

use super::bulk_import::{import_context, import_request};
use super::*;
use crate::identity::{
    AttributeDefinition, AttributeDefinitions, AttributeType, RequiredAction, UpdateRealmRequest,
};

const ASKED: [RequiredAction; 1] = [RequiredAction::CompleteProfile];

fn definition(key: &str, type_: AttributeType, ask_user: bool) -> AttributeDefinition {
    AttributeDefinition {
        key: key.to_string(),
        label: Some(format!("Your {key}")),
        type_,
        required: true,
        ask_user,
        description: None,
        enum_values: Vec::new(),
    }
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn request(email: &str, attributes: &[(&str, &str)]) -> CreateUserRequest {
    CreateUserRequest {
        email: email.to_string(),
        display_name: "New User".to_string(),
        attributes: values(attributes),
        ..Default::default()
    }
}

fn with_attributes(attributes: &[(&str, &str)]) -> UpdateUserRequest {
    UpdateUserRequest {
        attributes: Some(values(attributes)),
        ..Default::default()
    }
}

fn realm_with(engine: &EmbeddedIdentityEngine, users: Vec<AttributeDefinition>) -> RealmId {
    let realm = create_test_realm(engine);
    define(engine, &realm, users);
    realm
}

fn define(engine: &EmbeddedIdentityEngine, realm: &RealmId, users: Vec<AttributeDefinition>) {
    let config = RealmConfig {
        attribute_definitions: Some(AttributeDefinitions {
            users,
            ..Default::default()
        }),
        ..RealmConfig::default()
    };
    engine
        .update_realm(
            realm,
            &UpdateRealmRequest {
                config: Some(config),
                ..Default::default()
            },
        )
        .expect("define the attributes");
}

fn phone() -> AttributeDefinition {
    definition("phone", AttributeType::String, true)
}

fn employee() -> AttributeDefinition {
    definition("employee", AttributeType::String, false)
}

fn refusal<T: std::fmt::Debug>(result: Result<T, IdentityError>) -> String {
    match result {
        Err(IdentityError::InvalidAttribute { reason }) => reason,
        other => panic!("expected a refused attribute, got {other:?}"),
    }
}

#[test]
fn a_new_user_without_an_asked_value_has_to_complete_the_profile() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with(&engine, vec![phone()]);

    let lacking = engine
        .create_user(&realm, &request("a@example.com", &[]))
        .expect("the account is created");
    assert_eq!(lacking.required_actions(), ASKED);

    let complete = engine
        .create_user(&realm, &request("b@example.com", &[("phone", "555")]))
        .expect("create");
    assert!(complete.required_actions().is_empty());

    let imported = engine.import_users(
        &realm,
        &[import_request("c@example.com")],
        &import_context(),
    );
    let imported = imported.into_iter().next().expect("one answer");
    assert_eq!(imported.expect("import").required_actions(), ASKED);
}

#[test]
fn a_missing_value_that_the_user_may_not_type_in_is_still_refused() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with(&engine, vec![phone(), employee()]);
    let reason = refusal(engine.create_user(&realm, &request("a@example.com", &[])));
    assert!(reason.contains("'employee' is missing"), "{reason}");

    let imported = engine.import_users(
        &realm,
        &[import_request("c@example.com")],
        &import_context(),
    );
    let reason = refusal(imported.into_iter().next().expect("one answer"));
    assert!(reason.contains("'employee' is missing"), "{reason}");
}

#[test]
fn an_update_keeps_the_values_and_ends_the_question_when_it_supplies_them() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let old = engine
        .create_user(&realm, &request("old@example.com", &[]))
        .expect("create");
    let note = definition("note", AttributeType::String, true);
    let definitions = vec![phone(), note];
    define(&engine, &realm, definitions);

    let update = |user: &User, attributes: &[(&str, &str)]| {
        engine.update_user(&realm, user.id(), &with_attributes(attributes))
    };
    let old = update(&old, &[("note", "x")]).expect("a value that was never there may stay away");
    assert!(old.required_actions().is_empty(), "no new question");

    let new = engine
        .create_user(&realm, &request("new@example.com", &[("note", "x")]))
        .expect("create");
    let reason = refusal(update(&new, &[]));
    assert!(reason.contains("'note' is missing"), "{reason}");
    let still = update(&new, &[("note", "y")]).expect("update");
    assert_eq!(still.required_actions(), ASKED);
    let done = update(&new, &[("note", "y"), ("phone", "555")]).expect("update");
    assert!(done.required_actions().is_empty());
}

#[test]
fn the_answers_fill_only_the_missing_asked_values() {
    let (_dir, engine, _clock) = setup_engine();
    let mut optional = definition("nickname", AttributeType::String, true);
    optional.required = false;
    let title = definition("title", AttributeType::String, true);
    let realm = realm_with(&engine, vec![phone(), employee(), optional, title]);
    let held = [("employee", "E-1"), ("title", "Dr")];
    let user = engine
        .create_user(&realm, &request("a@example.com", &held))
        .expect("create");

    let answers = values(&[
        ("phone", "  555 01 "),
        ("employee", "E-9"),
        ("title", "Lord"),
        ("nickname", "Al"),
        ("unknown", "x"),
    ]);
    let completed = engine.complete_profile(&realm, user.id(), &answers);
    assert!(completed.expect("complete"));
    let stored = || engine.get_user(&realm, user.id()).expect("read");
    let done = stored().expect("user");
    let expected = values(&[("phone", "555 01"), ("employee", "E-1"), ("title", "Dr")]);
    assert_eq!(done.attributes(), &expected);
    assert!(done.required_actions().is_empty());

    let again = values(&[("phone", "666")]);
    let completed = engine.complete_profile(&realm, user.id(), &again);
    assert!(!completed.expect("nothing is left to do"));
    assert_eq!(stored(), Some(done));
}

#[test]
fn an_answer_that_does_not_fit_changes_nothing() {
    let (_dir, engine, _clock) = setup_engine();
    let mut tier = definition("tier", AttributeType::Enum, true);
    tier.enum_values = vec!["free".to_string(), "pro".to_string()];
    let desks = definition("desks", AttributeType::Number, true);
    let remote = definition("remote", AttributeType::Boolean, true);
    let realm = realm_with(&engine, vec![phone(), tier, desks, remote]);
    let user = engine
        .create_user(&realm, &request("a@example.com", &[]))
        .expect("create");
    let good = [
        ("phone", "555"),
        ("tier", "pro"),
        ("desks", "2"),
        ("remote", "true"),
    ];

    let long = "5".repeat(1025);
    for (key, bad) in [
        ("phone", ""),
        ("phone", " \t "),
        ("phone", "\u{200b}"),
        ("phone", "555\u{0}"),
        ("phone", "555\n666"),
        ("phone", long.as_str()),
        ("tier", "gold"),
        ("desks", "two"),
        ("remote", "maybe"),
    ] {
        let mut answers = values(&good);
        answers.insert(key.to_string(), bad.to_string());
        let reason = refusal(engine.complete_profile(&realm, user.id(), &answers));
        let label = format!("Your {key}");
        assert!(reason.contains(&label), "{key}={bad:?}: {reason}");
    }
    let mut answers = values(&good);
    answers.remove("phone");
    let reason = refusal(engine.complete_profile(&realm, user.id(), &answers));
    assert!(reason.contains("Your phone"), "{reason}");

    let stored = engine.get_user(&realm, user.id()).expect("read");
    let stored = stored.expect("user");
    assert!(stored.attributes().is_empty());
    assert_eq!(stored.required_actions(), ASKED);

    let done = engine.complete_profile(&realm, user.id(), &values(&good));
    assert!(done.expect("complete"));
    let stored = engine.get_user(&realm, user.id()).expect("read");
    assert_eq!(stored.expect("user").attributes(), &values(&good));
}

#[test]
fn an_answer_without_a_pending_question_changes_nothing() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = create_test_realm(&engine);
    let user = engine
        .create_user(&realm, &request("old@example.com", &[]))
        .expect("create");
    define(&engine, &realm, vec![phone()]);
    let completed = engine.complete_profile(&realm, user.id(), &values(&[("phone", "555")]));
    assert!(!completed.expect("nothing is pending"));
    let stored = engine.get_user(&realm, user.id()).expect("read");
    assert_eq!(stored, Some(user));
}

#[test]
fn an_empty_value_is_a_missing_one() {
    let (_dir, engine, _clock) = setup_engine();
    let realm = realm_with(&engine, vec![phone()]);
    for (email, blank) in [("a@example.com", ""), ("b@example.com", " \u{200b}")] {
        let user = engine
            .create_user(&realm, &request(email, &[("phone", blank)]))
            .expect("create");
        assert_eq!(user.required_actions(), ASKED, "{blank:?}");
        let same = engine.update_user(&realm, user.id(), &with_attributes(&[("phone", blank)]));
        assert_eq!(same.expect("update").required_actions(), ASKED);

        engine
            .complete_profile(&realm, user.id(), &values(&[("phone", "555")]))
            .expect("complete");
        let blanked = engine.update_user(&realm, user.id(), &with_attributes(&[("phone", blank)]));
        let reason = refusal(blanked);
        assert!(reason.contains("'phone' is missing"), "{reason}");
    }
}
