use std::collections::HashSet;

use serde::de::DeserializeOwned;

use crate::core::UserId;
use crate::identity::ExternalIdChange;
use crate::protocol::scim::body::without_schema;
use crate::protocol::scim::error::ScimError;
use crate::protocol::scim::filter::{self, FilterExpr};
use crate::protocol::scim::types::{
    boolean_or_text, PatchOp, ScimEmail, ScimMember, ScimName, ENTERPRISE_SCHEMA,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Add,
    Replace,
    Remove,
}

fn verb_of(op: &PatchOp) -> Result<Verb, ScimError> {
    match op.op.to_ascii_lowercase().as_str() {
        "add" => Ok(Verb::Add),
        "replace" => Ok(Verb::Replace),
        "remove" => Ok(Verb::Remove),
        _ => Err(ScimError::invalid_syntax(format!(
            "unsupported PATCH op '{}'",
            op.op
        ))),
    }
}

fn each_change(
    id: &str,
    ops: &[PatchOp],
    mut apply: impl FnMut(Verb, &str, Option<serde_json::Value>) -> Result<(), ScimError>,
) -> Result<(), ScimError> {
    if ops.is_empty() {
        return Err(ScimError::invalid_syntax(
            "PATCH requires a non-empty Operations list",
        ));
    }
    for op in ops {
        let verb = verb_of(op)?;
        if let Some(path) = op.path.as_deref().map(without_schema) {
            let keeps_value = verb != Verb::Remove || path.eq_ignore_ascii_case("members");
            apply(verb, path, op.value.clone().filter(|_| keeps_value))?;
            continue;
        }
        if verb == Verb::Remove {
            return Err(ScimError::no_target("PATCH remove requires a path"));
        }
        let Some(serde_json::Value::Object(attributes)) = op.value.clone() else {
            return Err(ScimError::invalid_syntax(
                "PATCH without path requires a JSON object value",
            ));
        };
        for (name, value) in attributes {
            match name.to_ascii_lowercase().as_str() {
                "schemas" | "meta" => {}
                "id" if value.as_str().is_some_and(|v| v.eq_ignore_ascii_case(id)) => {}
                "id" => {
                    return Err(ScimError::bad_request(
                        "mutability",
                        "id is assigned by Hearth and cannot be changed",
                    ))
                }
                _ => apply(verb, &name, Some(value))?,
            }
        }
    }
    Ok(())
}

fn text_or_empty(attribute: &str, value: Option<serde_json::Value>) -> Result<String, ScimError> {
    match value {
        Some(serde_json::Value::String(text)) => Ok(text),
        Some(serde_json::Value::Null) | None => Ok(String::new()),
        Some(_) => Err(ScimError::invalid_value(format!(
            "{attribute} must be a string"
        ))),
    }
}

fn required_text(attribute: &str, value: Option<serde_json::Value>) -> Result<String, ScimError> {
    match value {
        Some(serde_json::Value::String(text)) => Ok(text),
        _ => Err(ScimError::invalid_value(format!(
            "{attribute} must be a string and cannot be removed"
        ))),
    }
}

fn external_id_change(value: Option<serde_json::Value>) -> Result<ExternalIdChange, ScimError> {
    let external_id = text_or_empty("externalId", value)?;
    Ok(if external_id.is_empty() {
        ExternalIdChange::Clear
    } else {
        ExternalIdChange::Set(external_id)
    })
}

fn parsed<T: DeserializeOwned>(
    attribute: &str,
    value: Option<serde_json::Value>,
) -> Result<T, ScimError> {
    let value =
        value.ok_or_else(|| ScimError::invalid_value(format!("{attribute} requires a value")))?;
    serde_json::from_value(value).map_err(|e| ScimError::invalid_value(format!("{attribute}: {e}")))
}

#[derive(Debug, Default)]
pub struct UserPatch {
    user_name: Option<String>,
    email: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub active: Option<bool>,
    pub external_id: ExternalIdChange,
}

impl UserPatch {
    pub fn read(id: &str, login_address: &str, ops: &[PatchOp]) -> Result<Self, ScimError> {
        let mut patch = Self::default();
        each_change(id, ops, |verb, path, value| {
            patch.apply(login_address, verb, path, value)
        })?;
        Ok(patch)
    }

    pub fn login_address(&self) -> Result<Option<&str>, ScimError> {
        match (self.user_name.as_deref(), self.email.as_deref()) {
            (Some(user_name), Some(email)) if !user_name.eq_ignore_ascii_case(email) => {
                Err(ScimError::invalid_value(ONE_ADDRESS))
            }
            (user_name, email) => Ok(user_name.or(email)),
        }
    }

    fn apply(
        &mut self,
        login_address: &str,
        verb: Verb,
        path: &str,
        value: Option<serde_json::Value>,
    ) -> Result<(), ScimError> {
        match path.to_ascii_lowercase().as_str() {
            "active" => {
                self.active = Some(
                    value
                        .and_then(|v| boolean_or_text(v).ok())
                        .ok_or_else(|| ScimError::invalid_value("active must be boolean"))?,
                );
            }
            "displayname" => self.display_name = Some(text_or_empty("displayName", value)?),
            "externalid" => self.external_id = external_id_change(value)?,
            "username" => self.user_name = Some(required_text("userName", value)?),
            "name" if verb == Verb::Remove => {
                self.given_name = Some(String::new());
                self.family_name = Some(String::new());
            }
            "name" => {
                let name: ScimName = parsed("name", value)?;
                self.given_name = name.given_name.or(self.given_name.take());
                self.family_name = name.family_name.or(self.family_name.take());
            }
            "name.givenname" => self.given_name = Some(text_or_empty("name.givenName", value)?),
            "name.familyname" => {
                self.family_name = Some(text_or_empty("name.familyName", value)?);
            }
            "emails" => {
                let emails: Vec<ScimEmail> = parsed("emails", value)?;
                let current = self
                    .email
                    .as_deref()
                    .or(self.user_name.as_deref())
                    .unwrap_or(login_address);
                if let Some(address) = patched_address(verb, current, &emails)? {
                    self.email = Some(address);
                }
            }
            "emails[type eq \"work\"].value" | "emails[primary eq true].value" => {
                self.email = Some(required_text("the work email", value)?);
            }
            _ if is_not_stored(path) => {}
            _ => return Err(unsupported_path(path)),
        }
        Ok(())
    }
}

const NOT_STORED: [&str; 11] = [
    "name.formatted",
    "name.middleName",
    "name.honorificPrefix",
    "name.honorificSuffix",
    "nickName",
    "profileUrl",
    "title",
    "userType",
    "preferredLanguage",
    "locale",
    "timezone",
];

const NOT_STORED_WITH_PARTS: [&str; 5] = [
    "phoneNumbers",
    "ims",
    "photos",
    "addresses",
    "x509Certificates",
];

const ENTERPRISE_ATTRIBUTES: [&str; 5] = [
    "employeeNumber",
    "costCenter",
    "organization",
    "division",
    "department",
];

fn is_not_stored(path: &str) -> bool {
    let after = |name: &str| {
        path.split_at_checked(name.len())
            .and_then(|(start, rest)| start.eq_ignore_ascii_case(name).then_some(rest))
    };
    if let Some(rest) = after(ENTERPRISE_SCHEMA) {
        let is_manager = |rest: &str| {
            rest.split_at_checked("manager".len())
                .is_some_and(|(name, parts)| {
                    name.eq_ignore_ascii_case("manager") && names_parts(parts)
                })
        };
        return rest.is_empty()
            || rest.strip_prefix(':').is_some_and(|name| {
                is_manager(name)
                    || ENTERPRISE_ATTRIBUTES
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(name))
            });
    }
    NOT_STORED
        .iter()
        .any(|name| name.eq_ignore_ascii_case(path))
        || NOT_STORED_WITH_PARTS
            .iter()
            .any(|name| after(name).is_some_and(names_parts))
}

fn names_parts(rest: &str) -> bool {
    let sub_attribute = match rest.strip_prefix('[') {
        None => rest,
        Some(selected) => match selected.rsplit_once(']') {
            Some((selector, sub_attribute)) if !selector.trim().is_empty() => sub_attribute,
            _ => return false,
        },
    };
    sub_attribute.is_empty()
        || sub_attribute
            .strip_prefix('.')
            .map(|name| name.strip_prefix('$').unwrap_or(name))
            .is_some_and(|name| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric()))
}

pub const ONE_ADDRESS: &str =
    "userName and the primary email must be the same address: Hearth keeps one address per user";

fn patched_address(
    verb: Verb,
    current: &str,
    emails: &[ScimEmail],
) -> Result<Option<String>, ScimError> {
    let one_address = |named: &[&ScimEmail]| {
        named
            .windows(2)
            .all(|pair| pair[0].value.eq_ignore_ascii_case(&pair[1].value))
    };
    let primary: Vec<&ScimEmail> = emails
        .iter()
        .filter(|email| email.primary == Some(true))
        .collect();
    let named: Vec<&ScimEmail> = emails.iter().collect();
    match (primary.first(), named.first()) {
        (Some(address), _) if one_address(&primary) => Ok(Some(address.value.clone())),
        (None, Some(address))
            if one_address(&named)
                && (verb != Verb::Add || address.value.eq_ignore_ascii_case(current)) =>
        {
            Ok(Some(address.value.clone()))
        }
        (None, None) if verb == Verb::Add => Ok(None),
        (None, None) => Err(ScimError::invalid_value(
            "the primary email cannot be removed",
        )),
        _ => Err(ScimError::invalid_value(
            "Hearth keeps one email address per user; mark one address as primary",
        )),
    }
}

fn unsupported_path(path: &str) -> ScimError {
    ScimError::invalid_path(format!("unsupported PATCH path '{path}'"))
}

pub fn member_ids(members: &[ScimMember]) -> Result<HashSet<UserId>, ScimError> {
    members.iter().map(|m| member_id(&m.value)).collect()
}

fn member_id(value: &str) -> Result<UserId, ScimError> {
    uuid::Uuid::parse_str(value).map(UserId::new).map_err(|_| {
        ScimError::invalid_value("a member value is not a user id; nothing was changed")
    })
}

fn selected_member(path: &str) -> Option<Result<UserId, ScimError>> {
    let (attribute, rest) = path.split_once('[')?;
    let selector = rest.strip_suffix(']')?;
    if !attribute.eq_ignore_ascii_case("members") {
        return None;
    }
    match filter::parse(selector, filter::MEMBER_ATTRIBUTES) {
        Ok(FilterExpr::Eq(_, filter::Value::Str(value))) => Some(member_id(&value)),
        _ => None,
    }
}

#[derive(Debug)]
pub struct GroupPatch {
    pub display_name: Option<String>,
    pub external_id: ExternalIdChange,
    pub members: HashSet<UserId>,
    pub replaces_members: bool,
}

impl GroupPatch {
    pub fn read(id: &str, members: HashSet<UserId>, ops: &[PatchOp]) -> Result<Self, ScimError> {
        let mut patch = Self {
            display_name: None,
            external_id: ExternalIdChange::Keep,
            members,
            replaces_members: false,
        };
        each_change(id, ops, |verb, path, value| patch.apply(verb, path, value))?;
        Ok(patch)
    }

    fn apply(
        &mut self,
        verb: Verb,
        path: &str,
        value: Option<serde_json::Value>,
    ) -> Result<(), ScimError> {
        match (path.to_ascii_lowercase().as_str(), verb) {
            ("displayname", _) => self.display_name = Some(required_text("displayName", value)?),
            ("externalid", _) => self.external_id = external_id_change(value)?,
            ("members", Verb::Remove) if value.is_none() => {
                self.members.clear();
                self.replaces_members = true;
            }
            ("members", _) => {
                let named = member_ids(&parsed::<Vec<ScimMember>>("members", value)?)?;
                match verb {
                    Verb::Add => self.members.extend(named),
                    Verb::Replace => {
                        self.members = named;
                        self.replaces_members = true;
                    }
                    Verb::Remove => self.members.retain(|id| !named.contains(id)),
                }
            }
            (_, Verb::Remove) => {
                let member = selected_member(path).ok_or_else(|| unsupported_path(path))??;
                self.members.remove(&member);
            }
            _ => return Err(unsupported_path(path)),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "7a1f0c36-0000-4000-8000-000000000001";

    fn op(op: &str, path: Option<&str>, value: Option<serde_json::Value>) -> PatchOp {
        PatchOp {
            op: op.to_string(),
            path: path.map(str::to_string),
            value,
        }
    }

    fn user(ops: &[PatchOp]) -> Result<UserPatch, ScimError> {
        UserPatch::read(ID, "alice@example.com", ops)
    }

    fn group(members: &[&UserId], ops: &[PatchOp]) -> Result<GroupPatch, ScimError> {
        GroupPatch::read(ID, members.iter().copied().cloned().collect(), ops)
    }

    fn named(ids: &[&UserId]) -> HashSet<UserId> {
        ids.iter().copied().cloned().collect()
    }

    fn values(ids: &[&UserId]) -> serde_json::Value {
        ids.iter()
            .map(|id| json!({"value": id.as_uuid().to_string()}))
            .collect()
    }

    #[test]
    fn a_user_patch_holds_only_the_attributes_it_names() {
        let patch =
            user(&[op("replace", Some("name.familyName"), Some(json!("Smith")))]).expect("read");
        assert_eq!(patch.family_name.as_deref(), Some("Smith"));
        assert_eq!(patch.given_name, None);
        assert_eq!(patch.display_name, None);
        assert_eq!(patch.active, None);
        assert_eq!(patch.external_id, ExternalIdChange::Keep);
        assert_eq!(patch.login_address().expect("address"), None);
    }

    #[test]
    fn an_object_without_a_path_unfolds_into_attributes() {
        let value = json!({"id": ID, "schemas": [], "active": false, "displayName": "Ali"});
        let patch = user(&[op("Replace", None, Some(value))]).expect("read");
        assert_eq!(patch.active, Some(false));
        assert_eq!(patch.display_name.as_deref(), Some("Ali"));
    }

    #[test]
    fn removing_an_attribute_clears_it_whatever_value_is_sent() {
        let patch = user(&[
            op("remove", Some("externalId"), Some(json!("x"))),
            op("remove", Some("displayName"), Some(json!("x"))),
        ])
        .expect("read");
        assert_eq!(patch.external_id, ExternalIdChange::Clear);
        assert_eq!(patch.display_name.as_deref(), Some(""));
    }

    #[test]
    fn attributes_that_are_not_stored_change_nothing() {
        let extension = json!({ENTERPRISE_SCHEMA: {"department": "Sales"}, "title": "x"});
        let mobile = "phoneNumbers[type eq \"mobile\"].value";
        let department = format!("{ENTERPRISE_SCHEMA}:department");
        let patch = user(&[
            op("replace", Some("title"), Some(json!("x"))),
            op("replace", Some("Name.Formatted"), Some(json!("x"))),
            op("add", Some(mobile), Some(json!("1"))),
            op("remove", Some(&department), None),
            op("replace", Some("name"), Some(json!({"formatted": "A B"}))),
            op("add", None, Some(extension)),
        ])
        .expect("read");
        assert_eq!(
            (patch.given_name, patch.family_name, patch.display_name),
            (None, None, None)
        );
        assert_eq!(patch.active, None);
    }

    #[test]
    fn an_address_follows_the_later_operation_on_either_view() {
        let email = json!([{"value": "new@example.com", "primary": true}]);
        for operation in [
            op("replace", Some("userName"), Some(json!("new@example.com"))),
            op("replace", Some("emails"), Some(email.clone())),
            op("add", Some("emails"), Some(email)),
        ] {
            let patch = user(&[operation]).expect("read");
            assert_eq!(
                patch.login_address().expect("address"),
                Some("new@example.com")
            );
        }
    }

    #[test]
    fn paths_and_verbs_hearth_cannot_carry_out_are_refused() {
        for (operation, scim_type) in [
            (
                op("replace", Some("password"), Some(json!("x"))),
                "invalidPath",
            ),
            (
                op(
                    "replace",
                    Some("emails[type eq \"home\"].value"),
                    Some(json!("x@y.z")),
                ),
                "invalidPath",
            ),
            (
                op("move", Some("active"), Some(json!(true))),
                "invalidSyntax",
            ),
            (
                op("replace", Some("emails"), Some(json!([]))),
                "invalidValue",
            ),
            (op("remove", Some("active"), None), "invalidValue"),
            (
                op("replace", Some("titles"), Some(json!("x"))),
                "invalidPath",
            ),
            (op("remove", None, None), "noTarget"),
        ] {
            let error = user(std::slice::from_ref(&operation)).expect_err("refuse");
            assert_eq!(error.scim_type, Some(scim_type), "{operation:?}");
        }
    }

    #[test]
    fn group_member_operations_add_replace_and_remove() {
        let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
        let selector = format!("members[value eq \"{}\"]", a.as_uuid());
        for (operation, expected) in [
            (
                op("add", Some("members"), Some(values(&[&c]))),
                named(&[&a, &b, &c]),
            ),
            (
                op("add", None, Some(json!({"members": values(&[&c])}))),
                named(&[&a, &b, &c]),
            ),
            (
                op("replace", Some("members"), Some(values(&[&c]))),
                named(&[&c]),
            ),
            (
                op("remove", Some("members"), Some(values(&[&a]))),
                named(&[&b]),
            ),
            (
                op("remove", Some("members"), Some(json!([]))),
                named(&[&a, &b]),
            ),
            (op("remove", Some("members"), None), named(&[])),
            (op("remove", Some(&selector), None), named(&[&b])),
        ] {
            let patch = group(&[&a, &b], std::slice::from_ref(&operation)).expect("read");
            assert_eq!(patch.members, expected, "{operation:?}");
        }
    }

    #[test]
    fn group_operations_hearth_cannot_carry_out_are_refused() {
        let a = UserId::generate();
        let selector = format!("members[value eq \"{}\"]", a.as_uuid());
        for (operation, scim_type) in [
            (op("unknown", Some("members"), None), "invalidSyntax"),
            (op("replace", Some("members"), None), "invalidValue"),
            (
                op("add", Some("members"), Some(json!([{"value": "x"}]))),
                "invalidValue",
            ),
            (
                op("replace", Some(&selector), Some(json!("x"))),
                "invalidPath",
            ),
            (
                op("remove", Some("members[value eq \"x\"]"), None),
                "invalidValue",
            ),
            (
                op("remove", Some("members[value sw \"x\"]"), None),
                "invalidPath",
            ),
            (
                op("remove", Some("displayName"), Some(json!("x"))),
                "invalidValue",
            ),
            (
                op("replace", None, Some(json!({"id": "other"}))),
                "mutability",
            ),
        ] {
            let error = group(&[&a], std::slice::from_ref(&operation)).expect_err("refuse");
            assert_eq!(error.scim_type, Some(scim_type), "{operation:?}");
        }
    }
}
