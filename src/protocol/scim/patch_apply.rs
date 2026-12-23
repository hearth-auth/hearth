use crate::protocol::scim::body::without_schema;
use crate::protocol::scim::error::ScimError;
use crate::protocol::scim::types::{boolean_or_text, PatchOp, ScimEmail, ScimName, ScimUser};

fn refuse_empty(ops: &[PatchOp]) -> Result<(), ScimError> {
    if ops.is_empty() {
        return Err(ScimError::invalid_syntax(
            "PATCH requires a non-empty Operations list",
        ));
    }
    Ok(())
}

pub fn apply_user_patch(u: &mut ScimUser, ops: &[PatchOp]) -> Result<(), ScimError> {
    refuse_empty(ops)?;
    for op in ops {
        apply_one_user(u, op)?;
    }
    Ok(())
}

fn apply_one_user(u: &mut ScimUser, op: &PatchOp) -> Result<(), ScimError> {
    let verb = op.op.to_ascii_lowercase();
    if verb != "add" && verb != "replace" && verb != "remove" {
        return Err(ScimError::invalid_syntax(format!(
            "unsupported PATCH op '{}'",
            op.op
        )));
    }

    match op.path.as_deref().map(without_schema) {
        None => {
            if verb == "remove" {
                return Err(ScimError::no_target("PATCH remove requires a path"));
            }
            let Some(serde_json::Value::Object(map)) = op.value.clone() else {
                return Err(ScimError::invalid_syntax(
                    "PATCH without path requires a JSON object value",
                ));
            };
            for (k, v) in map {
                set_user_attr(u, &k, Some(v))?;
            }
            Ok(())
        }
        Some(path) if !path.contains('[') => {
            let value = op.value.clone();
            match verb.as_str() {
                "remove" => set_user_attr(u, path, None),
                _ => set_user_attr(u, path, value),
            }
        }
        Some(_) => Err(ScimError::invalid_path(
            "bracketed PATCH paths are not supported",
        )),
    }
}

fn set_user_attr(
    u: &mut ScimUser,
    path: &str,
    value: Option<serde_json::Value>,
) -> Result<(), ScimError> {
    match path.to_ascii_lowercase().as_str() {
        "active" => {
            u.active = Some(
                value
                    .and_then(|v| boolean_or_text(v).ok())
                    .ok_or_else(|| ScimError::invalid_value("active must be boolean"))?,
            );
        }
        "displayname" => match value {
            Some(serde_json::Value::String(s)) => u.display_name = Some(s),
            Some(serde_json::Value::Null) | None => u.display_name = None,
            _ => return Err(ScimError::invalid_value("displayName must be string")),
        },
        "externalid" => match value {
            Some(serde_json::Value::String(s)) => u.external_id = Some(s),
            Some(serde_json::Value::Null) | None => u.external_id = None,
            _ => return Err(ScimError::invalid_value("externalId must be string")),
        },
        "username" => match value {
            Some(serde_json::Value::String(s)) => u.user_name = s,
            _ => return Err(ScimError::invalid_value("userName must be string")),
        },
        "name" => match value {
            Some(v) => {
                let n: ScimName = serde_json::from_value(v)
                    .map_err(|e| ScimError::invalid_value(format!("name: {e}")))?;
                u.name = Some(n);
            }
            None => u.name = None,
        },
        "name.givenname" => {
            let n = u.name.get_or_insert_with(ScimName::default);
            match value {
                Some(serde_json::Value::String(s)) => n.given_name = Some(s),
                Some(serde_json::Value::Null) | None => n.given_name = None,
                _ => return Err(ScimError::invalid_value("name.givenName must be string")),
            }
        }
        "name.familyname" => {
            let n = u.name.get_or_insert_with(ScimName::default);
            match value {
                Some(serde_json::Value::String(s)) => n.family_name = Some(s),
                Some(serde_json::Value::Null) | None => n.family_name = None,
                _ => return Err(ScimError::invalid_value("name.familyName must be string")),
            }
        }
        "emails" => match value {
            Some(v) => {
                let emails: Vec<ScimEmail> = serde_json::from_value(v)
                    .map_err(|e| ScimError::invalid_value(format!("emails: {e}")))?;
                u.emails = emails;
            }
            None => u.emails.clear(),
        },
        other => {
            return Err(ScimError::invalid_path(format!(
                "unsupported PATCH target '{other}'"
            )));
        }
    }
    Ok(())
}

pub fn apply_group_patch(
    g: &mut crate::protocol::scim::types::ScimGroup,
    ops: &[PatchOp],
) -> Result<(), ScimError> {
    use crate::protocol::scim::types::ScimMember;
    refuse_empty(ops)?;
    refuse_empty(ops)?;
    for op in ops {
        let verb = op.op.to_ascii_lowercase();
        if verb != "add" && verb != "replace" && verb != "remove" {
            return Err(ScimError::invalid_syntax(format!(
                "unsupported PATCH op '{}'",
                op.op
            )));
        }
        let path = op.path.as_deref().map(without_schema);
        if path.is_some_and(|p| p.contains('[')) {
            return Err(ScimError::invalid_path(
                "bracketed PATCH paths are not supported",
            ));
        }
        match path.map(str::to_ascii_lowercase).as_deref() {
            Some("displayname") => match op.value.clone() {
                Some(serde_json::Value::String(s)) => g.display_name = s,
                _ => return Err(ScimError::invalid_value("displayName must be string")),
            },
            Some("externalid") => match op.value.clone() {
                Some(serde_json::Value::String(s)) => g.external_id = Some(s),
                Some(serde_json::Value::Null) | None => g.external_id = None,
                _ => return Err(ScimError::invalid_value("externalId must be string")),
            },
            Some("members") => {
                let members: Vec<ScimMember> = match op.value.clone() {
                    Some(v) => serde_json::from_value(v)
                        .map_err(|e| ScimError::invalid_value(format!("members: {e}")))?,
                    None => Vec::new(),
                };
                match verb.as_str() {
                    "replace" => g.members = members,
                    "add" => g.members.extend(members),
                    "remove" => {
                        if members.is_empty() {
                            g.members.clear();
                        } else {
                            let drop: std::collections::HashSet<_> =
                                members.iter().map(|m| m.value.clone()).collect();
                            g.members.retain(|m| !drop.contains(&m.value));
                        }
                    }
                    _ => {
                        return Err(ScimError::invalid_syntax(format!(
                            "unsupported patch op '{verb}'"
                        )))
                    }
                }
            }
            None => {
                let Some(serde_json::Value::Object(map)) = op.value.clone() else {
                    return Err(ScimError::invalid_syntax(
                        "PATCH without path requires object value",
                    ));
                };
                for (k, v) in map {
                    apply_group_patch(
                        g,
                        &[PatchOp {
                            op: "replace".to_string(),
                            path: Some(k),
                            value: Some(v),
                        }],
                    )?;
                }
            }
            Some(other) => {
                return Err(ScimError::invalid_path(format!(
                    "unsupported group PATCH target '{other}'"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::scim::types::{ScimEmail, ScimGroup, ScimMember, ScimName, ScimUser};
    use serde_json::json;

    fn sample_user() -> ScimUser {
        ScimUser {
            schemas: vec![],
            id: None,
            external_id: Some("okta-1".to_string()),
            user_name: "alice@example.com".to_string(),
            display_name: Some("Alice".to_string()),
            name: Some(ScimName {
                formatted: None,
                given_name: Some("Alice".to_string()),
                family_name: Some("Example".to_string()),
            }),
            emails: vec![ScimEmail {
                value: "alice@example.com".to_string(),
                primary: Some(true),
                r#type: None,
            }],
            active: Some(true),
            meta: None,
        }
    }

    #[test]
    fn replace_active_flips_to_disabled() {
        let mut u = sample_user();
        let op = PatchOp {
            op: "replace".to_string(),
            path: Some("active".to_string()),
            value: Some(json!(false)),
        };
        apply_user_patch(&mut u, &[op]).expect("apply");
        assert_eq!(u.active, Some(false));
    }

    #[test]
    fn replace_name_familyname_updates_nested() {
        let mut u = sample_user();
        let op = PatchOp {
            op: "replace".to_string(),
            path: Some("name.familyName".to_string()),
            value: Some(json!("Smith")),
        };
        apply_user_patch(&mut u, &[op]).expect("apply");
        assert_eq!(
            u.name.expect("name present").family_name.as_deref(),
            Some("Smith")
        );
    }

    #[test]
    fn remove_external_id_clears() {
        let mut u = sample_user();
        let op = PatchOp {
            op: "remove".to_string(),
            path: Some("externalId".to_string()),
            value: None,
        };
        apply_user_patch(&mut u, &[op]).expect("apply");
        assert!(u.external_id.is_none());
    }

    #[test]
    fn bracketed_path_rejected() {
        let mut u = sample_user();
        let op = PatchOp {
            op: "replace".to_string(),
            path: Some("emails[type eq \"work\"].value".to_string()),
            value: Some(json!("x@y.z")),
        };
        let err = apply_user_patch(&mut u, &[op]).expect_err("reject");
        assert_eq!(err.scim_type, Some("invalidPath"));
    }

    #[test]
    fn root_replace_unfolds_into_attributes() {
        let mut u = sample_user();
        let op = PatchOp {
            op: "replace".to_string(),
            path: None,
            value: Some(json!({"active": false, "displayName": "Ali"})),
        };
        apply_user_patch(&mut u, &[op]).expect("apply");
        assert_eq!(u.active, Some(false));
        assert_eq!(u.display_name.as_deref(), Some("Ali"));
    }

    fn sample_group(members: Vec<&str>) -> ScimGroup {
        ScimGroup {
            schemas: vec![],
            id: None,
            external_id: None,
            display_name: "engineers".to_string(),
            members: members
                .into_iter()
                .map(|v| ScimMember {
                    value: v.to_string(),
                    display: None,
                    r#type: None,
                })
                .collect(),
            meta: None,
        }
    }

    #[test]
    fn group_patch_add_members() {
        let mut g = sample_group(vec!["uid-1"]);
        let op = PatchOp {
            op: "add".to_string(),
            path: Some("members".to_string()),
            value: Some(json!([{"value": "uid-2"}])),
        };
        apply_group_patch(&mut g, &[op]).expect("apply");
        assert_eq!(g.members.len(), 2);
    }

    #[test]
    fn group_patch_replace_members() {
        let mut g = sample_group(vec!["uid-1", "uid-2"]);
        let op = PatchOp {
            op: "replace".to_string(),
            path: Some("members".to_string()),
            value: Some(json!([{"value": "uid-3"}])),
        };
        apply_group_patch(&mut g, &[op]).expect("apply");
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.members[0].value, "uid-3");
    }

    #[test]
    fn group_patch_remove_specific_member() {
        let mut g = sample_group(vec!["uid-1", "uid-2"]);
        let op = PatchOp {
            op: "remove".to_string(),
            path: Some("members".to_string()),
            value: Some(json!([{"value": "uid-1"}])),
        };
        apply_group_patch(&mut g, &[op]).expect("apply");
        assert_eq!(g.members.len(), 1);
        assert_eq!(g.members[0].value, "uid-2");
    }

    #[test]
    fn group_patch_unsupported_op_returns_error_not_panic() {
        let mut g = sample_group(vec![]);
        let op = PatchOp {
            op: "unknown".to_string(),
            path: Some("members".to_string()),
            value: None,
        };
        let err = apply_group_patch(&mut g, &[op]).expect_err("unknown op must return error");
        assert_eq!(err.scim_type, Some("invalidSyntax"));
    }
}
