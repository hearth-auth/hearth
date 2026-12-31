use crate::protocol::scim::body::without_schema;
use crate::protocol::scim::error::ScimError;
use crate::protocol::scim::types::{ScimGroup, ScimName, ScimUser};

#[derive(Debug, Clone)]
pub enum FilterExpr {
    Eq(&'static str, Value),
    Ne(&'static str, Value),
    Co(&'static str, String),
    Sw(&'static str, String),
    Ew(&'static str, String),
    Pr(&'static str),
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Bool(bool),
}

pub const MAX_FILTER_LEN: usize = 4096;

pub const MAX_FILTER_DEPTH: usize = 20;

pub const USER_ATTRIBUTES: &[&str] = &[
    "id",
    "externalId",
    "userName",
    "displayName",
    "name.formatted",
    "name.givenName",
    "name.familyName",
    "emails",
    "emails.value",
    "emails.primary",
    "emails.type",
    "active",
    "meta.resourceType",
];

pub const GROUP_ATTRIBUTES: &[&str] = &[
    "id",
    "externalId",
    "displayName",
    "members",
    "members.value",
    "meta.resourceType",
];

pub const MEMBER_ATTRIBUTES: &[&str] = &["value"];

pub fn parse(input: &str, attributes: &'static [&'static str]) -> Result<FilterExpr, ScimError> {
    if input.len() > MAX_FILTER_LEN {
        return Err(ScimError::invalid_filter(format!(
            "filter is too long: {} bytes, limit is {MAX_FILTER_LEN}",
            input.len()
        )));
    }
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        attributes,
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.parse_or()?;
    if parser.pos < parser.tokens.len() {
        return Err(ScimError::invalid_filter("trailing input after filter"));
    }
    Ok(expr)
}

pub fn matches_user(expr: &FilterExpr, u: &ScimUser) -> bool {
    matches(expr, &|attr| user_values(u, attr))
}

pub fn matches_group(expr: &FilterExpr, g: &ScimGroup) -> bool {
    matches(expr, &|attr| group_values(g, attr))
}

fn matches(expr: &FilterExpr, values: &dyn Fn(&str) -> Vec<String>) -> bool {
    let any = |attr: &str, test: &dyn Fn(&str) -> bool| values(attr).iter().any(|v| test(v));
    let equal = |attr: &str, wanted: &Value| match wanted {
        Value::Str(text) => any(attr, &|v| same_text(v, text)),
        Value::Bool(b) => any(attr, &|v| v == bool_as_str(*b)),
    };
    match expr {
        FilterExpr::Eq(attr, wanted) => equal(attr, wanted),
        FilterExpr::Ne(attr, wanted) => !equal(attr, wanted),
        FilterExpr::Co(attr, text) => {
            any(attr, &|v| v.to_lowercase().contains(&text.to_lowercase()))
        }
        FilterExpr::Sw(attr, text) => any(attr, &|v| {
            v.to_lowercase().starts_with(&text.to_lowercase())
        }),
        FilterExpr::Ew(attr, text) => {
            any(attr, &|v| v.to_lowercase().ends_with(&text.to_lowercase()))
        }
        FilterExpr::Pr(attr) => any(attr, &|v| !v.is_empty()),
        FilterExpr::And(a, b) => matches(a, values) && matches(b, values),
        FilterExpr::Or(a, b) => matches(a, values) || matches(b, values),
    }
}

pub fn named_members(expr: &FilterExpr) -> Result<Vec<&str>, ScimError> {
    let is_member = |attr: &str| matches!(attr, "members" | "members.value");
    match expr {
        FilterExpr::Eq(attr, Value::Str(id)) | FilterExpr::Ne(attr, Value::Str(id))
            if is_member(attr) =>
        {
            Ok(vec![id])
        }
        FilterExpr::Eq(attr, _)
        | FilterExpr::Ne(attr, _)
        | FilterExpr::Co(attr, _)
        | FilterExpr::Sw(attr, _)
        | FilterExpr::Ew(attr, _)
        | FilterExpr::Pr(attr) => {
            if is_member(attr) {
                return Err(ScimError::invalid_filter(
                    "members can be compared only with eq or ne and a user id",
                ));
            }
            Ok(Vec::new())
        }
        FilterExpr::And(a, b) | FilterExpr::Or(a, b) => {
            Ok([named_members(a)?, named_members(b)?].concat())
        }
    }
}

fn same_text(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

const fn bool_as_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

fn user_values(u: &ScimUser, attr: &str) -> Vec<String> {
    let of_name = |part: fn(&ScimName) -> &Option<String>| {
        u.name.iter().filter_map(|n| part(n).clone()).collect()
    };
    let flag = |b: bool| bool_as_str(b).to_string();
    match attr {
        "id" => u.id.iter().cloned().collect(),
        "externalId" => u.external_id.iter().cloned().collect(),
        "userName" => vec![u.user_name.clone()],
        "displayName" => u.display_name.iter().cloned().collect(),
        "name.formatted" => of_name(|n| &n.formatted),
        "name.givenName" => of_name(|n| &n.given_name),
        "name.familyName" => of_name(|n| &n.family_name),
        "emails" | "emails.value" => u.emails.iter().map(|e| e.value.clone()).collect(),
        "emails.primary" => u
            .emails
            .iter()
            .filter_map(|e| e.primary.map(flag))
            .collect(),
        "emails.type" => u.emails.iter().filter_map(|e| e.r#type.clone()).collect(),
        "active" => u.active.map(flag).into_iter().collect(),
        "meta.resourceType" => vec!["User".to_string()],
        _ => Vec::new(),
    }
}

fn group_values(g: &ScimGroup, attr: &str) -> Vec<String> {
    match attr {
        "id" => g.id.iter().cloned().collect(),
        "externalId" => g.external_id.iter().cloned().collect(),
        "displayName" => vec![g.display_name.clone()],
        "members" | "members.value" => g.members.iter().map(|m| m.value.clone()).collect(),
        "meta.resourceType" => vec!["Group".to_string()],
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Bool(bool),
    LParen,
    RParen,
}

fn tokenize(s: &str) -> Result<Vec<Tok>, ScimError> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'(' {
            out.push(Tok::LParen);
            i += 1;
            continue;
        }
        if c == b')' {
            out.push(Tok::RParen);
            i += 1;
            continue;
        }
        if c == b'[' || c == b']' {
            return Err(ScimError::invalid_filter(
                "bracketed value filters are not supported",
            ));
        }
        if c == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            if i >= bytes.len() {
                return Err(ScimError::invalid_filter("unterminated string literal"));
            }
            i += 1;
            let literal = serde_json::from_slice(&bytes[start..i])
                .map_err(|_| ScimError::invalid_filter("string literal is not valid JSON"))?;
            out.push(Tok::Str(literal));
            continue;
        }
        if c.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || b"_.:-".contains(&bytes[i]))
            {
                i += 1;
            }
            let ident = std::str::from_utf8(&bytes[start..i])
                .map_err(|_| ScimError::invalid_filter("non-ASCII identifier"))?
                .to_string();
            match ident.as_str() {
                "true" => out.push(Tok::Bool(true)),
                "false" => out.push(Tok::Bool(false)),
                _ => out.push(Tok::Ident(ident)),
            }
            continue;
        }
        return Err(ScimError::invalid_filter(format!(
            "unexpected character '{}' at position {}",
            c as char, i
        )));
    }
    Ok(out)
}

struct Parser {
    attributes: &'static [&'static str],
    tokens: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn attribute(&self, name: &str) -> Result<&'static str, ScimError> {
        let plain = without_schema(name);
        let mut known = self.attributes.iter();
        known
            .find(|a| a.eq_ignore_ascii_case(plain))
            .copied()
            .ok_or_else(|| {
                ScimError::invalid_filter(format!(
                    "'{name}' cannot be used in this filter; use {}",
                    self.attributes.join(", ")
                ))
            })
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_and()?;
        while let Some(Tok::Ident(s)) = self.peek() {
            if s.eq_ignore_ascii_case("or") {
                self.bump();
                let right = self.parse_and()?;
                left = FilterExpr::Or(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr, ScimError> {
        let mut left = self.parse_factor()?;
        while let Some(Tok::Ident(s)) = self.peek() {
            if s.eq_ignore_ascii_case("and") {
                self.bump();
                let right = self.parse_factor()?;
                left = FilterExpr::And(Box::new(left), Box::new(right));
            } else {
                break;
            }
        }
        Ok(left)
    }

    fn parse_factor(&mut self) -> Result<FilterExpr, ScimError> {
        if matches!(self.peek(), Some(Tok::LParen)) {
            if self.depth >= MAX_FILTER_DEPTH {
                return Err(ScimError::invalid_filter(format!(
                    "filter is nested too deeply, limit is {MAX_FILTER_DEPTH}"
                )));
            }
            self.bump();
            self.depth += 1;
            let e = self.parse_or()?;
            self.depth -= 1;
            match self.bump() {
                Some(Tok::RParen) => Ok(e),
                _ => Err(ScimError::invalid_filter("missing closing parenthesis")),
            }
        } else {
            let Some(Tok::Ident(attr)) = self.bump() else {
                return Err(ScimError::invalid_filter("expected attribute name"));
            };
            let attr = self.attribute(&attr)?;
            let op = match self.bump() {
                Some(Tok::Ident(s)) => s.to_lowercase(),
                _ => return Err(ScimError::invalid_filter("expected operator")),
            };
            if op == "pr" {
                return Ok(FilterExpr::Pr(attr));
            }
            let val = match self.bump() {
                Some(Tok::Str(s)) => Value::Str(s),
                Some(Tok::Bool(b)) => Value::Bool(b),
                _ => {
                    return Err(ScimError::invalid_filter(
                        "expected string or boolean literal",
                    ))
                }
            };
            match op.as_str() {
                "eq" => Ok(FilterExpr::Eq(attr, val)),
                "ne" => Ok(FilterExpr::Ne(attr, val)),
                "co" => match val {
                    Value::Str(s) => Ok(FilterExpr::Co(attr, s)),
                    Value::Bool(_) => Err(ScimError::invalid_filter("co requires string operand")),
                },
                "sw" => match val {
                    Value::Str(s) => Ok(FilterExpr::Sw(attr, s)),
                    Value::Bool(_) => Err(ScimError::invalid_filter("sw requires string operand")),
                },
                "ew" => match val {
                    Value::Str(s) => Ok(FilterExpr::Ew(attr, s)),
                    Value::Bool(_) => Err(ScimError::invalid_filter("ew requires string operand")),
                },
                other => Err(ScimError::invalid_filter(format!(
                    "unsupported operator '{other}'"
                ))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::scim::types::ScimEmail;

    fn parse(input: &str) -> Result<FilterExpr, ScimError> {
        super::parse(input, USER_ATTRIBUTES)
    }

    fn user() -> ScimUser {
        ScimUser {
            schemas: vec![],
            id: Some("abc".to_string()),
            external_id: Some("okta-1".to_string()),
            user_name: "alice@example.com".to_string(),
            display_name: Some("Alice Example".to_string()),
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
    fn eq_username_matches() {
        let expr = parse("userName eq \"alice@example.com\"").expect("parse");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn eq_is_case_insensitive_for_strings() {
        let expr = parse("userName eq \"ALICE@example.com\"").expect("parse");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn pr_detects_presence() {
        let expr = parse("externalId pr").expect("parse");
        assert!(matches_user(&expr, &user()));
        let mut u = user();
        u.external_id = None;
        assert!(!matches_user(&expr, &u));
    }

    #[test]
    fn and_composes() {
        let expr = parse("userName sw \"alice\" and active eq true").expect("parse");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn or_composes() {
        let expr =
            parse("userName eq \"bob\" or userName eq \"alice@example.com\"").expect("parse");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn bracketed_path_rejected() {
        let err =
            parse("emails[type eq \"work\"].value eq \"alice@example.com\"").expect_err("reject");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn unsupported_op_rejected() {
        let err = parse("userName gt \"x\"").expect_err("reject");
        assert!(err.detail.contains("unsupported"));
    }

    #[test]
    fn deeply_nested_parens_are_rejected_without_exhausting_the_stack() {
        let input = "(".repeat(MAX_FILTER_LEN - 1);
        let err = parse(&input).expect_err("reject");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert!(err.detail.contains("nested"), "detail: {}", err.detail);

        let audit_shape = "(".repeat(6 * 1024);
        assert_eq!(
            parse(&audit_shape).expect_err("reject").status,
            axum::http::StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn a_balanced_filter_at_the_depth_limit_still_parses() {
        let inner = "userName pr";
        let input = format!(
            "{}{inner}{}",
            "(".repeat(MAX_FILTER_DEPTH),
            ")".repeat(MAX_FILTER_DEPTH)
        );
        let expr = parse(&input).expect("parse at the limit");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn one_level_past_the_depth_limit_is_rejected() {
        let depth = MAX_FILTER_DEPTH + 1;
        let input = format!("{}userName pr{}", "(".repeat(depth), ")".repeat(depth));
        let err = parse(&input).expect_err("reject");
        assert!(err.detail.contains("nested"), "detail: {}", err.detail);
    }

    #[test]
    fn an_over_long_filter_is_rejected_before_tokenizing() {
        let input = "userName pr or ".repeat(MAX_FILTER_LEN);
        let err = parse(&input).expect_err("reject");
        assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        assert!(err.detail.contains("too long"), "detail: {}", err.detail);
    }

    #[test]
    fn a_long_but_permitted_or_chain_still_evaluates() {
        let term = "userName eq \"bob\" or ";
        let count = (MAX_FILTER_LEN - 32) / term.len();
        let input = format!("{}userName pr", term.repeat(count));
        assert!(input.len() <= MAX_FILTER_LEN);
        let expr = parse(&input).expect("parse");
        assert!(matches_user(&expr, &user()));
    }

    #[test]
    fn active_boolean_literal() {
        let expr = parse("active eq true").expect("parse");
        assert!(matches_user(&expr, &user()));
        let mut u = user();
        u.active = Some(false);
        assert!(!matches_user(&expr, &u));
    }
}
