use ra_ap_rustc_lexer::TokenKind;

use crate::spawns::{self, Scan};

const UNTYPED: [&str; 6] = ["Value", "Map", "value", "json", "to_value", "from_value"];

pub fn scan(source: &str) -> Scan {
    spawns::scan_with(source, untyped_json_at)
}

fn ident(tokens: &[(TokenKind, &str)], index: usize, name: &str) -> bool {
    tokens
        .get(index)
        .is_some_and(|(kind, text)| *kind == TokenKind::Ident && *text == name)
}

fn is(tokens: &[(TokenKind, &str)], index: usize, wanted: TokenKind) -> bool {
    tokens.get(index).is_some_and(|(kind, _)| *kind == wanted)
}

fn colons(tokens: &[(TokenKind, &str)], index: usize) -> bool {
    is(tokens, index, TokenKind::Colon) && is(tokens, index + 1, TokenKind::Colon)
}

fn untyped_json_at(tokens: &[(TokenKind, &str)], index: usize) -> Option<(String, usize)> {
    if ident(tokens, index, "use") {
        return untyped_use(tokens, index);
    }
    if ident(tokens, index, "serde_json") && colons(tokens, index + 1) {
        let (kind, item) = tokens.get(index + 3)?;
        return (*kind == TokenKind::Ident && UNTYPED.contains(item))
            .then(|| (format!("serde_json::{item}"), index + 4));
    }
    let after_path = index >= 2 && colons(tokens, index - 2);
    (ident(tokens, index, "json") && is(tokens, index + 1, TokenKind::Bang) && !after_path)
        .then(|| ("json!".to_owned(), index + 2))
}

fn untyped_use(tokens: &[(TokenKind, &str)], start: usize) -> Option<(String, usize)> {
    let end = (start..tokens.len())
        .find(|&i| is(tokens, i, TokenKind::Semi))
        .unwrap_or(tokens.len());
    let tree = &tokens[start + 1..end];
    let root = tree
        .iter()
        .position(|(kind, _)| *kind == TokenKind::Ident)?;
    if tree[root].1 != "serde_json" {
        return None;
    }
    let renamed = tree
        .get(root + 1)
        .is_some_and(|(kind, text)| *kind == TokenKind::Ident && *text == "as");
    let untyped = tree.iter().any(|(kind, text)| {
        (*kind == TokenKind::Ident && UNTYPED.contains(text)) || *kind == TokenKind::Star
    });
    (renamed || untyped).then(|| {
        let text: Vec<&str> = tokens[start..end].iter().map(|(_, text)| *text).collect();
        (join_path(&text), end)
    })
}

fn join_path(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        let word = part.chars().all(|c| c.is_alphanumeric() || c == '_');
        if word
            && out
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            out.push(' ');
        }
        out.push_str(part);
        if *part == "," {
            out.push(' ');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scan;

    fn lines(source: &str) -> Vec<usize> {
        scan(source).findings.iter().map(|f| f.line).collect()
    }

    fn forms(source: &str) -> Vec<String> {
        scan(source).findings.into_iter().map(|f| f.form).collect()
    }

    const NONE: Vec<usize> = Vec::new();

    #[test]
    fn flags_every_path_to_untyped_json() {
        let source = "fn a(v: serde_json::Value) -> serde_json::Map<String, X> {\n\
                      let b = serde_json::json!({});\n\
                      let c = serde_json::to_value(&x);\n\
                      let d: T = serde_json::from_value(c);\n\
                      let e = serde_json::value::RawValue::NULL;\n\
                      }\n";
        assert_eq!(lines(source), vec![1, 2, 3, 4, 5]);
        assert_eq!(
            forms(source),
            vec![
                "serde_json::Value",
                "serde_json::json",
                "serde_json::to_value",
                "serde_json::from_value",
                "serde_json::value",
            ]
        );
    }

    #[test]
    fn flags_a_value_named_inside_a_turbofish_or_a_method_path() {
        let source = "let v = serde_json::from_slice::<serde_json::Value>(b);\n\
                      let s = v.get(\"a\").and_then(serde_json::Value::as_str);\n";
        assert_eq!(lines(source), vec![1, 2]);
    }

    #[test]
    fn flags_a_use_that_imports_untyped_json() {
        let source = "use serde_json::Value;\n\
                      use serde_json::{json, Value as V};\n\
                      use serde_json::{\n    to_value,\n};\n\
                      use serde_json::*;\n\
                      use serde_json as sj;\n\
                      use ::serde_json::Map;\n";
        assert_eq!(lines(source), vec![1, 2, 3, 6, 7, 8]);
        assert_eq!(
            forms("use serde_json::{json, Value};\n"),
            vec!["use serde_json::{json, Value}"]
        );
    }

    #[test]
    fn flags_the_json_macro_after_it_was_imported() {
        let source = "fn a() {\n    let v = json!({ \"a\": 1 });\n}\n";
        assert_eq!(lines(source), vec![2]);
        assert_eq!(forms(source), vec!["json!"]);
    }

    #[test]
    fn allows_typed_serde_json_calls() {
        let source = "use serde_json::Error;\n\
                      fn a(b: &[u8]) -> Result<T, serde_json::Error> {\n\
                      let t: T = serde_json::from_slice(b)?;\n\
                      let s = serde_json::to_string(&t)?;\n\
                      let v = serde_json::to_vec(&t)?;\n\
                      let json = s.clone();\n\
                      let value = json.len();\n\
                      Ok(t)\n\
                      }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_other_types_named_value_or_map() {
        let source = "use crate::core::ClaimValue;\n\
                      use std::collections::BTreeMap;\n\
                      enum Value { A }\n\
                      fn a(v: Value, m: BTreeMap<String, ClaimValue>) {}\n\
                      let x = serde_norway::Value::Null;\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn allows_untyped_json_inside_strings_comments_and_tests() {
        let source = "let a = \"serde_json::Value\";\n\
                      // serde_json::json!({})\n\
                      fn b() {}\n\
                      #[cfg(test)]\nmod tests {\n    use serde_json::json;\n\
                      fn t() { let v: serde_json::Value = json!({}); }\n}\n\
                      #[cfg(test)]\nfn helper() -> serde_json::Value { json!(1) }\n";
        assert_eq!(lines(source), NONE);
    }

    #[test]
    fn checks_code_after_a_test_module() {
        let source = "#[cfg(test)]\nmod tests {\n    use serde_json::json;\n}\n\
                      fn a() -> serde_json::Value { todo!() }\n";
        assert_eq!(lines(source), vec![5]);
    }
}
