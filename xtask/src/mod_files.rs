pub const BASELINE: &str = "structure/mod-rs.baseline";

use std::collections::BTreeMap;

use proc_macro2::Span;
use syn::Item;

use crate::allows::includes_only_generated_code;
use crate::comments::generated;

const MOVE: &str = "move it to a sibling file and re-export it";

pub struct Finding {
    pub line: usize,
    pub kind: &'static str,
}

struct Entry {
    number: usize,
    ceiling: usize,
}

pub fn find(source: &str) -> Result<Vec<Finding>, String> {
    if generated(source) {
        return Ok(Vec::new());
    }
    let file = syn::parse_file(source).map_err(|error| {
        let start = error.span().start();
        format!("{}:{}: {error}", start.line, start.column + 1)
    })?;
    Ok(file.items.iter().filter_map(implementation).collect())
}

fn implementation(item: &Item) -> Option<Finding> {
    let (kind, span): (&'static str, Span) = match item {
        Item::Mod(module) => match &module.content {
            Some((_, items)) if !includes_only_generated_code(items) => {
                ("inline mod", module.ident.span())
            }
            _ => return None,
        },
        Item::Use(_) | Item::Trait(_) | Item::TraitAlias(_) | Item::ExternCrate(_) => return None,
        Item::Fn(function) => ("fn", function.sig.ident.span()),
        Item::Impl(block) => ("impl", block.impl_token.span),
        Item::Struct(item) => ("struct", item.ident.span()),
        Item::Enum(item) => ("enum", item.ident.span()),
        Item::Const(item) => ("const", item.ident.span()),
        Item::Static(item) => ("static", item.ident.span()),
        Item::Type(item) => ("type", item.ident.span()),
        Item::Union(item) => ("union", item.ident.span()),
        Item::Macro(item) => ("macro", item.mac.bang_token.span),
        Item::ForeignMod(block) => ("extern block", block.abi.extern_token.span),
        Item::Verbatim(tokens) => (
            "item",
            tokens
                .clone()
                .into_iter()
                .next()
                .map_or_else(Span::call_site, |token| token.span()),
        ),
        _ => ("item", Span::call_site()),
    };
    Some(Finding {
        line: span.start().line,
        kind,
    })
}

pub fn check(files: &[(String, Vec<Finding>)], baseline: &str) -> Vec<String> {
    let (entries, mut problems) = parse_baseline(baseline);
    let found: BTreeMap<&str, &[Finding]> = files
        .iter()
        .map(|(file, findings)| (file.as_str(), findings.as_slice()))
        .collect();
    let mut listed: Vec<(&String, &Entry)> = entries.iter().collect();
    listed.sort_by_key(|(_, entry)| entry.number);
    for (file, entry) in listed {
        let number = entry.number;
        let ceiling = entry.ceiling;
        let count = found
            .get(file.as_str())
            .map_or(0, |findings| findings.len());
        if count == 0 {
            problems.push(format!(
                "{BASELINE}:{number}: {file} holds no implementation; delete the line"
            ));
        } else if count < ceiling {
            problems.push(format!(
                "{BASELINE}:{number}: {file} has {count} items, under its ceiling of {ceiling}; \
                 lower the ceiling to {count}"
            ));
        }
    }
    for (&file, findings) in &found {
        match entries.get(file) {
            None => problems.extend(findings.iter().map(|finding| {
                format!(
                    "{file}:{}: {} in a mod.rs; {MOVE}",
                    finding.line, finding.kind
                )
            })),
            Some(entry) if findings.len() > entry.ceiling => problems.push(format!(
                "{file}: {} items, over its ceiling of {} in {BASELINE}:{}; \
                 move the new ones to a sibling file and re-export them",
                findings.len(),
                entry.ceiling,
                entry.number
            )),
            Some(_) => {}
        }
    }
    problems
}

fn parse_baseline(text: &str) -> (BTreeMap<String, Entry>, Vec<String>) {
    let mut entries = BTreeMap::new();
    let mut problems = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let row = raw.trim();
        if row.is_empty() {
            continue;
        }
        let fields: Vec<&str> = row.split_whitespace().collect();
        let parsed = match fields.as_slice() {
            [file, ceiling] => ceiling
                .parse::<usize>()
                .ok()
                .map(|ceiling| (*file, ceiling)),
            _ => None,
        };
        let Some((file, ceiling)) = parsed else {
            problems.push(format!(
                "{BASELINE}:{number}: expected `<path> <ceiling>`, found `{row}`"
            ));
            continue;
        };
        if entries.contains_key(file) {
            problems.push(format!("{BASELINE}:{number}: {file} is listed twice"));
            continue;
        }
        entries.insert(file.to_owned(), Entry { number, ceiling });
    }
    (entries, problems)
}

#[cfg(test)]
mod tests {
    use super::{check, find, Finding};

    const NONE: Vec<(usize, &str)> = Vec::new();

    fn kinds(source: &str) -> Vec<(usize, &'static str)> {
        find(source)
            .expect("parses")
            .into_iter()
            .map(|finding| (finding.line, finding.kind))
            .collect()
    }

    fn file(path: &str, lines: &[usize]) -> (String, Vec<Finding>) {
        let findings = lines
            .iter()
            .map(|&line| Finding { line, kind: "fn" })
            .collect();
        (path.to_owned(), findings)
    }

    #[test]
    fn accepts_module_declarations_re_exports_and_traits() {
        let source = "mod a;\npub mod b;\n#[cfg(test)]\nmod tests;\n\
                      pub use a::Thing;\npub(crate) use b::*;\nextern crate alloc;\n\
                      pub trait Store {\n    fn get(&self) -> u8 {\n        0\n    }\n}\n";
        assert_eq!(kinds(source), NONE);
    }

    #[test]
    fn flags_each_implementation_item() {
        let source = "pub fn f() {}\nimpl X {}\npub struct S;\nenum E { A }\n\
                      const C: u8 = 0;\nstatic V: u8 = 0;\ntype T = u8;\n\
                      macro_rules! m { () => {} }\nunion U { a: u8 }\n";
        assert_eq!(
            kinds(source),
            vec![
                (1, "fn"),
                (2, "impl"),
                (3, "struct"),
                (4, "enum"),
                (5, "const"),
                (6, "static"),
                (7, "type"),
                (8, "macro"),
                (9, "union"),
            ]
        );
    }

    #[test]
    fn flags_an_inline_module_body() {
        let source = "mod inner {\n    pub fn f() {}\n}\n#[cfg(test)]\nmod tests {\n}\n";
        assert_eq!(kinds(source), vec![(1, "inline mod"), (5, "inline mod")]);
    }

    #[test]
    fn accepts_a_module_that_only_includes_generated_code() {
        let source = "pub mod generated {\n    include!(\"generated/v1.rs\");\n}\n";
        assert_eq!(kinds(source), NONE);
    }

    #[test]
    fn reports_a_parse_error() {
        assert!(find("pub fn {").is_err_and(|error| error.starts_with("1:")));
    }

    #[test]
    fn a_listed_file_matches_its_count() {
        let files = [file("src/a/mod.rs", &[3, 9])];
        assert_eq!(check(&files, "src/a/mod.rs 2\n"), Vec::<String>::new());
    }

    #[test]
    fn refuses_code_in_an_unlisted_mod_rs() {
        let files = [file("src/a/mod.rs", &[3])];
        assert_eq!(
            check(&files, ""),
            vec!["src/a/mod.rs:3: fn in a mod.rs; move it to a sibling file and re-export it"]
        );
    }

    #[test]
    fn refuses_a_count_over_the_ceiling() {
        let files = [file("src/a/mod.rs", &[3, 9, 12])];
        assert_eq!(
            check(&files, "src/a/mod.rs 2\n"),
            vec![
                "src/a/mod.rs: 3 items, over its ceiling of 2 in structure/mod-rs.baseline:1; \
                 move the new ones to a sibling file and re-export them"
            ]
        );
    }

    #[test]
    fn asks_to_lower_or_delete_a_stale_line() {
        let files = [file("src/a/mod.rs", &[3]), file("src/b/mod.rs", &[])];
        assert_eq!(
            check(&files, "src/a/mod.rs 2\nsrc/b/mod.rs 4\n"),
            vec![
                "structure/mod-rs.baseline:1: src/a/mod.rs has 1 items, under its ceiling of 2; \
                 lower the ceiling to 1",
                "structure/mod-rs.baseline:2: src/b/mod.rs holds no implementation; \
                 delete the line",
            ]
        );
    }

    #[test]
    fn refuses_a_malformed_or_repeated_line() {
        let files = [file("src/a/mod.rs", &[3])];
        assert_eq!(
            check(&files, "src/a/mod.rs 1\nsrc/a/mod.rs 1\nsrc/b/mod.rs\n"),
            vec![
                "structure/mod-rs.baseline:2: src/a/mod.rs is listed twice",
                "structure/mod-rs.baseline:3: expected `<path> <ceiling>`, found `src/b/mod.rs`",
            ]
        );
    }
}
